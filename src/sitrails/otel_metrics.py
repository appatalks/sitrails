from __future__ import annotations

import hashlib
import logging
import math
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import NAMESPACE_URL, uuid5

from pydantic import JsonValue

from sitrails.models import Actor, Event, Source, TrailImport
from sitrails.otel import (
    MAX_SPANS,
    OTelFormatError,
    _attribute_text,
    _json_attributes,
    _timestamp,
)
from sitrails.otel import (
    _protobuf_value as protobuf_attribute_value,
)
from sitrails.redaction import parse_json
from sitrails.storage import Store, canonical

if TYPE_CHECKING:
    from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import (
        ExportMetricsServiceRequest,
    )

logger = logging.getLogger("sitrails")


@dataclass(frozen=True)
class MetricPoint:
    service: str
    scope: str
    name: str
    unit: str
    aggregation: str
    timestamp: datetime
    dimensions: dict[str, JsonValue]
    value: JsonValue


def _number(value: object) -> int | float:
    if isinstance(value, bool):
        raise OTelFormatError("Invalid OTLP metric number")
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    if isinstance(value, str):
        try:
            number = (
                float(value)
                if any(char in value.lower() for char in (".", "e"))
                else int(value)
            )
            if math.isfinite(number):
                return number
        except ValueError:
            pass
    raise OTelFormatError("Invalid OTLP metric number")


def _json_value(aggregation: str, point: dict[str, JsonValue]) -> JsonValue:
    if aggregation in {"gauge", "sum"}:
        for key in ("asInt", "asDouble"):
            if key in point:
                return _number(point[key])
        raise OTelFormatError("OTLP number data point has no value")
    if aggregation == "histogram":
        result: dict[str, JsonValue] = {}
        for key in ("count", "sum", "min", "max"):
            if key in point:
                result[key] = _number(point[key])
        for key in ("bucketCounts", "explicitBounds"):
            values = point.get(key, [])
            if not isinstance(values, list):
                raise OTelFormatError("Invalid OTLP histogram buckets")
            result[key] = [_number(value) for value in values]
        return result
    if aggregation == "exponentialHistogram":
        result = {}
        for key in ("count", "sum", "scale", "zeroCount", "zeroThreshold", "min", "max"):
            if key in point:
                result[key] = _number(point[key])
        for key in ("positive", "negative"):
            buckets = point.get(key)
            if isinstance(buckets, dict):
                counts = buckets.get("bucketCounts", [])
                if not isinstance(counts, list):
                    raise OTelFormatError("Invalid OTLP exponential histogram buckets")
                result[key] = {
                    name: _number(buckets[name])
                    if name == "offset"
                    else [_number(value) for value in counts]
                    for name in ("offset", "bucketCounts")
                    if name in buckets or name == "bucketCounts"
                }
        return result
    if aggregation == "summary":
        result = {}
        for key in ("count", "sum"):
            if key in point:
                result[key] = _number(point[key])
        quantiles = point.get("quantileValues", [])
        if not isinstance(quantiles, list):
            raise OTelFormatError("Invalid OTLP summary quantiles")
        normalized: list[JsonValue] = []
        for item in quantiles:
            if not isinstance(item, dict) or "quantile" not in item or "value" not in item:
                raise OTelFormatError("Invalid OTLP summary quantile")
            normalized.append(
                {"quantile": _number(item["quantile"]), "value": _number(item["value"])}
            )
        result["quantileValues"] = normalized
        return result
    raise OTelFormatError("Unsupported OTLP metric aggregation")


def _json_points(value: JsonValue) -> list[MetricPoint]:
    if not isinstance(value, dict):
        raise OTelFormatError("Invalid OTLP metrics request")
    resources = value.get("resourceMetrics", [])
    if not isinstance(resources, list):
        raise OTelFormatError("Invalid OTLP resource metrics")
    result: list[MetricPoint] = []
    for resource_metrics in resources:
        if not isinstance(resource_metrics, dict):
            raise OTelFormatError("Invalid OTLP resource metrics")
        resource = resource_metrics.get("resource", {})
        if not isinstance(resource, dict):
            raise OTelFormatError("Invalid OTLP resource")
        resource_attributes = _json_attributes(resource.get("attributes", []))
        service = _attribute_text(resource_attributes, "service.name", "copilot-chat")
        scopes = resource_metrics.get("scopeMetrics", [])
        if not isinstance(scopes, list):
            raise OTelFormatError("Invalid OTLP scope metrics")
        for scope in scopes:
            if not isinstance(scope, dict):
                raise OTelFormatError("Invalid OTLP scope metrics")
            scope_info = scope.get("scope", {})
            scope_name = scope_info.get("name", "") if isinstance(scope_info, dict) else ""
            metrics = scope.get("metrics", [])
            if not isinstance(metrics, list):
                raise OTelFormatError("Invalid OTLP metrics")
            for metric in metrics:
                if not isinstance(metric, dict):
                    raise OTelFormatError("Invalid OTLP metric")
                name, unit = metric.get("name", ""), metric.get("unit", "")
                if not isinstance(name, str) or not name or len(name) > 500:
                    raise OTelFormatError("Invalid OTLP metric name")
                if not isinstance(unit, str) or len(unit) > 100:
                    raise OTelFormatError("Invalid OTLP metric unit")
                aggregation = next(
                    (
                        key
                        for key in (
                            "gauge",
                            "sum",
                            "histogram",
                            "exponentialHistogram",
                            "summary",
                        )
                        if key in metric
                    ),
                    "",
                )
                data = metric.get(aggregation) if aggregation else None
                if not isinstance(data, dict):
                    raise OTelFormatError("Unsupported OTLP metric aggregation")
                points = data.get("dataPoints", [])
                if not isinstance(points, list):
                    raise OTelFormatError("Invalid OTLP metric data points")
                for point in points:
                    if not isinstance(point, dict):
                        raise OTelFormatError("Invalid OTLP metric data point")
                    result.append(
                        MetricPoint(
                            service=service,
                            scope=scope_name if isinstance(scope_name, str) else "",
                            name=name,
                            unit=unit,
                            aggregation=aggregation,
                            timestamp=_timestamp(point.get("timeUnixNano")),
                            dimensions=_json_attributes(point.get("attributes", [])),
                            value=_json_value(aggregation, point),
                        )
                    )
                    if len(result) > MAX_SPANS:
                        raise OTelFormatError("OTLP batch exceeds the 10000-point limit")
    return result


def _protobuf_metric_value(aggregation: str, point: Any) -> JsonValue:
    if aggregation in {"gauge", "sum"}:
        value_type = point.WhichOneof("value")
        if value_type == "as_int":
            return int(point.as_int)
        if value_type == "as_double":
            number = float(point.as_double)
            if math.isfinite(number):
                return number
            raise OTelFormatError("Non-finite OTLP metric values are not supported")
        raise OTelFormatError("OTLP number data point has no value")
    if aggregation == "histogram":
        total = float(point.sum)
        raw_bounds = [float(item) for item in point.explicit_bounds]
        if not math.isfinite(total) or not all(math.isfinite(item) for item in raw_bounds):
            raise OTelFormatError("Non-finite OTLP metric values are not supported")
        bounds: list[JsonValue] = []
        bounds.extend(raw_bounds)
        value: dict[str, JsonValue] = {
            "count": int(point.count),
            "sum": total,
            "bucketCounts": [int(item) for item in point.bucket_counts],
            "explicitBounds": bounds,
        }
        if point.HasField("min"):
            minimum = float(point.min)
            if not math.isfinite(minimum):
                raise OTelFormatError("Non-finite OTLP metric values are not supported")
            value["min"] = minimum
        if point.HasField("max"):
            maximum = float(point.max)
            if not math.isfinite(maximum):
                raise OTelFormatError("Non-finite OTLP metric values are not supported")
            value["max"] = maximum
        return value
    if aggregation == "exponential_histogram":
        value = {
            "count": int(point.count),
            "scale": int(point.scale),
            "zeroCount": int(point.zero_count),
            "positive": {
                "offset": int(point.positive.offset),
                "bucketCounts": [int(item) for item in point.positive.bucket_counts],
            },
            "negative": {
                "offset": int(point.negative.offset),
                "bucketCounts": [int(item) for item in point.negative.bucket_counts],
            },
        }
        if point.HasField("sum"):
            total = float(point.sum)
            if not math.isfinite(total):
                raise OTelFormatError("Non-finite OTLP metric values are not supported")
            value["sum"] = total
        return value
    if aggregation == "summary":
        total = float(point.sum)
        if not math.isfinite(total):
            raise OTelFormatError("Non-finite OTLP metric values are not supported")
        quantiles: list[JsonValue] = []
        for item in point.quantile_values:
            quantile_number, sample_value = float(item.quantile), float(item.value)
            if not math.isfinite(quantile_number) or not math.isfinite(sample_value):
                raise OTelFormatError("Non-finite OTLP metric values are not supported")
            quantiles.append({"quantile": quantile_number, "value": sample_value})
        return {
            "count": int(point.count),
            "sum": total,
            "quantileValues": quantiles,
        }
    raise OTelFormatError("Unsupported OTLP metric aggregation")


def _protobuf_points(request: ExportMetricsServiceRequest) -> list[MetricPoint]:
    result: list[MetricPoint] = []
    for resource_metrics in request.resource_metrics:
        resource_attributes = {
            item.key: protobuf_attribute_value(item.value)
            for item in resource_metrics.resource.attributes
        }
        service = _attribute_text(resource_attributes, "service.name", "copilot-chat")
        for scope in resource_metrics.scope_metrics:
            for metric in scope.metrics:
                aggregation = metric.WhichOneof("data")
                if aggregation is None:
                    raise OTelFormatError("OTLP metric has no aggregation")
                for point in getattr(metric, aggregation).data_points:
                    result.append(
                        MetricPoint(
                            service=service,
                            scope=scope.scope.name,
                            name=metric.name,
                            unit=metric.unit,
                            aggregation=aggregation,
                            timestamp=_timestamp(point.time_unix_nano),
                            dimensions={
                                item.key: protobuf_attribute_value(item.value)
                                for item in point.attributes
                            },
                            value=_protobuf_metric_value(aggregation, point),
                        )
                    )
                    if len(result) > MAX_SPANS:
                        raise OTelFormatError("OTLP batch exceeds the 10000-point limit")
    return result


def decode_metrics(raw: bytes, content_type: str) -> list[MetricPoint]:
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type == "application/json":
        try:
            return _json_points(parse_json(raw))
        except (RecursionError, UnicodeError, ValueError) as exc:
            if isinstance(exc, OTelFormatError):
                raise
            logger.warning("Rejected malformed OTLP metric payload (%s)", type(exc).__name__)
            raise OTelFormatError("Malformed OTLP metric payload") from None
    if media_type != "application/x-protobuf":
        raise OTelFormatError("Use application/json or application/x-protobuf for OTLP")
    from google.protobuf.message import DecodeError  # type: ignore[import-untyped]
    from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import (
        ExportMetricsServiceRequest,
    )

    try:
        request = ExportMetricsServiceRequest()
        request.ParseFromString(raw)
        return _protobuf_points(request)
    except (DecodeError, RecursionError, UnicodeError, ValueError) as exc:
        if isinstance(exc, OTelFormatError):
            raise
        logger.warning("Rejected malformed OTLP metric payload (%s)", type(exc).__name__)
        raise OTelFormatError("Malformed OTLP metric payload") from None


def _import_batch(store: Store, points: list[MetricPoint]) -> int:
    if not points:
        return 0
    with store._temporary_policy_lock:
        return _import_locked_batch(store, points)


def _import_locked_batch(store: Store, points: list[MetricPoint]) -> int:
    grouped: dict[str, list[MetricPoint]] = defaultdict(list)
    for point in points:
        grouped[point.service].append(point)
    inserted = 0
    protect_after = min(point.timestamp for point in points)
    for service, resource_points in grouped.items():
        trail_id = uuid5(NAMESPACE_URL, "sitrails:copilot-otel-metrics:" + service)
        source = Source(type="copilot_otel", name="Copilot OpenTelemetry", instance=service)
        events: list[tuple[Event, JsonValue]] = []
        models: list[str] = []
        for point in resource_points:
            model = _attribute_text(point.dimensions, "gen_ai.request.model", "unknown")
            agent = _attribute_text(point.dimensions, "gen_ai.agent.name", "copilot")
            provider = _attribute_text(point.dimensions, "gen_ai.provider.name", "github")
            if model != "unknown":
                models.append(model)
            dimensions = {
                key: value
                for key, value in point.dimensions.items()
                if key
                in {
                    "gen_ai.request.model",
                    "gen_ai.provider.name",
                    "gen_ai.token.type",
                    "gen_ai.agent.name",
                    "gen_ai.tool.name",
                    "error.type",
                }
            }
            attributes: dict[str, JsonValue] = {
                "agent": agent,
                "model": model,
                "provider": "copilot"
                if provider.lower() in {"github", "copilot", "github-copilot"}
                else provider,
                "metric_name": point.name,
                "unit": point.unit,
                "aggregation": point.aggregation,
                "dimensions": dimensions,
                "value": point.value,
            }
            identity = hashlib.sha256(
                canonical(
                    {
                        "name": point.name,
                        "unit": point.unit,
                        "scope": point.scope,
                        "dimensions": dimensions,
                        "value": point.value,
                        "timestamp": point.timestamp.isoformat(),
                    }
                )
            ).hexdigest()
            event = Event(
                event_id=uuid5(trail_id, f"metric:{identity}"),
                trail_id=trail_id,
                timestamp=point.timestamp,
                source=source,
                actor=Actor(type="system", name="Copilot OpenTelemetry"),
                kind="metric.reported",
                subject=f"Copilot metric: {point.name}",
                attributes=attributes,
            )
            events.append((event, None))
        batch = TrailImport(
            trail_id=trail_id,
            events=events,
            relationships=[],
            status="ok",
            request_count=0,
            model=next((value for value in reversed(models) if value), "unknown"),
            started_at=min(point.timestamp for point in resource_points),
            last_activity=max(point.timestamp for point in resource_points),
            tokens=None,
        )
        inserted += store.import_session(
            batch, temporary_metric_stream=True, temporary_metric_protect_after=protect_after,
        )
    return inserted


class CopilotOTelMetricsCollector:
    def __init__(self, store: Store, max_body_bytes: int):
        self.store = store
        self.max_body_bytes = max_body_bytes
        self.received_points = 0
        self.received_batches = 0
        self.rejected_batches = 0
        self.last_error: str | None = None

    def record_rejection(self, reason: str) -> None:
        self.rejected_batches += 1
        self.last_error = reason
        logger.warning("OTLP metric export rejected: %s", reason)

    def ingest(self, raw: bytes, content_type: str) -> dict[str, int]:
        if len(raw) > self.max_body_bytes:
            raise OTelFormatError("OTLP request exceeds the configured body limit")
        points = decode_metrics(raw, content_type)
        inserted = _import_batch(self.store, points)
        self.received_points += len(points)
        self.received_batches += 1
        return {"points": len(points), "new_events": inserted}

    def disclosure(self) -> dict[str, JsonValue]:
        return {
            "received_points": self.received_points,
            "received_batches": self.received_batches,
            "rejected_batches": self.rejected_batches,
            "last_error": self.last_error,
            "max_body_bytes": self.max_body_bytes,
        }
