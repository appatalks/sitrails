from __future__ import annotations

import base64
import hashlib
import logging
import math
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid5

from pydantic import JsonValue

from sitrails.capture import relation
from sitrails.models import Actor, Event, Evidence, Source, Status, TrailImport
from sitrails.redaction import parse_json
from sitrails.storage import Store

if TYPE_CHECKING:
    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
        ExportTraceServiceRequest,
    )

logger = logging.getLogger("sitrails")
MAX_SPANS = 10_000
MAX_EVENTS = 10_000
REASONING_KEYS = {"reasoning", "reasoning_content", "chain_of_thought", "thinking", "analysis"}
REASONING_TYPES = {"reasoning", "thinking", "analysis"}


class OTelFormatError(ValueError):
    """A payload-free diagnosis safe to return to an OTLP client."""


@dataclass(frozen=True)
class Span:
    trace_id: str
    span_id: str
    parent_span_id: str | None
    name: str
    start: datetime
    end: datetime
    attributes: dict[str, JsonValue]
    resource: dict[str, JsonValue]
    status: Status


def _timestamp(value: object) -> datetime:
    try:
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            raise ValueError
        number = int(value)  # OTLP JSON encodes uint64 nanoseconds as a decimal string.
        if number <= 0:
            raise ValueError
        result = datetime.fromtimestamp(number / 1_000_000_000, UTC)
        if not 2000 <= result.year <= 2200:
            raise ValueError
        return result
    except (ValueError, TypeError, OSError, OverflowError):
        raise OTelFormatError("Invalid OTLP span timestamp") from None


def _span_id(value: object, length: int, required: bool) -> str | None:
    if value in (None, "", b""):
        if required:
            raise OTelFormatError("OTLP span is missing an identifier")
        return None
    if isinstance(value, bytes):
        result = value.hex()
    elif isinstance(value, str):
        result = value.lower()
    else:
        raise OTelFormatError("Invalid OTLP span identifier")
    if (
        len(result) != length
        or any(character not in "0123456789abcdef" for character in result)
        or set(result) == {"0"}
    ):
        if required:
            raise OTelFormatError("Invalid OTLP span identifier")
        return None
    return result


def _protobuf_value(value: Any, depth: int = 0) -> JsonValue:
    if depth > 32:
        raise OTelFormatError("OTLP attribute nesting exceeds 32 levels")
    selected = value.WhichOneof("value")
    if selected == "string_value":
        return str(value.string_value)
    if selected == "bool_value":
        return bool(value.bool_value)
    if selected == "int_value":
        return int(value.int_value)
    if selected == "double_value":
        number = float(value.double_value)
        if not math.isfinite(number):
            raise OTelFormatError("Non-finite OTLP values are not supported")
        return number
    if selected == "bytes_value":
        return base64.b64encode(value.bytes_value).decode("ascii")
    if selected == "array_value":
        return [_protobuf_value(item, depth + 1) for item in value.array_value.values]
    if selected == "kvlist_value":
        return {
            item.key: _protobuf_value(item.value, depth + 1)
            for item in value.kvlist_value.values
        }
    raise OTelFormatError("OTLP attribute has no supported value")


def _json_value(value: object, depth: int = 0) -> JsonValue:
    if depth > 32 or not isinstance(value, dict):
        raise OTelFormatError("Invalid OTLP attribute value")
    supported = {
        "stringValue",
        "boolValue",
        "intValue",
        "doubleValue",
        "bytesValue",
        "arrayValue",
        "kvlistValue",
    }
    if len(supported.intersection(value)) != 1:
        raise OTelFormatError("OTLP attribute must contain exactly one value")
    if "stringValue" in value and isinstance(value["stringValue"], str):
        return value["stringValue"]
    if "boolValue" in value and isinstance(value["boolValue"], bool):
        return value["boolValue"]
    if "intValue" in value:
        if isinstance(value["intValue"], bool):
            raise OTelFormatError("Invalid OTLP integer attribute")
        try:
            return int(value["intValue"])
        except (ValueError, TypeError):
            raise OTelFormatError("Invalid OTLP integer attribute") from None
    if "doubleValue" in value:
        if isinstance(value["doubleValue"], bool):
            raise OTelFormatError("Invalid OTLP numeric attribute")
        try:
            number = float(value["doubleValue"])
        except (ValueError, TypeError):
            raise OTelFormatError("Invalid OTLP numeric attribute") from None
        if not math.isfinite(number):
            raise OTelFormatError("Non-finite OTLP values are not supported")
        return number
    if "bytesValue" in value and isinstance(value["bytesValue"], str):
        try:
            base64.b64decode(value["bytesValue"], validate=True)
        except ValueError:
            raise OTelFormatError("Invalid OTLP byte attribute") from None
        return value["bytesValue"]
    if "arrayValue" in value:
        array = value["arrayValue"]
        if not isinstance(array, dict) or not isinstance(array.get("values", []), list):
            raise OTelFormatError("Invalid OTLP array attribute")
        return [_json_value(item, depth + 1) for item in array.get("values", [])]
    if "kvlistValue" in value:
        pair_list = value["kvlistValue"]
        if not isinstance(pair_list, dict) or not isinstance(pair_list.get("values", []), list):
            raise OTelFormatError("Invalid OTLP map attribute")
        return _json_attributes(pair_list.get("values", []), depth + 1)
    raise OTelFormatError("OTLP attribute has no supported value")


def _json_attributes(value: object, depth: int = 0) -> dict[str, JsonValue]:
    if depth > 32 or not isinstance(value, list):
        raise OTelFormatError("Invalid OTLP attributes")
    result: dict[str, JsonValue] = {}
    for item in value:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("key"), str)
            or len(item["key"]) > 256
            or "value" not in item
        ):
            raise OTelFormatError("Invalid OTLP attribute")
        result[item["key"]] = _json_value(item["value"], depth + 1)
    return result


def _json_spans(value: JsonValue) -> list[Span]:
    if not isinstance(value, dict):
        raise OTelFormatError("Invalid OTLP trace request")
    raw_resource_spans = value.get("resourceSpans", [])
    if not isinstance(raw_resource_spans, list):
        raise OTelFormatError("Invalid OTLP trace request")
    result: list[Span] = []
    for resource_spans in raw_resource_spans:
        if not isinstance(resource_spans, dict):
            raise OTelFormatError("Invalid OTLP resource spans")
        resource = resource_spans.get("resource", {})
        if not isinstance(resource, dict):
            raise OTelFormatError("Invalid OTLP resource")
        resource_attributes = _json_attributes(resource.get("attributes", []))
        scopes = resource_spans.get("scopeSpans", [])
        if not isinstance(scopes, list):
            raise OTelFormatError("Invalid OTLP scope spans")
        for scope in scopes:
            if not isinstance(scope, dict):
                raise OTelFormatError("Invalid OTLP spans")
            raw_spans = scope.get("spans", [])
            if not isinstance(raw_spans, list):
                raise OTelFormatError("Invalid OTLP spans")
            for raw_span in raw_spans:
                if not isinstance(raw_span, dict):
                    raise OTelFormatError("Invalid OTLP span")
                trace_id = _span_id(raw_span.get("traceId"), 32, True)
                span_id = _span_id(raw_span.get("spanId"), 16, True)
                parent = _span_id(raw_span.get("parentSpanId"), 16, False)
                name = raw_span.get("name", "")
                if not isinstance(name, str) or len(name) > 1000:
                    raise OTelFormatError("Invalid OTLP span name")
                attributes = _json_attributes(raw_span.get("attributes", []))
                status_data = raw_span.get("status", {})
                status_code = status_data.get("code", 0) if isinstance(status_data, dict) else 0
                is_error = status_code in (2, "STATUS_CODE_ERROR", "ERROR") or bool(
                    attributes.get("error.type")
                )
                start = _timestamp(raw_span.get("startTimeUnixNano"))
                end = _timestamp(raw_span.get("endTimeUnixNano"))
                if end < start:
                    raise OTelFormatError("OTLP span ends before it starts")
                result.append(
                    Span(
                        trace_id=trace_id or "",
                        span_id=span_id or "",
                        parent_span_id=parent,
                        name=name,
                        start=start,
                        end=end,
                        attributes=attributes,
                        resource=resource_attributes,
                        status="error" if is_error else "ok",
                    )
                )
                if len(result) > MAX_SPANS:
                    raise OTelFormatError("OTLP batch exceeds the 10000-span limit")
    return result


def _protobuf_spans(request: ExportTraceServiceRequest) -> list[Span]:
    result: list[Span] = []
    for resource_spans in request.resource_spans:
        resource_attributes = {
            item.key: _protobuf_value(item.value) for item in resource_spans.resource.attributes
        }
        for scope in resource_spans.scope_spans:
            for raw_span in scope.spans:
                trace_id = _span_id(raw_span.trace_id, 32, True)
                span_id = _span_id(raw_span.span_id, 16, True)
                parent = _span_id(raw_span.parent_span_id, 16, False)
                attributes = {
                    item.key: _protobuf_value(item.value) for item in raw_span.attributes
                }
                result.append(
                    Span(
                        trace_id=trace_id or "",
                        span_id=span_id or "",
                        parent_span_id=parent,
                        name=raw_span.name,
                        start=_timestamp(raw_span.start_time_unix_nano),
                        end=_timestamp(raw_span.end_time_unix_nano),
                        attributes=attributes,
                        resource=resource_attributes,
                        status="error"
                        if raw_span.status.code == 2 or attributes.get("error.type")
                        else "ok",
                    )
                )
                if len(result) > MAX_SPANS:
                    raise OTelFormatError("OTLP batch exceeds the 10000-span limit")
    return result


def decode_traces(raw: bytes, content_type: str) -> list[Span]:
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type == "application/json":
        try:
            return _json_spans(parse_json(raw))
        except (RecursionError, UnicodeError, ValueError) as exc:
            if isinstance(exc, OTelFormatError):
                raise
            logger.warning("Rejected malformed OTLP trace payload (%s)", type(exc).__name__)
            raise OTelFormatError("Malformed OTLP trace payload") from None
    if media_type != "application/x-protobuf":
        raise OTelFormatError("Use application/json or application/x-protobuf for OTLP")
    from google.protobuf.message import DecodeError  # type: ignore[import-untyped]
    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
        ExportTraceServiceRequest,
    )

    try:
        request = ExportTraceServiceRequest()
        request.ParseFromString(raw)
        return _protobuf_spans(request)
    except (DecodeError, RecursionError, UnicodeError, ValueError) as exc:
        if isinstance(exc, OTelFormatError):
            raise
        logger.warning("Rejected malformed OTLP trace payload (%s)", type(exc).__name__)
        raise OTelFormatError("Malformed OTLP trace payload") from None


def _attribute_text(attributes: dict[str, JsonValue], key: str, default: str = "") -> str:
    value = attributes.get(key)
    return value[:1000] if isinstance(value, str) else default


def _positive_int(value: JsonValue) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10**12:
        return value
    return None


def _usage_attributes(attributes: dict[str, JsonValue]) -> dict[str, JsonValue]:
    usage: dict[str, JsonValue] = {}
    for source, target in (
        ("gen_ai.usage.input_tokens", "input_tokens"),
        ("gen_ai.usage.output_tokens", "output_tokens"),
        ("gen_ai.usage.cache_read.input_tokens", "cached_input_tokens"),
        ("gen_ai.usage.cache_creation.input_tokens", "unclassified_cache_write_tokens"),
        ("gen_ai.usage.reasoning.output_tokens", "reasoning_tokens"),
    ):
        value = attributes.get(source)
        if source not in attributes and target == "reasoning_tokens":
            value = attributes.get("gen_ai.usage.reasoning_tokens")
        if value is not None:
            count = _positive_int(value)
            if count is None:
                raise OTelFormatError("Invalid OTLP token counter")
            usage[target] = count
    input_count = usage.get("input_tokens")
    output_count = usage.get("output_tokens")
    if isinstance(input_count, int) and isinstance(output_count, int):
        usage["total_tokens"] = input_count + output_count
    return usage


def _stream_identity(resource: dict[str, JsonValue]) -> tuple[str, str]:
    raw_id = resource.get("session.id")
    if not isinstance(raw_id, str) or not raw_id:
        raw_id = resource.get("service.instance.id")
    if not isinstance(raw_id, str) or not raw_id:
        process_id = resource.get("process.pid")
        raw_id = str(process_id) if isinstance(process_id, int) else ""
    if not raw_id:
        raw_id = ":".join(
            (
                _attribute_text(resource, "service.name", "copilot-chat"),
                _attribute_text(resource, "service.version"),
            )
        )
    digest = hashlib.sha256(raw_id.encode()).hexdigest()[:16]
    return digest, f"VS Code Copilot · {digest[:6]}"


def _decode_messages(value: JsonValue) -> JsonValue:
    if isinstance(value, str) and value.lstrip().startswith(("[", "{")):
        try:
            return parse_json(value)
        except (ValueError, UnicodeError, RecursionError):
            return value
    return value


def _reasoning_text(value: JsonValue) -> JsonValue | None:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        pieces: list[JsonValue] = []
        for item in value:
            part = _reasoning_text(item)
            if part is not None:
                pieces.append(part)
        return pieces or None
    if isinstance(value, dict):
        for key in ("text", "content", "value"):
            candidate = value.get(key)
            if isinstance(candidate, (str, list)):
                return candidate
    return None


def _without_reasoning(
    value: JsonValue, capture_reasoning: bool
) -> tuple[JsonValue, list[JsonValue]]:
    found: list[JsonValue] = []

    def visit(item: JsonValue) -> JsonValue | None:
        if isinstance(item, dict):
            label = item.get("type", item.get("kind"))
            if isinstance(label, str) and label.lower() in REASONING_TYPES:
                content = _reasoning_text(item)
                if capture_reasoning and content is not None:
                    found.append(content)
                return None
            cleaned: dict[str, JsonValue] = {}
            for key, child in item.items():
                normalized = key.lower().replace("-", "_")
                if normalized in REASONING_KEYS:
                    if capture_reasoning and (content := _reasoning_text(child)) is not None:
                        found.append(content)
                    continue
                result = visit(child)
                if result is not None:
                    cleaned[key] = result
            return cleaned
        if isinstance(item, list):
            return [result for child in item if (result := visit(child)) is not None]
        return item

    return visit(value), found


def _event(
    span: Span,
    trail_id: UUID,
    source: Source,
    actor: Actor,
    kind: str,
    suffix: str,
    subject: str,
    attributes: dict[str, JsonValue],
    timestamp: datetime,
    payload: JsonValue,
) -> tuple[Event, JsonValue]:
    event = Event(
        event_id=uuid5(trail_id, f"otel:{span.span_id}:{suffix}"),
        trail_id=trail_id,
        timestamp=timestamp,
        source=source,
        actor=actor,
        kind=kind,
        subject=subject[:1000],
        trace_id=span.trace_id,
        span_id=span.span_id,
        parent_span_id=span.parent_span_id,
        attributes=attributes,
        duration_ms=max(0.0, (span.end - span.start).total_seconds() * 1000),
        status=span.status,
        evidence=Evidence(type="reported", confidence=1),
    )
    return event, payload


def _trace_batch(spans: list[Span], capture_reasoning: bool) -> TrailImport:
    if not spans:
        raise OTelFormatError("OTLP trace contains no spans")
    trace_id = spans[0].trace_id
    if any(span.trace_id != trace_id for span in spans):
        raise OTelFormatError("OTLP trace batch contains multiple trace identifiers")
    trail_id = UUID(hex=trace_id)
    service_name = _attribute_text(spans[0].resource, "service.name", "copilot-chat")
    stream_id, stream_label = _stream_identity(spans[0].resource)
    source = Source(type="copilot_otel", name="Copilot OpenTelemetry", instance=service_name)
    events: list[tuple[Event, JsonValue]] = []
    primary: dict[str, Event] = {}
    by_span: dict[str, list[Event]] = defaultdict(list)
    chat_spans = 0
    token_total = 0
    models: list[str] = []
    agents: list[str] = []

    for span in sorted(spans, key=lambda item: (item.start, item.span_id)):
        attributes = span.attributes
        operation = _attribute_text(attributes, "gen_ai.operation.name", span.name)
        reported_provider = _attribute_text(attributes, "gen_ai.provider.name", "github")
        provider = (
            "copilot"
            if reported_provider.lower() in {"github", "copilot", "github-copilot"}
            else reported_provider
        )
        model = _attribute_text(
            attributes,
            "gen_ai.response.model",
            _attribute_text(attributes, "gen_ai.request.model", "unknown"),
        )
        agent = _attribute_text(attributes, "gen_ai.agent.name", "copilot")
        conversation = _attribute_text(attributes, "gen_ai.conversation.id")
        tool_name = _attribute_text(attributes, "gen_ai.tool.name", operation)
        if model != "unknown":
            models.append(model)
        agents.append(agent)

        event_attributes: dict[str, JsonValue] = {
            "agent": agent,
            "model": model,
            "provider": provider,
            "operation": operation,
            "span_name": span.name,
            "stream_id": stream_id,
            "stream_label": stream_label,
            "api_call_id": f"{span.trace_id}:{span.span_id}",
        }
        usage = _usage_attributes(attributes) if operation == "chat" else {}
        if operation == "chat":
            event_attributes["usage"] = usage
            event_attributes["usage_evidence"] = "reported"
        if "gen_ai.response.model" in attributes:
            event_attributes["response_model"] = model
        service_tier = attributes.get("gen_ai.request.service_tier")
        if isinstance(service_tier, str):
            event_attributes["service_tier"] = service_tier
        if conversation:
            event_attributes["conversation_id"] = conversation
        if tool_name and operation in {"execute_tool", "execute_hook"}:
            event_attributes["tool_name"] = tool_name
        if span.status == "error":
            error_type = attributes.get("error.type")
            if isinstance(error_type, str):
                event_attributes["error_type"] = error_type
        for key, target in (
            ("gen_ai.usage.input_tokens", "input_tokens"),
            ("gen_ai.usage.output_tokens", "output_tokens"),
            ("gen_ai.usage.reasoning.output_tokens", "reasoning_tokens"),
            ("copilot_chat.time_to_first_token", "time_to_first_token_ms"),
        ):
            value = attributes.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if math.isfinite(value):
                    event_attributes[target] = value

        input_value = attributes.get("gen_ai.input.messages")
        output_value = attributes.get("gen_ai.output.messages")
        definitions = attributes.get("gen_ai.tool.definitions")
        tool_arguments = attributes.get("gen_ai.tool.call.arguments")
        tool_result = attributes.get("gen_ai.tool.call.result")
        tool_parameters = {
            key.removeprefix("github.copilot.tool.parameters."): value
            for key, value in attributes.items()
            if key.startswith("github.copilot.tool.parameters.")
        }
        hook_input = attributes.get("copilot_chat.hook_input")
        hook_output = attributes.get("copilot_chat.hook_output")
        content_events: list[tuple[Event, JsonValue]] = []

        if input_value is not None:
            input_payload = _decode_messages(input_value)
            input_payload, _ = _without_reasoning(input_payload, False)
            content_events.append(
                _event(
                    span,
                    trail_id,
                    source,
                    Actor(type="model", name=model),
                    "model.request",
                    "input",
                    f"Copilot model input ({operation})",
                    event_attributes,
                    span.start,
                    {"messages": input_payload},
                )
            )
        if output_value is not None:
            output_payload = _decode_messages(output_value)
            output_payload, reasoning_parts = _without_reasoning(
                output_payload, capture_reasoning
            )
            if output_payload is not None:
                content_events.append(
                    _event(
                        span,
                        trail_id,
                        source,
                        Actor(type="model", name=model),
                        "assistant.message",
                        "output",
                        f"Copilot model response ({operation})",
                        event_attributes,
                        span.end,
                        {"messages": output_payload},
                    )
                )
            if capture_reasoning:
                for index, reasoning in enumerate(reasoning_parts):
                    content_events.append(
                        _event(
                            span,
                            trail_id,
                            source,
                            Actor(type="model", name=model),
                            "assistant.reasoning",
                            f"reasoning:{index}",
                            "Copilot provider-reported reasoning",
                            {
                                **event_attributes,
                                "reasoning_visibility": "provider_reported_opt_in",
                            },
                            span.end,
                            {"reasoning": reasoning},
                        )
                    )
        if definitions is not None:
            content_events.append(
                _event(
                    span,
                    trail_id,
                    source,
                    Actor(type="agent", name=agent),
                    "tool.declared",
                    "tool-definitions",
                    "Copilot tool definitions",
                    event_attributes,
                    span.start,
                    {"definitions": definitions},
                )
            )
        if (
            operation in {"execute_tool", "execute_hook"}
            or tool_arguments is not None
            or tool_result is not None
            or tool_parameters
        ):
            tool_payload: dict[str, JsonValue] = {}
            if tool_arguments is not None:
                tool_payload["arguments"] = tool_arguments
            if tool_result is not None:
                tool_payload["result"] = tool_result
            if tool_parameters:
                tool_payload["parameters"] = tool_parameters
            if operation == "execute_hook":
                if hook_input is not None:
                    tool_payload["hook_input"] = hook_input
                if hook_output is not None:
                    tool_payload["hook_output"] = hook_output
            content_events.append(
                _event(
                    span,
                    trail_id,
                    source,
                    Actor(type="tool", name=tool_name),
                    "tool.completed",
                    "tool",
                    f"Copilot tool activity: {tool_name}",
                    event_attributes,
                    span.end,
                    tool_payload,
                )
            )
        if not content_events or (
            operation == "chat"
            and not any(event.kind == "assistant.message" for event, _ in content_events)
        ):
            kind = {
                "invoke_agent": "agent.invocation",
                "chat": "model.call",
                "execute_tool": "tool.completed",
                "execute_hook": "tool.completed",
            }.get(operation, "otel.span")
            actor = (
                Actor(type="tool", name=tool_name)
                if operation in {"execute_tool", "execute_hook"}
                else Actor(type="agent", name=agent)
            )
            content_events.append(
                _event(
                    span,
                    trail_id,
                    source,
                    actor,
                    kind,
                    "operation",
                    f"Copilot operation: {operation}",
                    event_attributes,
                    span.end,
                    None,
                )
            )

        if operation == "chat":
            chat_spans += 1
            input_tokens = _positive_int(usage.get("input_tokens"))
            output_tokens = _positive_int(usage.get("output_tokens"))
            token_total += (input_tokens or 0) + (output_tokens or 0)
            if usage:
                usage_attributes = {
                    **event_attributes,
                    "usage": usage,
                    "provider": provider,
                    "provider_name": reported_provider,
                }
                content_events.append(
                    _event(
                        span,
                        trail_id,
                        source,
                        Actor(type="model", name=model),
                        "usage.reported",
                        "usage",
                        "Copilot token usage",
                        usage_attributes,
                        span.end,
                        None,
                    )
                )

        for event, payload in content_events:
            events.append((event, payload))
            by_span[span.span_id].append(event)
        primary[span.span_id] = next(
            (
                event
                for event, _ in content_events
                if event.kind in {"assistant.message", "tool.completed", "model.request"}
            ),
            content_events[0][0],
        )

    events.sort(key=lambda pair: (pair[0].timestamp, pair[0].span_id or "", pair[0].kind))
    if len(events) > MAX_EVENTS:
        raise OTelFormatError("OTLP batch creates too many Sitrails events")
    relationships = []
    for span in spans:
        child = primary.get(span.span_id)
        parent = primary.get(span.parent_span_id or "")
        if child is not None and parent is not None:
            relationships.append(relation(parent, child, "parent_of"))
        same_span = by_span.get(span.span_id, [])
        request = next((event for event in same_span if event.kind == "model.request"), None)
        response = next((event for event in same_span if event.kind == "assistant.message"), None)
        if request is not None and response is not None:
            relationships.append(relation(response, request, "caused_by"))

    status: Status = "error" if any(span.status == "error" for span in spans) else "ok"
    return TrailImport(
        trail_id=trail_id,
        events=events,
        relationships=relationships,
        status=status,
        request_count=chat_spans,
        model=next((value for value in reversed(models) if value), "unknown"),
        started_at=min(span.start for span in spans),
        last_activity=max(span.end for span in spans),
        tokens=token_total or None,
    )


class CopilotOTelCollector:
    def __init__(
        self,
        store: Store,
        capture_content: bool,
        max_body_bytes: int,
        capture_reasoning: bool = False,
        on_trace_update: Callable[[TrailImport], None] | None = None,
    ):
        self.store = store
        self.capture_content = capture_content
        self.max_body_bytes = max_body_bytes
        self.capture_reasoning = capture_content and capture_reasoning
        self.on_trace_update = on_trace_update
        self.received_spans = 0
        self.received_batches = 0
        self.rejected_batches = 0
        self.last_error: str | None = None

    def configure(self, capture_content: bool, capture_reasoning: bool) -> None:
        self.capture_content = capture_content
        self.capture_reasoning = capture_content and capture_reasoning

    def record_rejection(self, reason: str) -> None:
        self.rejected_batches += 1
        self.last_error = reason
        logger.warning("OTLP trace export rejected: %s", reason)

    def ingest(self, raw: bytes, content_type: str) -> dict[str, int]:
        if len(raw) > self.max_body_bytes:
            raise OTelFormatError("OTLP request exceeds the configured body limit")
        spans = decode_traces(raw, content_type)
        grouped: dict[str, list[Span]] = defaultdict(list)
        for span in spans:
            grouped[span.trace_id].append(span)
        batches = [
            _trace_batch(items, self.capture_reasoning) for items in grouped.values()
        ]
        if sum(len(batch.events) for batch in batches) > MAX_EVENTS:
            raise OTelFormatError("OTLP batch creates too many Sitrails events")
        accepted = 0
        for batch in batches:
            if not self.capture_content:
                batch.events = [
                    (event, None) for event, _ in batch.events
                ]
            accepted += self.store.import_session(batch)
            self.store.link_otel_trace_relationships(batch.trail_id)
            self.store.refresh_otel_trace_stats(batch.trail_id)
            if self.on_trace_update is not None:
                self.on_trace_update(batch)
        self.received_spans += len(spans)
        self.received_batches += 1
        return {"spans": len(spans), "new_events": accepted}

    def disclosure(self) -> dict[str, JsonValue]:
        return {
            "enabled": True,
            "protocol": "OTLP/HTTP",
            "received_spans": self.received_spans,
            "received_batches": self.received_batches,
            "rejected_batches": self.rejected_batches,
            "last_error": self.last_error,
            "max_body_bytes": self.max_body_bytes,
            "capture_content": self.capture_content,
        }
