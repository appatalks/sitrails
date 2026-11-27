from __future__ import annotations

import logging
import math
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from functools import lru_cache
from importlib.resources import files
from urllib.parse import urlsplit

from pydantic import JsonValue

from sitrails.models import Event, MonitoringQuery, PricingOverrides, now
from sitrails.redaction import parse_json, sanitize
from sitrails.storage import Store
from sitrails.timewindow import time_window

logger = logging.getLogger("sitrails")
MAX_RECORDS = 50000
MAX_URLS = 10000
URL_CANDIDATE = re.compile(
    r"""(?<![A-Za-z0-9+.-])(?:[A-Za-z][A-Za-z0-9+.-]*://|"""
    r"""(?:mailto|tel|sms|sip|sips|geo|magnet|data|file):)[^\s<>"'`\\]+""",
    re.IGNORECASE,
)
NETWORK_SCHEMES = {"http", "https", "ftp", "ftps", "ssh", "ws", "wss"}


def recorded_urls(value: JsonValue, depth: int = 0) -> set[str]:
    if depth > 32:
        raise ValueError("URL scan exceeds the supported nesting depth")
    found: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            found.update(recorded_urls(key, depth + 1))
            found.update(recorded_urls(child, depth + 1))
    elif isinstance(value, list):
        for child in value:
            found.update(recorded_urls(child, depth + 1))
    elif isinstance(value, str):
        for match in URL_CANDIDATE.finditer(value):
            url = match.group()
            if value.strip() != url:
                url = url.rstrip(".,;:!?")
                for opening, closing in (("(", ")"), ("[", "]"), ("{", "}")):
                    while url.endswith(closing) and url.count(closing) > url.count(opening):
                        url = url[:-1]
            try:
                parts = urlsplit(url)
                if parts.scheme in {"data", "file"}:
                    continue
                if parts.scheme in NETWORK_SCHEMES and not parts.hostname:
                    continue
                if parts.scheme and (parts.netloc or parts.path or parts.query):
                    found.add(url)
            except ValueError:
                continue
        if value.lstrip().startswith(("{", "[", '"')) and len(value) <= 65536:
            try:
                nested = parse_json(value)
            except (ValueError, RecursionError):
                pass
            else:
                if nested != value:
                    found.update(recorded_urls(nested, depth + 1))
    if len(found) > MAX_URLS:
        raise ValueError("URL scan exceeds 10000 distinct URLs; narrow the time window")
    return found


def counter(value: JsonValue) -> int | None:
    return value if type(value) is int and 0 <= value <= 10**12 else None


def model_of(event: Event) -> str:
    value = event.attributes.get(
        "response_model", event.attributes.get("model", event.actor.name)
    )
    if not isinstance(value, str) or not value.strip():
        return "Not reported"
    model = value.strip()
    if event.source.type != "eva_sqlite":
        return model
    route = model.removeprefix("cog:").removeprefix("aig:")
    primary = route.split("+", 1)[0]
    if primary.startswith("lmstudio:"):
        primary = primary.removeprefix("lmstudio:")
    if primary.startswith("openai:"):
        primary = primary.removeprefix("openai:")
    return primary.split("/", 1)[0] or model


def access_of(event: Event) -> str:
    if event.source.type == "vscode_usage":
        return "VS Code Agent Host"
    if event.source.type == "copilot_session":
        return "GitHub Copilot"
    if event.source.type == "copilot_otel":
        return "GitHub Copilot"
    if event.source.type == "lmstudio_diagnostics":
        return "LM Studio"
    reported = event.attributes.get("provider")
    if isinstance(reported, str):
        normalized = reported.lower().replace("_", "").replace(" ", "").replace("-", "")
        access = {
            "copilot": "GitHub Copilot",
            "githubcopilot": "GitHub Copilot",
            "copilotacp": "Copilot ACP",
            "lmstudio": "LM Studio",
            "ollama": "Ollama",
            "openaidirect": "OpenAI direct",
            "openai": "OpenAI",
            "anthropic": "Anthropic",
            "google": "Google",
        }
        if normalized in access:
            return access[normalized]
        return reported
    if event.source.type == "openai_proxy":
        return "Sitrails proxy"
    return event.source.name


def provider_of(event: Event) -> str:
    if event.source.type in {"copilot_session", "copilot_otel"}:
        model_provider = event.attributes.get(
            "model_provider",
            event.attributes.get("provider") if event.source.type == "copilot_otel" else None,
        )
        return (
            model_provider
            if isinstance(model_provider, str)
            and model_provider in {"openai", "anthropic", "google"}
            else "unknown"
        )
    if event.source.type == "lmstudio_diagnostics":
        return "local"
    model = event.attributes.get("model")
    if event.source.type == "eva_sqlite" and isinstance(model, str):
        route = model.lower()
        if "lmstudio:" in route or "+lmstudio/" in route:
            return "local"
        if "+openai-direct" in route or "openai:" in route:
            return "openai"
    reported = event.attributes.get("provider")
    if isinstance(reported, str):
        normalized = reported.lower().replace("_", "").replace(" ", "").replace("-", "")
        providers = {
            "openai": "openai",
            "openaidirect": "openai",
            "anthropic": "anthropic",
            "claude": "anthropic",
            "google": "google",
            "gemini": "google",
            "lmstudio": "local",
            "ollama": "local",
        }
        if normalized in providers:
            return providers[normalized]
    if event.source.type == "openai_proxy":
        try:
            host = urlsplit(event.source.instance).hostname
        except ValueError:
            logger.warning("Monitoring source endpoint is malformed")
            return "unknown"
        if host == "api.openai.com":
            return "openai"
        if host == "api.anthropic.com":
            return "anthropic"
        if host in {"generativelanguage.googleapis.com", "aiplatform.googleapis.com"}:
            return "google"
        if host in {"localhost", "127.0.0.1", "::1"}:
            return "local"
    return "unknown"


@dataclass
class Usage:
    event: Event
    model: str
    provider: str
    access: str
    input: int | None = None
    output: int | None = None
    total: int | None = None
    cached: int | None = None
    reasoning: int | None = None
    cache_write_5m: int = 0
    cache_write_1h: int = 0
    invalid: bool = False
    usage_only: bool = False


def reported_usage(event: Event) -> dict[str, JsonValue] | None:
    usage = event.attributes.get("usage")
    if isinstance(usage, dict):
        return usage
    if event.source.type == "copilot_otel":
        fields = (
            "input_tokens", "output_tokens", "cached_input_tokens",
            "unclassified_cache_write_tokens", "reasoning_tokens",
        )
        return {key: event.attributes[key] for key in fields if key in event.attributes}
    return None


def usage_for(event: Event) -> Usage:
    attributes = event.attributes
    result = Usage(event, model_of(event), provider_of(event), access_of(event))
    usage = reported_usage(event)
    stats = attributes.get("stats")
    if isinstance(usage, dict):
        for key in (
            "prompt_tokens",
            "input_tokens",
            "completion_tokens",
            "output_tokens",
            "total_tokens",
            "cached_input_tokens",
            "reasoning_tokens",
            "unclassified_cache_write_tokens",
        ):
            if usage.get(key) is not None and counter(usage[key]) is None:
                result.invalid = True
        result.input = counter(usage.get("prompt_tokens", usage.get("input_tokens")))
        result.output = counter(usage.get("completion_tokens", usage.get("output_tokens")))
        result.total = counter(usage.get("total_tokens"))
        result.reasoning = counter(usage.get("reasoning_tokens"))
        details = usage.get("prompt_tokens_details")
        if isinstance(details, dict):
            result.cached = counter(details.get("cached_tokens"))
            if details.get("cached_tokens") is not None and result.cached is None:
                result.invalid = True
        elif usage.get("cached_input_tokens") is not None:
            result.cached = counter(usage.get("cached_input_tokens"))
            if result.cached is None:
                result.invalid = True
        if result.provider == "anthropic" and any(
            key in usage
            for key in ("cache_read_input_tokens", "cache_creation_input_tokens", "cache_creation")
        ):
            read = counter(usage.get("cache_read_input_tokens"))
            creation = usage.get("cache_creation")
            result.cache_write_5m = (
                counter(creation.get("ephemeral_5m_input_tokens")) or 0
                if isinstance(creation, dict)
                else 0
            )
            result.cache_write_1h = (
                counter(creation.get("ephemeral_1h_input_tokens")) or 0
                if isinstance(creation, dict)
                else 0
            )
            unclassified_write = counter(usage.get("cache_creation_input_tokens")) or 0
            if unclassified_write != result.cache_write_5m + result.cache_write_1h:
                result.invalid = True
            if result.input is not None:
                result.input += (read or 0) + result.cache_write_5m + result.cache_write_1h
            result.cached = read
    elif isinstance(stats, dict):
        for key in ("promptTokensCount", "predictedTokensCount", "totalTokensCount"):
            if stats.get(key) is not None and counter(stats[key]) is None:
                result.invalid = True
        result.input = counter(stats.get("promptTokensCount"))
        result.output = counter(stats.get("predictedTokensCount"))
        result.total = counter(stats.get("totalTokensCount"))
    if result.input is not None and result.output is not None:
        calculated = result.input + result.output
        if result.total is not None and result.total != calculated:
            result.invalid = True
        result.total = calculated
    if result.cached is not None and result.input is not None and result.cached > result.input:
        result.invalid = True
    if isinstance(usage, dict):
        write_count = counter(usage.get("unclassified_cache_write_tokens"))
        if (
            write_count is not None
            and result.input is not None
            and (result.cached or 0) + write_count > result.input
        ):
            result.invalid = True
    if (
        result.reasoning is not None
        and result.output is not None
        and result.reasoning > result.output
    ):
        result.invalid = True
    if result.invalid:
        result.input = result.output = result.total = result.cached = result.reasoning = None
    result.usage_only = (
        event.kind == "usage.reported" and event.source.type != "copilot_otel"
    )
    return result


@lru_cache(maxsize=1)
def price_catalog() -> dict[str, JsonValue]:
    data = parse_json(files("sitrails").joinpath("pricing.json").read_text())
    assert isinstance(data, dict)
    return data


def money(value: Decimal | None) -> str | None:
    return str(value.quantize(Decimal("0.000001"))) if value is not None else None


def rate_matches(rate: dict[str, JsonValue], candidates: list[str]) -> bool:
    aliases = rate.get("aliases")
    return any(
        candidate == rate["model"]
        or (isinstance(aliases, list) and candidate in aliases)
        for candidate in candidates
    )


def estimate(usage: Usage, overrides: PricingOverrides) -> tuple[Decimal | None, str]:
    if usage.invalid:
        return None, "Invalid reported token counters"
    if usage.input is None or usage.output is None:
        return None, "Token breakdown unavailable"
    tier = usage.event.attributes.get("service_tier")
    if tier is not None and (not isinstance(tier, str) or tier not in {"default", "standard"}):
        return None, "Non-standard service tier is outside this estimate"
    raw_usage = reported_usage(usage.event)
    if isinstance(raw_usage, dict) and counter(raw_usage.get("unclassified_cache_write_tokens")):
        return None, "Cache-write pricing duration is not reported"
    candidates = [usage.model]
    requested = usage.event.attributes.get("model")
    if isinstance(requested, str) and requested not in candidates:
        candidates.append(requested)
    copilot = usage.access == "GitHub Copilot"
    override_providers = (
        ("copilot", usage.provider, "*") if copilot else (usage.provider, "*")
    )
    for provider in override_providers:
        for model in candidates:
            match = next(
                (
                    rate
                    for rate in overrides.rates
                    if rate.model == model and rate.provider == provider
                ),
                None,
            )
            if match:
                if usage.cache_write_5m or usage.cache_write_1h:
                    return None, "Local override does not define cache-write rates"
                cached = usage.cached or 0
                cost = (
                    Decimal(usage.input - cached) * match.input
                    + Decimal(usage.output) * match.output
                    + Decimal(cached)
                    * (match.cached_input if match.cached_input is not None else match.input)
                )
                return cost / 1000000, "Local override" + (
                    "; cache discount unspecified" if cached and match.cached_input is None else ""
                ) + (
                    "; not Copilot subscription billing" if copilot else ""
                )
    catalog = price_catalog()
    rates = catalog["rates"]
    assert isinstance(rates, list)
    matches = [
        rate
        for rate in rates
        if isinstance(rate, dict)
        and (
            rate["provider"] == usage.provider
            or (copilot and usage.provider in {"copilot", "unknown"})
        )
        and rate_matches(rate, candidates)
    ]
    rate = matches[0] if len(matches) == 1 else None
    if not isinstance(rate, dict):
        return None, "No verified matching rate"
    if usage.input > 200000:
        return None, "Bundled standard-context estimate limit exceeded"
    cached = usage.cached or 0
    ordinary = usage.input - cached - usage.cache_write_5m - usage.cache_write_1h
    cost = Decimal(ordinary) * Decimal(str(rate["input"])) + Decimal(usage.output) * Decimal(
        str(rate["output"])
    )
    if cached:
        if rate.get("cached_input") is None:
            return None, "Cached-input rate unavailable"
        cost += Decimal(cached) * Decimal(str(rate["cached_input"]))
    for count, field in (
        (usage.cache_write_5m, "cache_write_5m"),
        (usage.cache_write_1h, "cache_write_1h"),
    ):
        if count:
            if rate.get(field) is None:
                return None, "Cache-write rate unavailable"
            cost += Decimal(count) * Decimal(str(rate[field]))
    basis = f"Official snapshot {catalog['verified_at']}; standard text rates"
    if rate["model"] not in candidates and rate.get("aliases_verified_at"):
        basis += f"; exact model alias verified {rate['aliases_verified_at']}"
    if copilot:
        basis += (
            f"; API-equivalent {rate['provider']}/{rate['model']}"
            " (not Copilot billing)"
        )
    return cost / 1000000, basis


def bucket_start(at: datetime, bucket: str) -> datetime:
    if bucket == "hour":
        return at.replace(minute=0, second=0, microsecond=0)
    if bucket == "month":
        return at.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    day = at.replace(hour=0, minute=0, second=0, microsecond=0)
    return day - timedelta(days=day.weekday()) if bucket == "week" else day


class Monitoring:
    def __init__(self, store: Store):
        self.store = store

    def urls(self, options: MonitoringQuery) -> dict[str, JsonValue]:
        start, end = time_window(options.after, options.before)
        conditions = ["(? IS NULL OR timestamp >= ?)", "(? IS NULL OR timestamp < ?)"]
        params: list[str | int | None] = [start, start, end, end]
        if options.source:
            conditions.append("json_extract(envelope, '$.source.type') = ?")
            params.append(options.source)
        params.append(MAX_RECORDS + 1)
        results: dict[str, dict[str, JsonValue]] = {}
        with self.store.review_connection() as db:
            rows = db.execute(
                "SELECT envelope FROM events WHERE " + " AND ".join(conditions)
                + " ORDER BY seq LIMIT ?", params,
            ).fetchall()
            if len(rows) > MAX_RECORDS:
                raise ValueError("URL scan exceeds 50000 events; narrow the time window")
            for row in rows:
                event = Event.model_validate_json(row["envelope"])
                urls = recorded_urls(event.model_dump(mode="json"))
                if event.payload_ref is not None:
                    urls.update(recorded_urls(self.store.object_get(event.payload_ref)))
                for url in urls:
                    if url not in results:
                        results[url] = {
                            "url": url, "events": 0, "sources": [],
                            "first_seen": event.timestamp.isoformat(),
                            "last_seen": event.timestamp.isoformat(),
                        }
                    item = results[url]
                    item["events"] = int(str(item["events"])) + 1
                    sources = item["sources"]
                    assert isinstance(sources, list)
                    if event.source.type not in sources:
                        sources.append(event.source.type)
                    at = event.timestamp.isoformat()
                    item["first_seen"] = min(str(item["first_seen"]), at)
                    item["last_seen"] = max(str(item["last_seen"]), at)
                if len(results) > MAX_URLS:
                    raise ValueError("URL scan exceeds 10000 distinct URLs; narrow the time window")
        ordered_rows: list[dict[str, JsonValue]] = sorted(
            results.values(), key=lambda item: str(item["last_seen"]), reverse=True
        )
        ordered: list[JsonValue] = [row for row in ordered_rows]
        return {"urls": ordered, "events_scanned": len(rows)}

    def overrides(self) -> PricingOverrides:
        value = self.store.preferences("pricing-overrides")
        return PricingOverrides.model_validate(value) if value is not None else PricingOverrides()

    def pricing(self) -> dict[str, JsonValue]:
        return {"catalog": price_catalog(), "overrides": self.overrides().model_dump(mode="json")}

    def save_pricing(self, value: PricingOverrides) -> None:
        clean = PricingOverrides.model_validate(sanitize(value.model_dump(mode="json")).value)
        self.store.save_preferences(clean.model_dump(mode="json"), "pricing-overrides")

    @staticmethod
    def turn_report(snapshots: list[Event], credits: list[Event]) -> dict[str, JsonValue]:
        models: dict[str, dict[str, JsonValue]] = {}
        for snapshot in snapshots:
            usage = usage_for(snapshot)
            row = models.setdefault(
                usage.model,
                {
                    "model": usage.model, "turns": 0,
                    "input_tokens": None, "output_tokens": None, "total_tokens": None,
                    "cached_input_tokens": None, "invalid_reports": 0,
                    "latest_receipt": snapshot.timestamp.isoformat(),
                },
            )
            row["turns"] = int(str(row["turns"])) + 1
            row["invalid_reports"] = int(str(row["invalid_reports"])) + int(usage.invalid)
            row["latest_receipt"] = max(str(row["latest_receipt"]), snapshot.timestamp.isoformat())
            for field, value in (
                ("input_tokens", usage.input), ("output_tokens", usage.output),
                ("total_tokens", usage.total), ("cached_input_tokens", usage.cached),
            ):
                if value is not None:
                    row[field] = int(str(row[field] or 0)) + value
        nano_total = Decimal(0)
        credit_reports = 0
        for snapshot in credits:
            nano_value = snapshot.attributes.get("nano_aiu")
            if (
                isinstance(nano_value, (int, float)) and not isinstance(nano_value, bool)
                and math.isfinite(nano_value) and 0 <= nano_value <= 10**15
            ):
                nano_total += Decimal(str(nano_value))
                credit_reports += 1
        if len(models) > 200:
            raise ValueError("Too many turn-usage models; narrow the filters")
        model_list = sorted(models.values(), key=lambda row: str(row["model"]))
        return {
            "models": [row for row in model_list],
            "credit_reports": credit_reports,
            "reported_copilot_credits": (
                str(nano_total / Decimal(10**9)) if credit_reports else None
            ),
            "scope": (
                "Latest numeric receipt per turn/model, filtered by receipt observation time. "
                "Tokens cover the whole turn, including child calls, not one model request. "
                "Copilot credits cover whole turns across models and agents; they are not USD. "
                "These receipts are not added to call metrics or cumulative session totals."
            ),
        }

    @staticmethod
    def session_report(snapshots: list[Event]) -> dict[str, JsonValue]:
        grouped: dict[tuple[str, str, str], dict[str, JsonValue]] = {}
        sessions: set[str] = set()
        for snapshot in snapshots:
            usage = usage_for(snapshot)
            key = (usage.provider, usage.access, usage.model)
            sessions.add(str(snapshot.trail_id))
            row = grouped.setdefault(
                key,
                {
                    "model": usage.model,
                    "provider": usage.provider,
                    "access": usage.access,
                    "sessions": 0,
                    "requests_total": None,
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "cached_input_tokens": None,
                    "cache_write_tokens": None,
                    "reasoning_tokens": None,
                    "reported_snapshots": 0,
                    "invalid_snapshots": 0,
                    "latest_snapshot": snapshot.timestamp.isoformat(),
                    "estimated_cost_usd": None,
                    "rate_basis": (
                        "Cumulative snapshot; per-call pricing/context details unavailable"
                    ),
                },
            )
            row["sessions"] = int(str(row["sessions"])) + 1
            row["reported_snapshots"] = int(str(row["reported_snapshots"])) + int(
                usage.total is not None
            )
            row["invalid_snapshots"] = int(str(row["invalid_snapshots"])) + int(usage.invalid)
            row["latest_snapshot"] = max(
                str(row["latest_snapshot"]), snapshot.timestamp.isoformat()
            )
            counts = reported_usage(snapshot) or {}
            fields = (
                ("requests_total", counter(snapshot.attributes.get("requests_total"))),
                ("input_tokens", usage.input),
                ("output_tokens", usage.output),
                ("total_tokens", usage.total),
                ("cached_input_tokens", usage.cached),
                ("cache_write_tokens", counter(counts.get("unclassified_cache_write_tokens"))),
                ("reasoning_tokens", usage.reasoning),
            )
            for field, value in fields:
                if value is not None and (not usage.invalid or field == "requests_total"):
                    row[field] = int(str(row[field] or 0)) + value
        if len(grouped) > 200:
            raise ValueError("Too many cumulative usage models; narrow the filters")
        models = sorted(grouped.values(), key=lambda row: str(row["model"]))
        return {
            "sessions": len(sessions),
            "models": [row for row in models],
            "scope": (
                "Latest reported snapshot per session/model within the selected window. "
                "Totals cover the whole session up to each snapshot, not usage during this "
                "time window. They are not added to call totals, charts, or estimated USD. "
                "Repeated snapshots are not summed."
            ),
        }

    def report(self, options: MonitoringQuery) -> dict[str, JsonValue]:
        anchor = now()
        start, end = time_window(options.after, options.before, anchor)
        with self.store.review_connection() as db:
            rows = db.execute(
                "SELECT seq,envelope FROM events WHERE kind IN "
                "('model.response','model.error','model.cancelled','assistant.message',"
                "'eva.turn.assistant','usage.reported','usage.checkpoint','usage.response',"
                "'model.call','usage.session','usage.turn','usage.credit') "
                "ORDER BY seq LIMIT ?",
                (MAX_RECORDS + 1,),
            ).fetchall()
        if len(rows) > MAX_RECORDS:
            raise ValueError(
                "Monitoring scan exceeds 50000 records; a larger indexed usage store is required"
            )
        latest: dict[str, Usage] = {}
        checkpoints: dict[str, Event] = {}
        session_snapshots: dict[tuple[str, str, str], Event] = {}
        turn_snapshots: dict[tuple[str, str, str], Event] = {}
        credit_snapshots: dict[tuple[str, str], Event] = {}
        aliases: dict[tuple[str, str], str] = {}
        for row in rows:
            item = Event.model_validate_json(row["envelope"])
            original = item.attributes.get("original_event_id")
            api_call = item.attributes.get("api_call_id")
            if isinstance(original, str) and isinstance(api_call, str):
                aliases[(str(item.trail_id), original)] = api_call
        for row in rows:
            event = Event.model_validate_json(row["envelope"])
            at = event.timestamp.isoformat()
            if event.kind in {"usage.turn", "usage.credit"}:
                if (
                    event.source.type == "vscode_usage"
                    and (start is None or at >= start)
                    and (end is None or at < end)
                    and (not options.source or options.source == event.source.type)
                ):
                    turn_id = event.attributes.get("turn_id")
                    if isinstance(turn_id, str):
                        if event.kind == "usage.turn" and (
                            not options.model or options.model == model_of(event)
                        ):
                            turn_snapshots[(str(event.trail_id), turn_id, model_of(event))] = event
                        elif event.kind == "usage.credit" and not options.model:
                            credit_snapshots[(str(event.trail_id), turn_id)] = event
                continue
            if event.kind == "usage.session":
                if (
                    event.attributes.get("usage_scope") == "cumulative_session_model"
                    and (start is None or at >= start)
                    and (end is None or at < end)
                    and (not options.source or options.source == event.source.type)
                    and (not options.model or options.model == model_of(event))
                ):
                    snapshot_key = (str(event.trail_id), event.source.type, model_of(event))
                    previous_snapshot = session_snapshots.get(snapshot_key)
                    if previous_snapshot is None or event.timestamp >= previous_snapshot.timestamp:
                        session_snapshots[snapshot_key] = event
                continue
            if event.kind == "usage.checkpoint":
                if (
                    (start is None or at >= start)
                    and (end is None or at < end)
                    and (not options.source or options.source == event.source.type)
                    and not options.model
                ):
                    checkpoints[str(event.trail_id)] = event
                continue
            if (
                event.source.type == "copilot_otel"
                and event.attributes.get("operation") != "chat"
            ):
                continue
            if event.kind == "model.call" and event.source.type != "copilot_otel":
                continue
            usage = usage_for(event)
            attributes = event.attributes
            if event.source.type == "copilot_otel" and event.span_id is not None:
                identity = f"{event.trace_id or event.trail_id.hex}:{event.span_id}"
            elif event.source.type == "eva_sqlite":
                identity = str(attributes.get("source_row_id", event.event_id))
            else:
                identity = str(
                    attributes.get(
                        "api_call_id",
                        attributes.get(
                            "request_id",
                            attributes.get("original_event_id", event.event_id),
                        ),
                    )
                )
                identity = aliases.get((str(event.trail_id), identity), identity)
            key = f"{event.trail_id}:{event.source.type}:{identity}"
            previous = latest.get(key)
            if previous is not None and not usage.usage_only:
                previous.usage_only = False
            if previous is None or usage.total is not None or previous.total is None:
                if previous is not None:
                    usage.usage_only = usage.usage_only and previous.usage_only
                latest[key] = usage
        records = [
            usage
            for usage in latest.values()
            if (
                (start is None or usage.event.timestamp.isoformat() >= start)
                and (end is None or usage.event.timestamp.isoformat() < end)
                and (not options.source or usage.event.source.type == options.source)
                and (
                    not options.model
                    or options.model == usage.model
                    or options.model == usage.event.attributes.get("model")
                )
            )
        ]
        if options.bucket == "auto":
            dates = [usage.event.timestamp for usage in records]
            span = (max(dates) - min(dates)) if dates else timedelta()
            bucket = (
                "hour"
                if span <= timedelta(days=2)
                else "day"
                if span <= timedelta(days=120)
                else "month"
            )
        else:
            bucket = options.bucket
        overrides = self.overrides()
        models: dict[tuple[str, str, str], dict[str, JsonValue]] = {}
        trend: dict[str, dict[str, JsonValue]] = {}
        costs: dict[tuple[str, str, str], Decimal] = defaultdict(Decimal)
        period_costs: dict[str, Decimal] = defaultdict(Decimal)
        trails: set[str] = set()
        input_sum = output_sum = total_sum = 0
        input_records = output_records = token_records = priced_records = invalid = responses = 0
        for usage in records:
            model_key = (usage.provider, usage.access, usage.model)
            if model_key not in models:
                models[model_key] = {
                    "provider": usage.provider,
                    "access": usage.access,
                    "model": usage.model,
                    "responses": 0,
                    "usage_observations": 0,
                    "reported_usage_records": 0,
                    "missing_usage_sources": {},
                    "source_types": [],
                    "token_records": 0,
                    "priced_records": 0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "input_records": 0,
                    "output_records": 0,
                    "cached_input_tokens": 0,
                    "cached_input_records": 0,
                    "reasoning_tokens": 0,
                    "reasoning_records": 0,
                    "invalid_usage_records": 0,
                    "total_tokens": 0,
                    "estimated_cost_usd": None,
                    "rate_basis": [],
                }
            model = models[model_key]
            model["usage_observations"] = int(str(model["usage_observations"])) + 1
            source_types = model["source_types"]
            assert isinstance(source_types, list)
            if usage.event.source.type not in source_types:
                source_types.append(usage.event.source.type)
            has_report = any(
                value is not None for value in (usage.input, usage.output, usage.total)
            )
            model["reported_usage_records"] = int(str(model["reported_usage_records"])) + int(
                has_report
            )
            if not has_report:
                missing_sources = model["missing_usage_sources"]
                assert isinstance(missing_sources, dict)
                source_type = usage.event.source.type
                missing_sources[source_type] = int(str(missing_sources.get(source_type, 0))) + 1
            responses += int(not usage.usage_only)
            model["responses"] = int(str(model["responses"])) + int(not usage.usage_only)
            trails.add(str(usage.event.trail_id))
            period = bucket_start(usage.event.timestamp, bucket).isoformat()
            point = trend.setdefault(
                period,
                {
                    "timestamp": period,
                    "responses": 0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "total_tokens": 0,
                    "token_records": 0,
                    "estimated_cost_usd": None,
                },
            )
            point["responses"] = int(str(point["responses"])) + int(not usage.usage_only)
            for field, value in (
                ("input_tokens", usage.input),
                ("output_tokens", usage.output),
                ("total_tokens", usage.total),
            ):
                if value is not None:
                    model[field] = int(str(model[field])) + value
                    point[field] = int(str(point[field])) + value
            model["input_records"] = int(str(model["input_records"])) + int(usage.input is not None)
            model["output_records"] = int(str(model["output_records"])) + int(
                usage.output is not None
            )
            for field, value, count_field in (
                ("cached_input_tokens", usage.cached, "cached_input_records"),
                ("reasoning_tokens", usage.reasoning, "reasoning_records"),
            ):
                if value is not None:
                    model[field] = int(str(model[field])) + value
                    model[count_field] = int(str(model[count_field])) + 1
            input_sum += usage.input or 0
            output_sum += usage.output or 0
            total_sum += usage.total or 0
            input_records += int(usage.input is not None)
            output_records += int(usage.output is not None)
            invalid += int(usage.invalid)
            model["invalid_usage_records"] = int(str(model["invalid_usage_records"])) + int(
                usage.invalid
            )
            if usage.total is not None:
                token_records += 1
                model["token_records"] = int(str(model["token_records"])) + 1
                point["token_records"] = int(str(point["token_records"])) + 1
            cost, basis = estimate(usage, overrides)
            rate_basis = model["rate_basis"]
            assert isinstance(rate_basis, list)
            if basis not in rate_basis:
                rate_basis.append(basis)
            if cost is not None:
                priced_records += 1
                costs[model_key] += cost
                period_costs[period] += cost
                model["priced_records"] = int(str(model["priced_records"])) + 1
                model["estimated_cost_usd"] = money(costs[model_key])
                point["estimated_cost_usd"] = money(period_costs[period])
        if len(models) > 200 or len(trend) > 500:
            raise ValueError(
                "Too many models or chart buckets; narrow the time window or use larger buckets"
            )
        model_list = sorted(
            models.values(), key=lambda row: (-int(str(row["responses"])), str(row["model"]))
        )
        for model in model_list:
            if not model["input_records"]:
                model["input_tokens"] = None
            if not model["output_records"]:
                model["output_tokens"] = None
            if not model["token_records"]:
                model["total_tokens"] = None
            if not model["cached_input_records"]:
                model["cached_input_tokens"] = None
            if not model["reasoning_records"]:
                model["reasoning_tokens"] = None
            observations = int(str(model["usage_observations"]))
            model["missing_token_records"] = observations - int(str(model["token_records"]))
            model["unpriced_records"] = observations - int(str(model["priced_records"]))
            model["missing_usage_records"] = observations - int(
                str(model["reported_usage_records"])
            )
        checkpoint_total = Decimal(0)
        for checkpoint in checkpoints.values():
            amount = checkpoint.attributes.get("premium_requests_total")
            if (
                isinstance(amount, (int, float))
                and not isinstance(amount, bool)
                and math.isfinite(amount)
                and 0 <= amount <= 10**15
            ):
                checkpoint_total += Decimal(str(amount))
        return {
            "summary": {
                "responses": responses,
                "usage_observations": len(records),
                "models": len(models),
                "trails": len(trails),
                "reported_input_tokens": input_sum if input_records else None,
                "reported_output_tokens": output_sum if output_records else None,
                "reported_total_tokens": total_sum if token_records else None,
                "token_records": token_records,
                "missing_token_records": len(records) - token_records,
                "invalid_usage_records": invalid,
                "priced_records": priced_records,
                "unpriced_records": len(records) - priced_records,
                "estimated_cost_usd": money(sum(costs.values(), Decimal(0)))
                if priced_records
                else None,
            },
            "models": [row for row in model_list],
            "cumulative_usage": self.session_report(list(session_snapshots.values())),
            "turn_usage": self.turn_report(
                list(turn_snapshots.values()), list(credit_snapshots.values())
            ),
            "trend": [trend[key] for key in sorted(trend)],
            "bucket": bucket,
            "window": {"after": start, "before": end, "resolved_at": anchor.isoformat()},
            "subscription": {
                "sessions": len(checkpoints),
                "latest_premium_requests_total": float(checkpoint_total) if checkpoints else None,
                "scope": (
                    "Latest cumulative session counters in the window; "
                    "not spending or per-window token usage"
                ),
            },
            "pricing": {
                "verified_at": price_catalog()["verified_at"],
                "currency": "USD",
                "scope": price_catalog()["scope"],
            },
            "notice": (
                "Recorded responses are not a guarantee of one model call each. "
                "Headlines and token/cost charts use reported per-call data only; "
                "cumulative session snapshots are separate. "
                "Missing usage/rates are not zero. Independent capture sources may overlap; "
                "filter by source instead of assuming billing-call deduplication. "
                "Estimates use the selected current rate snapshot, not historical invoices, "
                "Copilot estimates use verified model API-equivalent rates, not Copilot charges, "
                "and exclude "
                "subscriptions, non-token fees and unsupported pricing modes."
            ),
        }
