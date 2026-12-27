"""Read-only collectors for common AI coding CLI transcript stores.

Claude Code (``~/.claude/projects``), Codex (``~/.codex/sessions``) and
Gemini CLI (``~/.gemini/tmp``) transcript files are imported with the same
bounded, freshness-gated pattern as the Pi collector. Everything captured is
evidence the CLI wrote about its own session; it is not independent
observation of model calls or tool execution.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import sqlite3
import sys
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import JsonValue

from sitrails.capture import (
    CaptureFormatError,
    bounded_payload,
    identified,
    object_value,
    relation,
    string_value,
    timestamp,
)
from sitrails.collector import IDLE_POLL_SECONDS
from sitrails.copilot import (
    MAX_EVENTS,
    MAX_FILES,
    MAX_SESSION_AGE_DAYS,
    MAX_SESSION_AGE_SECONDS,
    MAX_SESSION_BYTES,
    log_entries,
    read_session,
)
from sitrails.models import Actor, Event, Evidence, Relationship, Source, Status, TrailImport, now
from sitrails.redaction import parse_json, sanitize
from sitrails.storage import Store, canonical

logger = logging.getLogger("sitrails")
RECENT_SECONDS = 300
MAX_DISCOVERY_ENTRIES = 10000
MAX_DISCOVERY_DEPTH = 5
RETRY_INITIAL_SECONDS = 5.0
RETRY_MAX_SECONDS = 300.0
MAX_CACHED_EVENTS = 20000
MAX_CONFIG_BYTES = 8 * 1024 * 1024
MAX_MCP_SERVERS = 100

CachedEvent = tuple[UUID, Literal["metadata_only", "oversized"] | None]


@dataclass(frozen=True)
class _ScanRetry:
    signature: tuple[int, int, int, int] | None
    delay: float
    retry_at: float


@dataclass(frozen=True)
class _SnapshotCache:
    prefix_size: int
    prefix_mac: bytes
    policy: tuple[bool, int, str]
    events: tuple[CachedEvent, ...]


def _counter(value: JsonValue) -> int:
    return value if type(value) is int and 0 <= value <= 10**12 else -1


def _walk(
    root: Path,
    suffixes: tuple[str, ...],
    *,
    match: Callable[[str], bool] | None = None,
) -> list[Path]:
    """Bounded recursive listing of regular files under a non-symlinked root."""
    if root.is_symlink():
        raise CaptureFormatError("Symlinked discovery root is not supported")
    if not root.is_dir():
        return []
    paths: list[Path] = []
    pending: list[tuple[Path, int]] = [(root, 0)]
    seen = 0
    while pending:
        current, depth = pending.pop()
        try:
            with os.scandir(current) as directory:
                entries = list(directory)
        except OSError:
            raise CaptureFormatError("Unable to list a discovery directory") from None
        for entry in entries:
            seen += 1
            if seen > MAX_DISCOVERY_ENTRIES:
                raise CaptureFormatError("Discovery exceeds the 10000-entry limit")
            if entry.is_symlink():
                continue
            if entry.is_dir(follow_symlinks=False):
                if depth + 1 < MAX_DISCOVERY_DEPTH:
                    pending.append((Path(entry.path), depth + 1))
            elif (
                entry.is_file(follow_symlinks=False)
                and any(entry.name.endswith(suffix) for suffix in suffixes)
                and (match is None or match(entry.name))
            ):
                paths.append(Path(entry.path))
                if len(paths) > MAX_FILES:
                    raise CaptureFormatError("Discovery exceeds the 1000-file limit")
    return sorted(paths)


def _check_store_overlap(store: Store, root: Path) -> None:
    source = root.resolve()
    home = store.home.resolve()
    if home == source or home.is_relative_to(source) or source.is_relative_to(home):
        raise CaptureFormatError("Recorder storage overlaps the discovered source")


class _TrailBuilder:
    """Deterministic event builder mirroring the Pi collector's identity rules."""

    def __init__(
        self,
        trail: UUID,
        source: Source,
        agent: str,
        capture_content: bool,
        max_body_bytes: int,
        cached: tuple[CachedEvent, ...] = (),
        generated: list[CachedEvent] | None = None,
    ):
        self.trail = trail
        self.source = source
        self.agent = agent
        self.capture_content = capture_content
        self.max_body_bytes = max_body_bytes
        self.cached = cached
        self.generated = generated
        self.events: list[tuple[Event, JsonValue]] = []

    def add(
        self,
        kind: str,
        subject: str,
        at: datetime,
        actor: Actor,
        attributes: dict[str, JsonValue],
        payload: JsonValue,
        key: str,
        status: Status = "ok",
    ) -> Event:
        event = Event(
            trail_id=self.trail, timestamp=at, source=self.source, actor=actor, kind=kind,
            subject=subject, evidence=Evidence(type="reported"), status=status,
            attributes={
                "agent": self.agent, "timestamp_source": "session_log",
                "original_event_id": key, **attributes,
            },
        )
        if len(self.events) < len(self.cached):
            event_id, capture = self.cached[len(self.events)]
            if capture is not None:
                event = event.model_copy(update={
                    "attributes": {**event.attributes, "capture": capture},
                })
                payload = None
            event = event.model_copy(update={"event_id": event_id})
        else:
            event, payload = bounded_payload(
                event, payload, self.capture_content, self.max_body_bytes,
            )
            event = identified(event, payload, key)
        if self.generated is not None:
            capture_value = event.attributes.get("capture")
            if capture_value == "metadata_only":
                capture = "metadata_only"
            elif capture_value == "oversized":
                capture = "oversized"
            else:
                capture = None
            self.generated.append((event.event_id, capture))
        self.events.append((event, payload))
        if len(self.events) > MAX_EVENTS:
            raise CaptureFormatError("CLI session exceeds the 10000-event limit")
        return event


def _text_blocks(blocks: JsonValue, *, types: frozenset[str] = frozenset({"text"})) -> JsonValue:
    if not isinstance(blocks, list):
        raise CaptureFormatError("Invalid CLI message content")
    return [
        text for block in blocks
        if isinstance(block, dict) and block.get("type") in types
        and isinstance(text := block.get("text"), str)
    ]


# ---------------------------------------------------------------------------
# Claude Code
# ---------------------------------------------------------------------------

def normalize_claude(
    path: Path,
    raw: bytes,
    capture_content: bool,
    max_body_bytes: int,
    *,
    cached: tuple[CachedEvent, ...] = (),
    generated: list[CachedEvent] | None = None,
    **_extra: JsonValue,
) -> tuple[TrailImport, int]:
    records, _partial = log_entries(raw)
    session = next(
        (
            record["sessionId"] for record in records
            if isinstance(record.get("sessionId"), str) and record["sessionId"]
        ),
        str(path),
    )
    trail = uuid5(NAMESPACE_URL, f"sitrails:claude-code:{session}")
    source = Source(
        type="claude_code_session", name="Claude Code session", instance=str(path),
    )
    builder = _TrailBuilder(
        trail, source, "Claude Code", capture_content, max_body_bytes, cached, generated,
    )
    edges: list[Relationship] = []
    entry_events: dict[str, Event] = {}
    tool_events: dict[str, Event] = {}
    omitted = 0
    requests = 0
    model = "Not reported"
    created: datetime | None = None
    latest = created
    for record in records:
        kind = record.get("type")
        if kind not in {"user", "assistant"}:
            omitted += 1
            continue
        message = object_value(record.get("message"))
        at = timestamp(record.get("timestamp"))
        created = created or at
        latest = max(latest or at, at)
        identity = record.get("uuid")
        key = (
            f"entry:{string_value(identity)}"
            if isinstance(identity, str) and identity
            else "entry:sha:" + hashlib.sha256(canonical(record)).hexdigest()[:32]
        )
        parent = record.get("parentUuid")
        content = message.get("content")
        blocks = content if isinstance(content, list) else []
        primary: Event | None = None
        if kind == "user":
            if isinstance(content, str):
                requests += 1
                primary = builder.add(
                    "user.message", "User request", at, Actor(type="human", name="User"),
                    {}, {"content": content}, key,
                )
            else:
                texts: list[JsonValue] = []
                results = 0
                for block in blocks:
                    if not isinstance(block, dict):
                        continue
                    if block.get("type") == "text" and isinstance(block.get("text"), str):
                        texts.append(block["text"])
                    elif block.get("type") == "tool_result":
                        call_id = block.get("tool_use_id")
                        if not isinstance(call_id, str) or not call_id:
                            omitted += 1
                            continue
                        declared = tool_events.get(call_id)
                        result_content = block.get("content")
                        event = builder.add(
                            "tool.completed", "Reported tool result", at,
                            Actor(type="tool", name=(
                                declared.actor.name if declared is not None else "Tool"
                            )),
                            {"tool_call_id": call_id},
                            {"content": result_content
                             if isinstance(result_content, (str, list)) else None},
                            f"{key}:tool-result:{call_id}",
                            "error" if block.get("is_error") is True else "ok",
                        )
                        if declared is not None:
                            edges.append(relation(event, declared, "derived_from"))
                        results += 1
                if texts or not results:
                    requests += 1
                    primary = builder.add(
                        "user.message", "User request", at, Actor(type="human", name="User"),
                        {}, {"content": texts}, key,
                    )
        else:
            reported_model = message.get("model")
            if isinstance(reported_model, str) and reported_model:
                model = string_value(reported_model)
            for block in blocks:
                if not isinstance(block, dict):
                    omitted += 1
                    continue
                block_type = block.get("type")
                if block_type == "text":
                    primary = builder.add(
                        "assistant.message", "Claude response", at,
                        Actor(type="agent", name="Claude"),
                        {"model": model, "provider": "anthropic"},
                        {"content": _text_blocks([block])}, key,
                    )
                elif block_type in {"tool_use", "server_tool_use", "mcp_tool_use"}:
                    name = block.get("name")
                    call_id = block.get("id")
                    if not isinstance(name, str) or not name or not isinstance(call_id, str):
                        omitted += 1
                        continue
                    arguments = block.get("input")
                    tool = builder.add(
                        "tool.declared", "Reported tool call", at,
                        Actor(type="tool", name=string_value(name)),
                        {"model": model, "tool_call_id": call_id, "tool_name": name},
                        {"arguments": arguments if isinstance(arguments, dict) else None},
                        f"{key}:tool:{call_id}",
                    )
                    if primary is not None:
                        edges.append(relation(tool, primary, "derived_from"))
                    tool_events[call_id] = tool
                else:
                    omitted += 1
            usage = message.get("usage")
            if isinstance(usage, dict):
                counters: dict[str, JsonValue] = {}
                for source_key in (
                    "input_tokens",
                    "output_tokens",
                    "cache_read_input_tokens",
                    "cache_creation_input_tokens",
                ):
                    value = usage.get(source_key)
                    if value is not None:
                        counters[source_key] = _counter(value)
                creation = usage.get("cache_creation")
                if isinstance(creation, dict):
                    counters["cache_creation"] = {
                        "ephemeral_5m_input_tokens": _counter(
                            creation.get("ephemeral_5m_input_tokens")
                        ),
                        "ephemeral_1h_input_tokens": _counter(
                            creation.get("ephemeral_1h_input_tokens")
                        ),
                    }
                if counters:
                    usage_event = builder.add(
                        "usage.reported", "Claude-reported model usage", at,
                        Actor(type="agent", name="Claude"),
                        {"model": model, "provider": "anthropic", "usage": counters,
                         "usage_evidence": "reported"},
                        None, f"{key}:usage",
                    )
                    if primary is not None:
                        edges.append(relation(usage_event, primary, "derived_from"))
        if primary is not None:
            entry_events[key] = primary
        if isinstance(parent, str) and parent:
            ancestor = entry_events.get(f"entry:{parent}")
            if ancestor is not None and primary is not None:
                edges.append(relation(primary, ancestor, "references"))
    return (
        TrailImport(
            trail, builder.events, edges, "ok", requests, model,
            created or now(), latest or now(),
        ),
        omitted,
    )


def discover_claude(root: Path | None = None) -> list[Path]:
    base = root if root is not None else Path.home() / ".claude" / "projects"
    return _walk(base, (".jsonl",))


# ---------------------------------------------------------------------------
# Codex
# ---------------------------------------------------------------------------

def read_cli_source(path: Path) -> bytes:
    raw = read_session(path)
    if not path.name.endswith(".zst"):
        return raw
    try:
        import zstandard
    except ImportError:
        raise CaptureFormatError(
            "Compressed Codex rollout requires the zstandard reader"
        ) from None
    try:
        data = zstandard.ZstdDecompressor().decompress(raw, max_output_size=MAX_SESSION_BYTES)
    except (ValueError, zstandard.ZstdError):
        raise CaptureFormatError("Malformed compressed Codex rollout") from None
    if len(data) > MAX_SESSION_BYTES:
        raise CaptureFormatError(
            f"Codex session file exceeds the {MAX_SESSION_BYTES // (1024 * 1024)} MiB read limit"
        )
    return data


def normalize_codex(
    path: Path,
    raw: bytes,
    capture_content: bool,
    max_body_bytes: int,
    *,
    cached: tuple[CachedEvent, ...] = (),
    generated: list[CachedEvent] | None = None,
    **_extra: JsonValue,
) -> tuple[TrailImport, int]:
    records, _partial = log_entries(raw)
    session = ""
    created: datetime | None = None
    for record in records:
        if record.get("type") != "session_meta":
            continue
        meta = object_value(record.get("payload"))
        for key in ("session_id", "id"):
            value = meta.get(key)
            if isinstance(value, str) and value and not session:
                session = value
        try:
            created = timestamp(meta.get("timestamp") or record.get("timestamp"))
        except CaptureFormatError:
            created = None
        break
    if not created:
        for record in records:
            try:
                created = timestamp(record.get("timestamp"))
                break
            except CaptureFormatError:
                continue
    trail = uuid5(NAMESPACE_URL, f"sitrails:codex:{session or path}")
    source = Source(type="codex_session", name="Codex session", instance=str(path))
    builder = _TrailBuilder(
        trail, source, "Codex", capture_content, max_body_bytes, cached, generated,
    )
    edges: list[Relationship] = []
    tool_events: dict[str, Event] = {}
    omitted = 0
    requests = 0
    model = "Not reported"
    provider: str | None = None
    latest = created
    for record in records:
        at = timestamp(record.get("timestamp"))
        latest = max(latest or at, at)
        record_type = record.get("type")
        payload = record.get("payload")
        if record_type == "response_item" and isinstance(payload, dict):
            item_type = payload.get("type")
            identity = payload.get("id")
            key = (
                f"entry:{string_value(identity)}"
                if isinstance(identity, str) and identity
                else "entry:sha:" + hashlib.sha256(canonical(payload)).hexdigest()[:32]
            )
            if item_type == "message":
                role = payload.get("role")
                if role == "user":
                    requests += 1
                    builder.add(
                        "user.message", "User request", at, Actor(type="human", name="User"),
                        {}, {"content": _text_blocks(
                            payload.get("content"),
                            types=frozenset({"input_text", "output_text", "text"}),
                        )}, key,
                    )
                elif role == "assistant":
                    builder.add(
                        "assistant.message", "Codex response", at,
                        Actor(type="agent", name="Codex"),
                        {"model": model, **({"provider": provider} if provider else {})},
                        {"content": _text_blocks(
                            payload.get("content"),
                            types=frozenset({"input_text", "output_text", "text"}),
                        )}, key,
                    )
                else:
                    omitted += 1
                continue
            if item_type in {"function_call", "custom_tool_call", "local_shell_call"}:
                call_id = payload.get("call_id")
                name = payload.get("name") or item_type
                if not isinstance(call_id, str) or not call_id:
                    omitted += 1
                    continue
                arguments: dict[str, JsonValue] = {}
                for source_key in ("arguments", "input", "command"):
                    value = payload.get(source_key)
                    if isinstance(value, (str, dict)) and value:
                        arguments[source_key] = value
                tool = builder.add(
                    "tool.declared", "Reported tool call", at,
                    Actor(type="tool", name=string_value(str(name))),
                    {"tool_call_id": call_id, "tool_name": str(name)},
                    {"arguments": arguments or None}, f"{key}:tool",
                )
                tool_events[call_id] = tool
                continue
            if item_type in {"function_call_output", "custom_tool_call_output"}:
                call_id = payload.get("call_id")
                output = payload.get("output")
                if not isinstance(call_id, str) or not call_id:
                    omitted += 1
                    continue
                declared = tool_events.get(call_id)
                event = builder.add(
                    "tool.completed", "Reported tool result", at,
                    Actor(type="tool", name=(
                        declared.actor.name if declared is not None else "Tool"
                    )),
                    {"tool_call_id": call_id},
                    {"content": output if isinstance(output, (str, list)) else None},
                    f"{key}:output",
                )
                if declared is not None:
                    edges.append(relation(event, declared, "derived_from"))
                continue
            omitted += 1
            continue
        if record_type == "event_msg" and isinstance(payload, dict):
            if payload.get("type") == "thread_settings_applied":
                settings = payload.get("thread_settings")
                if isinstance(settings, dict):
                    if isinstance(settings.get("model"), str):
                        model = string_value(settings["model"])
                    if settings.get("model_provider_id") in {"openai", "anthropic", "google"}:
                        provider = str(settings["model_provider_id"])
                continue
            if payload.get("type") == "token_count":
                info = payload.get("info")
                totals = info.get("total_token_usage") if isinstance(info, dict) else None
                if not isinstance(totals, dict):
                    omitted += 1
                    continue
                usage: dict[str, JsonValue] = {}
                for source_key, target_key in (
                    ("input_tokens", "input_tokens"),
                    ("output_tokens", "output_tokens"),
                    ("cached_input_tokens", "cached_input_tokens"),
                    ("reasoning_output_tokens", "reasoning_tokens"),
                ):
                    value = totals.get(source_key)
                    if value is not None:
                        usage[target_key] = _counter(value)
                # Codex reports a total that includes reasoning output; the
                # normalized counters stay consistent and the reported total is
                # kept separately as a labeled receipt.
                reported_total = totals.get("total_tokens")
                builder.add(
                    "usage.session", "Codex-reported cumulative usage", at,
                    Actor(type="agent", name="Codex"),
                    {"model": model, "usage": usage, "usage_evidence": "reported",
                     "usage_scope": "cumulative_session_model",
                     "usage_basis": "cumulative_snapshot",
                     **({"reported_total_tokens": _counter(reported_total)}
                        if reported_total is not None else {}),
                     **({"provider": provider} if provider else {})},
                    None, f"usage:{hashlib.sha256(canonical(record)).hexdigest()[:32]}",
                )
                continue
            omitted += 1
            continue
        omitted += 1
    return (
        TrailImport(
            trail, builder.events, edges, "ok", requests, model,
            created or now(), latest or now(),
        ),
        omitted,
    )


def discover_codex(root: Path | None = None) -> list[Path]:
    base = root if root is not None else Path.home() / ".codex" / "sessions"
    return _walk(base, (".jsonl", ".jsonl.zst"))


# ---------------------------------------------------------------------------
# Gemini CLI
# ---------------------------------------------------------------------------

def _normalize_gemini_log(
    path: Path,
    entries: list[dict[str, JsonValue]],
    capture_content: bool,
    max_body_bytes: int,
    prefixes: list[str],
    cached: tuple[CachedEvent, ...],
    generated: list[CachedEvent] | None,
) -> tuple[TrailImport, int]:
    trail = uuid5(NAMESPACE_URL, f"sitrails:gemini-cli:{path}")
    source = Source(
        type="gemini_cli_session", name="Gemini CLI chat log", instance=str(path),
    )
    builder = _TrailBuilder(
        trail, source, "Gemini CLI", capture_content, max_body_bytes, cached, generated,
    )
    omitted = 0
    requests = 0
    created: datetime | None = None
    latest = created
    for index, entry in enumerate(entries):
        session_id = entry.get("sessionId")
        if (
            entry.get("type") != "user"
            or not isinstance(entry.get("message"), str)
            or not isinstance(session_id, str)
            or any(session_id.startswith(prefix) for prefix in prefixes)
        ):
            omitted += 1
            continue
        at = timestamp(entry.get("timestamp"))
        created = created or at
        latest = max(latest or at, at)
        message_id = entry.get("messageId")
        key = (
            f"entry:{session_id}:{message_id}" if type(message_id) is int else f"entry:{index}"
        )
        requests += 1
        builder.add(
            "user.message", "User request", at, Actor(type="human", name="User"),
            {"session_id": session_id}, {"content": entry["message"]}, key,
        )
    if not builder.events:
        return (
            TrailImport(
                trail, [], [], "ok", 0, "Not reported", created or now(), latest or now(),
            ),
            omitted,
        )
    return (
        TrailImport(
            trail, builder.events, [], "ok", requests, "Not reported",
            created or now(), latest or now(),
        ),
        omitted,
    )


def _normalize_gemini_session(
    path: Path,
    document: dict[str, JsonValue],
    capture_content: bool,
    max_body_bytes: int,
    cached: tuple[CachedEvent, ...],
    generated: list[CachedEvent] | None,
) -> tuple[TrailImport, int]:
    session = document.get("sessionId")
    trail = uuid5(
        NAMESPACE_URL,
        f"sitrails:gemini-cli:{session if isinstance(session, str) and session else path}",
    )
    source = Source(
        type="gemini_cli_session", name="Gemini CLI session", instance=str(path),
    )
    builder = _TrailBuilder(
        trail, source, "Gemini CLI", capture_content, max_body_bytes, cached, generated,
    )
    edges: list[Relationship] = []
    messages = document.get("messages")
    if not isinstance(messages, list):
        raise CaptureFormatError("Gemini CLI session has no message list")
    omitted = 0
    requests = 0
    model = "Not reported"
    try:
        created = timestamp(document.get("startTime"))
    except CaptureFormatError:
        created = None
    latest = created
    for index, message in enumerate(messages):
        item = object_value(message)
        at = timestamp(item.get("timestamp"))
        created = created or at
        latest = max(latest or at, at)
        identity = item.get("id")
        key = (
            f"entry:{string_value(identity)}"
            if isinstance(identity, str) and identity
            else f"entry:{index}"
        )
        content = item.get("content")
        if item.get("type") == "user":
            requests += 1
            builder.add(
                "user.message", "User request", at, Actor(type="human", name="User"),
                {}, {"content": content if isinstance(content, str) else ""}, key,
            )
        elif item.get("type") == "gemini":
            reported_model = item.get("model")
            if isinstance(reported_model, str) and reported_model:
                model = string_value(reported_model)
            response = builder.add(
                "assistant.message", "Gemini response", at,
                Actor(type="agent", name="Gemini"),
                {"model": model, "provider": "google"},
                {"content": content if isinstance(content, str) else ""}, key,
            )
            tokens = item.get("tokens")
            if isinstance(tokens, dict):
                usage: dict[str, JsonValue] = {}
                for source_key, target_key in (
                    ("input", "input_tokens"), ("output", "output_tokens"),
                    ("cached", "cached_input_tokens"), ("thoughts", "reasoning_tokens"),
                    ("total", "total_tokens"),
                ):
                    value = tokens.get(source_key)
                    if value is not None:
                        usage[target_key] = _counter(value)
                if usage:
                    usage_event = builder.add(
                        "usage.reported", "Gemini-reported model usage", at,
                        Actor(type="agent", name="Gemini"),
                        {"model": model, "provider": "google", "usage": usage,
                         "usage_evidence": "reported"},
                        None, f"{key}:usage",
                    )
                    edges.append(relation(usage_event, response, "derived_from"))
            tool_calls = item.get("toolCalls")
            if isinstance(tool_calls, list):
                for call in tool_calls:
                    if not isinstance(call, dict):
                        omitted += 1
                        continue
                    name = call.get("name") or call.get("displayName")
                    call_id = call.get("id")
                    if not isinstance(name, str) or not name or not isinstance(call_id, str):
                        omitted += 1
                        continue
                    arguments = call.get("args")
                    tool = builder.add(
                        "tool.declared", "Reported tool call", at,
                        Actor(type="tool", name=string_value(name)),
                        {"model": model, "tool_call_id": call_id, "tool_name": name},
                        {"arguments": arguments if isinstance(arguments, dict) else None},
                        f"{key}:tool:{call_id}",
                    )
                    edges.append(relation(tool, response, "derived_from"))
        else:
            omitted += 1
    return (
        TrailImport(
            trail, builder.events, edges, "ok", requests, model,
            created or now(), latest or now(),
        ),
        omitted,
    )


def normalize_gemini(
    path: Path,
    raw: bytes,
    capture_content: bool,
    max_body_bytes: int,
    *,
    cached: tuple[CachedEvent, ...] = (),
    generated: list[CachedEvent] | None = None,
    context: JsonValue = None,
    **_extra: JsonValue,
) -> tuple[TrailImport, int]:
    prefixes = [
        value for value in context if isinstance(value, str)
    ] if isinstance(context, list) else []
    try:
        parsed = parse_json(raw)
    except (ValueError, UnicodeError, RecursionError):
        raise CaptureFormatError("Malformed Gemini CLI store file") from None
    if isinstance(parsed, dict):
        return _normalize_gemini_session(
            path, parsed, capture_content, max_body_bytes, cached, generated,
        )
    if isinstance(parsed, list):
        return _normalize_gemini_log(
            path, [object_value(item) for item in parsed],
            capture_content, max_body_bytes, prefixes, cached, generated,
        )
    raise CaptureFormatError("Gemini CLI store file is not a JSON document")


def _session_prefixes(path: Path) -> str | None:
    prefix = path.stem.rsplit("-", 1)[-1]
    if len(prefix) == 8 and all(character in "0123456789abcdef" for character in prefix):
        return prefix
    return None


def discover_gemini(root: Path | None = None) -> list[Path]:
    base = root if root is not None else Path.home() / ".gemini" / "tmp"
    if base.is_symlink():
        raise CaptureFormatError("Symlinked Gemini discovery root is not supported")
    if not base.is_dir():
        return []
    paths: list[Path] = []
    seen = 0
    for directory in sorted(base.iterdir()):
        seen += 1
        if seen > MAX_DISCOVERY_ENTRIES:
            raise CaptureFormatError("Gemini discovery exceeds the entry limit")
        if directory.is_symlink() or not directory.is_dir():
            continue
        chats = directory / "chats"
        if chats.is_dir() and not chats.is_symlink():
            paths.extend(_walk(
                chats, (".json",), match=lambda name: name.startswith("session-"),
            ))
        log = directory / "logs.json"
        if log.is_file() and not log.is_symlink():
            paths.append(log)
        if len(paths) > MAX_FILES:
            raise CaptureFormatError("Gemini discovery exceeds the 1000-file limit")
    return sorted(paths)


def gemini_context(paths: list[Path]) -> list[JsonValue]:
    prefixes: list[str] = []
    for path in paths:
        if path.parent.name == "chats":
            prefix = _session_prefixes(path)
            if prefix is not None:
                prefixes.append(prefix)
    result: list[JsonValue] = [value for value in sorted(set(prefixes))]
    return result


# ---------------------------------------------------------------------------
# Shared collector
# ---------------------------------------------------------------------------

Normalize = Callable[..., tuple[TrailImport, int]]


def _jsonl_partial(raw: bytes) -> bool:
    return not raw.endswith(b"\n")


def _never_partial(raw: bytes) -> bool:
    return False


class CliSessionCollector:
    """Bounded, freshness-gated importer for one CLI transcript store."""

    def __init__(
        self,
        store: Store,
        capture_content: bool,
        max_body_bytes: int,
        *,
        label: str,
        discover: Callable[[], list[Path]],
        normalize: Normalize,
        read: Callable[[Path], bytes] = read_cli_source,
        context: Callable[[list[Path]], JsonValue] | None = None,
        partial: Callable[[bytes], bool] = _jsonl_partial,
        on_session_update: Callable[[TrailImport], None] | None = None,
    ):
        self.store = store
        self.capture_content = capture_content
        self.max_body_bytes = max_body_bytes
        self.label = label
        self.discover_store = discover
        self.normalize_session = normalize
        self.read_source = read
        self.context_store = context
        self.partial_raw = partial
        self.on_session_update = on_session_update
        self.since = time.time() - RECENT_SECONDS
        self.status = "searching"
        self.errors: list[str] = []
        self.files = 0
        self.imported_events = 0
        self.partial_files = 0
        self.omitted_entries = 0
        self.last_scan: str | None = None
        self._signatures: dict[Path, tuple[int, int, int, int]] = {}
        self._omitted: dict[Path, int] = {}
        self._partials: set[Path] = set()
        self._failures: dict[Path, str] = {}
        self._retries: dict[Path, _ScanRetry] = {}
        self._cache_key = secrets.token_bytes(32)
        self._cache: OrderedDict[Path, _SnapshotCache] = OrderedDict()
        self._cached_events = 0

    def _forget_cache(self, path: Path) -> None:
        old = self._cache.pop(path, None)
        if old is not None:
            self._cached_events -= len(old.events)

    def _remember_cache(self, path: Path, value: _SnapshotCache) -> None:
        self._forget_cache(path)
        while self._cache and self._cached_events + len(value.events) > MAX_CACHED_EVENTS:
            self._forget_cache(next(iter(self._cache)))
        if len(value.events) <= MAX_CACHED_EVENTS:
            self._cache[path] = value
            self._cached_events += len(value.events)

    def _eligible(self) -> tuple[list[Path], JsonValue]:
        paths = self.discover_store()
        if paths:
            _check_store_overlap(self.store, paths[0].parent)
        context = self.context_store(paths) if self.context_store is not None else None
        eligible = []
        cutoff = time.time() - MAX_SESSION_AGE_SECONDS
        for path in paths:
            info = path.stat(follow_symlinks=False)
            if info.st_mtime >= cutoff and (
                info.st_mtime >= self.since or path in self._signatures
                or path in self._failures
            ):
                eligible.append(path)
        return eligible, context

    def scan(self) -> None:
        with self.store._temporary_policy_lock:
            self._scan()

    def _scan(self) -> None:
        try:
            eligible, context = self._eligible()
            policy = canonical(context).decode() if context is not None else ""
            self.files = len(eligible)
            for vanished in (set(self._signatures) | set(self._failures)) - set(eligible):
                self._signatures.pop(vanished, None)
                self._omitted.pop(vanished, None)
                self._partials.discard(vanished)
                self._failures.pop(vanished, None)
                self._retries.pop(vanished, None)
                self._forget_cache(vanished)
            for path in eligible:
                signature = None
                retry = self._retries.get(path)
                try:
                    info = path.stat(follow_symlinks=False)
                    signature = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)
                    if (
                        self._signatures.get(path) == signature and path not in self._failures
                    ) or (
                        retry is not None and retry.signature == signature
                        and time.monotonic() < retry.retry_at
                    ):
                        continue
                    raw = self.read_source(path)
                    after = path.stat(follow_symlinks=False)
                    if signature != (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_size):
                        raise CaptureFormatError("Session file changed while reading; retrying")
                    cached = self._cache.get(path)
                    previous: tuple[CachedEvent, ...] = ()
                    # Positional identities are reusable only for an unchanged complete prefix.
                    if (
                        cached is not None
                        and cached.policy == (self.capture_content, self.max_body_bytes, policy)
                        and cached.prefix_size <= len(raw)
                        and hmac.compare_digest(
                            cached.prefix_mac,
                            hmac.digest(
                                self._cache_key, memoryview(raw)[:cached.prefix_size], "sha256",
                            ),
                        )
                    ):
                        previous = cached.events
                    generated: list[CachedEvent] = []
                    batch, omitted = self.normalize_session(
                        path, raw, self.capture_content, self.max_body_bytes,
                        cached=previous, generated=generated, context=context,
                    )
                    if batch.events:
                        self.imported_events += self.store.import_session(batch)
                        if self.on_session_update is not None:
                            self.on_session_update(self.store.filter_recorded_preview(batch))
                    self._signatures[path] = signature
                    self._omitted[path] = omitted
                    if self.partial_raw(raw):
                        self._partials.add(path)
                    else:
                        self._partials.discard(path)
                    self._failures.pop(path, None)
                    self._retries.pop(path, None)
                    complete_size = raw.rfind(b"\n") + 1 if raw.endswith(b"\n") else len(raw)
                    self._remember_cache(path, _SnapshotCache(
                        complete_size if complete_size else len(raw),
                        hmac.digest(
                            self._cache_key, memoryview(raw)[:complete_size or len(raw)],
                            "sha256",
                        ),
                        (self.capture_content, self.max_body_bytes, policy),
                        tuple(generated),
                    ))
                except (OSError, ValueError, sqlite3.Error) as exc:
                    message = str(exc) if isinstance(exc, CaptureFormatError) else (
                        f"Unable to read or persist session ({type(exc).__name__})"
                    )
                    if self._failures.get(path) != message:
                        logger.warning("CLI collection: %s", message)
                    self._failures[path] = message
                    delay = (
                        min(retry.delay * 2, RETRY_MAX_SECONDS)
                        if retry is not None and retry.signature == signature
                        else RETRY_INITIAL_SECONDS
                    )
                    self._retries[path] = _ScanRetry(signature, delay, time.monotonic() + delay)
            self.errors = sorted(set(self._failures.values()))[:20]
            self.partial_files = len(self._partials)
            self.omitted_entries = sum(self._omitted.values())
            self.status = (
                "degraded" if self.errors else "waiting_for_write" if self.partial_files
                else "watching" if self.files else "searching"
            )
        except (OSError, ValueError, sqlite3.Error) as exc:
            message = str(exc) if isinstance(exc, CaptureFormatError) else (
                f"Unable to discover sessions ({type(exc).__name__})"
            )
            logger.warning("CLI discovery: %s", message)
            self.status = "degraded"
            self.errors = [message]
        self.last_scan = now().isoformat()

    def disclosure(self) -> dict[str, JsonValue]:
        value = sanitize({
            "enabled": True, "collector": self.label, "status": self.status,
            "files": self.files, "imported_events": self.imported_events,
            "partial_files": self.partial_files, "omitted_entries": self.omitted_entries,
            "errors": [error for error in self.errors], "last_scan": self.last_scan,
            "poll_seconds": IDLE_POLL_SECONDS, "recent_seconds": RECENT_SECONDS,
            "max_session_age_days": MAX_SESSION_AGE_DAYS,
        }).value
        assert isinstance(value, dict)
        return value


def claude_code_collector(
    store: Store,
    capture_content: bool,
    max_body_bytes: int,
    *,
    root: Path | None = None,
    on_session_update: Callable[[TrailImport], None] | None = None,
) -> CliSessionCollector:
    return CliSessionCollector(
        store, capture_content, max_body_bytes,
        label="Claude Code", discover=lambda: discover_claude(root),
        normalize=normalize_claude, on_session_update=on_session_update,
    )


def codex_collector(
    store: Store,
    capture_content: bool,
    max_body_bytes: int,
    *,
    root: Path | None = None,
    on_session_update: Callable[[TrailImport], None] | None = None,
) -> CliSessionCollector:
    return CliSessionCollector(
        store, capture_content, max_body_bytes,
        label="Codex", discover=lambda: discover_codex(root),
        normalize=normalize_codex, on_session_update=on_session_update,
    )


def gemini_cli_collector(
    store: Store,
    capture_content: bool,
    max_body_bytes: int,
    *,
    root: Path | None = None,
    on_session_update: Callable[[TrailImport], None] | None = None,
) -> CliSessionCollector:
    return CliSessionCollector(
        store, capture_content, max_body_bytes,
        label="Gemini CLI", discover=lambda: discover_gemini(root),
        normalize=normalize_gemini, read=read_session, context=gemini_context,
        partial=_never_partial, on_session_update=on_session_update,
    )


# ---------------------------------------------------------------------------
# MCP server inventory (configuration-only)
# ---------------------------------------------------------------------------

def _mcp_server_entries(
    servers: JsonValue,
    source: str,
    inventory: list[JsonValue],
    seen: set[tuple[str, str]],
    errors: list[str],
) -> None:
    if not isinstance(servers, dict):
        errors.append(f"{source}: mcpServers is not an object")
        return
    for name, entry in servers.items():
        if len(inventory) >= MAX_MCP_SERVERS:
            errors.append(f"{source}: inventory limit of {MAX_MCP_SERVERS} reached")
            break
        if not isinstance(name, str) or not name or len(name) > 100:
            continue
        if (source, name) in seen:
            continue
        seen.add((source, name))
        record: dict[str, JsonValue] = {"name": name[:100], "source": source}
        if isinstance(entry, dict):
            command = entry.get("command")
            url = entry.get("url")
            if not isinstance(url, str) or not url:
                # Gemini CLI names its remote field "httpUrl".
                http_url = entry.get("httpUrl")
                url = http_url if isinstance(http_url, str) and http_url else None
            transport = entry.get("type")
            if isinstance(transport, str) and transport in {"stdio", "http", "sse"}:
                record["transport"] = transport
            elif isinstance(url, str) and url:
                record["transport"] = "http"
            elif isinstance(command, str) and command:
                record["transport"] = "stdio"
            else:
                record["transport"] = "unknown"
            if isinstance(command, str) and command:
                record["command"] = command[:200]
                args = entry.get("args")
                record["args_count"] = len(args) if isinstance(args, list) else 0
                environment = entry.get("env") or entry.get("env_vars")
                record["env_count"] = len(environment) if isinstance(environment, dict) else 0
            if isinstance(url, str) and url:
                try:
                    parsed = urlsplit(url)
                    record["url_host"] = (
                        (parsed.hostname + (f":{parsed.port}" if parsed.port else ""))[:200]
                        if parsed.hostname else None
                    )
                except ValueError:
                    record["url_host"] = None
            headers = entry.get("headers")
            record["headers_count"] = len(headers) if isinstance(headers, dict) else 0
        else:
            record["transport"] = "unknown"
        inventory.append(record)


def _read_config(path: Path) -> JsonValue | None:
    if path.is_symlink() or not path.is_file():
        return None
    if path.stat().st_size > MAX_CONFIG_BYTES:
        raise CaptureFormatError("Configuration exceeds the 8 MiB read limit")
    try:
        return parse_json(path.read_bytes())
    except (ValueError, UnicodeError, RecursionError):
        raise CaptureFormatError("Malformed JSON configuration") from None


def mcp_config_paths(workspace_roots: list[str]) -> list[tuple[str, Path, str]]:
    """(source label, path, servers key) triples for supported MCP config files."""
    home = Path.home()
    paths: list[tuple[str, Path, str]] = [
        ("claude_code", home / ".claude.json", "mcpServers"),
        ("gemini_cli", home / ".gemini" / "settings.json", "mcpServers"),
    ]
    if sys.platform == "win32":
        base = Path(os.getenv("APPDATA", str(home / "AppData/Roaming")))
        desktop = base / "Claude" / "claude_desktop_config.json"
    elif sys.platform == "darwin":
        base = home / "Library/Application Support"
        desktop = base / "Claude" / "claude_desktop_config.json"
    else:
        base = Path(os.getenv("XDG_CONFIG_HOME", str(home / ".config")))
        desktop = base / "Claude" / "claude_desktop_config.json"
    paths.extend([
        ("vscode", base / "Code" / "User" / "mcp.json", "servers"),
        ("vscode_insiders", base / "Code - Insiders" / "User" / "mcp.json", "servers"),
        ("claude_desktop", desktop, "mcpServers"),
    ])
    for root in workspace_roots[:20]:
        paths.append((
            f"project:{Path(root).name or root}", Path(root) / ".mcp.json", "mcpServers",
        ))
    return paths


def _codex_mcp_servers(
    path: Path,
    inventory: list[JsonValue],
    seen: set[tuple[str, str]],
    errors: list[str],
) -> None:
    import tomllib

    if path.is_symlink() or not path.is_file():
        return
    if path.stat().st_size > MAX_CONFIG_BYTES:
        raise CaptureFormatError("Codex configuration exceeds the 8 MiB read limit")
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError, tomllib.TOMLDecodeError):
        raise CaptureFormatError("Malformed Codex TOML configuration") from None
    servers = document.get("mcp_servers")
    if not isinstance(servers, dict):
        return
    for name, entry in servers.items():
        if len(inventory) >= MAX_MCP_SERVERS:
            errors.append(f"codex: inventory limit of {MAX_MCP_SERVERS} reached")
            break
        if not isinstance(name, str) or not name or len(name) > 100:
            continue
        if ("codex", name) in seen:
            continue
        seen.add(("codex", name))
        record: dict[str, JsonValue] = {"name": name[:100], "source": "codex"}
        if isinstance(entry, dict) and isinstance(entry.get("command"), str) \
                and entry["command"]:
            record["transport"] = "stdio"
            record["command"] = entry["command"][:200]
            args = entry.get("args")
            record["args_count"] = len(args) if isinstance(args, list) else 0
            environment = entry.get("env")
            record["env_count"] = len(environment) if isinstance(environment, dict) else 0
        elif isinstance(entry, dict) and isinstance(entry.get("url"), str) and entry["url"]:
            record["transport"] = "http"
            try:
                parsed = urlsplit(entry["url"])
                record["url_host"] = (
                    (parsed.hostname + (f":{parsed.port}" if parsed.port else ""))[:200]
                    if parsed.hostname else None
                )
            except ValueError:
                record["url_host"] = None
        else:
            record["transport"] = "unknown"
        inventory.append(record)


class McpInventoryScanner:
    """Bounded, inventory-only scan of common MCP configuration locations."""

    def __init__(self, store: Store, workspace_roots: list[str] | None = None):
        self.store = store
        self.workspace_roots = list(workspace_roots or [])
        self.status = "searching"
        self.errors: list[str] = []
        self.servers: list[JsonValue] = []
        self.last_scan: str | None = None

    def scan(self) -> None:
        inventory: list[JsonValue] = []
        seen: set[tuple[str, str]] = set()
        errors: list[str] = []
        try:
            for source, path, key in mcp_config_paths(self.workspace_roots):
                try:
                    document = _read_config(path)
                except CaptureFormatError as exc:
                    errors.append(f"{source}: {exc}")
                    continue
                if document is None:
                    continue
                if not isinstance(document, dict):
                    errors.append(f"{source}: configuration is not an object")
                    continue
                if key in document:
                    _mcp_server_entries(document[key], source, inventory, seen, errors)
                projects = document.get("projects")
                if source == "claude_code" and isinstance(projects, dict):
                    for project in projects.values():
                        if isinstance(project, dict) and "mcpServers" in project:
                            _mcp_server_entries(
                                project["mcpServers"], source, inventory, seen, errors,
                            )
        except OSError:
            errors.append("Unable to list MCP configuration locations")
        try:
            _codex_mcp_servers(Path.home() / ".codex" / "config.toml", inventory, seen, errors)
        except CaptureFormatError as exc:
            errors.append(f"codex: {exc}")
        payload: dict[str, JsonValue] = {"servers": inventory}
        clean = sanitize(payload).value
        assert isinstance(clean, dict)
        servers = clean.get("servers")
        self.servers = (
            [item for item in servers if isinstance(item, dict)]
            if isinstance(servers, list) else []
        )
        self.errors = sorted(set(errors))[:20]
        self.status = "degraded" if self.errors else "watching"
        self.last_scan = now().isoformat()
        try:
            checkpoint: dict[str, JsonValue] = {
                "servers": self.servers,
                "errors": [error for error in self.errors],
                "last_scan": self.last_scan,
            }
            with self.store.connection() as db:
                self.store._checkpoint(db, ("mcp-inventory", checkpoint))
        except (OSError, sqlite3.Error, ValueError):
            pass

    def disclosure(self) -> dict[str, JsonValue]:
        disclosure: dict[str, JsonValue] = {
            "enabled": True, "status": self.status, "servers": self.servers,
            "errors": [error for error in self.errors], "last_scan": self.last_scan,
            "poll_seconds": IDLE_POLL_SECONDS, "limit": MAX_MCP_SERVERS,
            "scope": (
                "Configured server identities only; transport traffic and "
                "definition-to-call linking are not observed."
            ),
        }
        value = sanitize(disclosure).value
        assert isinstance(value, dict)
        return value