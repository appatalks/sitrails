from __future__ import annotations

import hmac
import logging
import os
import secrets
import sqlite3
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import JsonValue

from sitrails.capture import (
    MAX_TOOL_ID_CHARS,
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
    log_entries,
    read_session,
)
from sitrails.models import Actor, Event, Evidence, Relationship, Source, Status, TrailImport, now
from sitrails.redaction import sanitize
from sitrails.storage import Store

logger = logging.getLogger("sitrails")
RECENT_SECONDS = 300
MAX_DISCOVERY_ENTRIES = 10000
RETRY_INITIAL_SECONDS = 5.0
RETRY_MAX_SECONDS = 300.0
MAX_CACHED_EVENTS = 20000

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
    policy: tuple[bool, int]
    events: tuple[CachedEvent, ...]


def _text(value: JsonValue) -> JsonValue:
    if isinstance(value, str):
        return value
    if not isinstance(value, list):
        raise CaptureFormatError("Invalid Pi message content")
    return [
        item["text"] for item in value
        if isinstance(item, dict) and item.get("type") == "text"
        and isinstance(item.get("text"), str)
    ]


def normalize(path: Path, records: list[dict[str, JsonValue]], capture_content: bool,
              max_body_bytes: int, *, ephemeral: bool = False,
              _cached: tuple[CachedEvent, ...] = (),
              _generated: list[CachedEvent] | None = None) -> tuple[TrailImport, int]:
    header = records[0]
    if header.get("type") != "session" or type(header.get("version")) is not int \
            or header["version"] not in {2, 3}:
        raise CaptureFormatError("Unsupported Pi session header or version")
    session_id = string_value(header.get("id"))
    created = timestamp(header.get("timestamp"))
    trail = uuid5(NAMESPACE_URL, f"sitrails:pi:{path}:{session_id}")
    source = Source(
        type="pi_live" if ephemeral else "pi_session",
        name="Pi in-memory session" if ephemeral else "Pi saved session",
        instance=str(path),
    )
    events: list[tuple[Event, JsonValue]] = []
    edges: list[Relationship] = []
    entry_events: dict[str, Event] = {}
    tool_events: dict[tuple[str, str], Event] = {}
    seen: set[str] = set()
    latest = created
    requests = 0
    model = "Not reported"
    omitted = 0

    def add(kind: str, subject: str, at: datetime, actor: Actor, attributes: dict[str, JsonValue],
            payload: JsonValue, key: str, status: Status = "ok") -> Event:
        event = Event(
            trail_id=trail, timestamp=at, source=source, actor=actor, kind=kind,
            subject=subject, evidence=Evidence(type="reported"), status=status,
            attributes={"agent": "Pi", "timestamp_source": "session_log", **attributes},
        )
        if len(events) < len(_cached):
            event_id, capture = _cached[len(events)]
            if capture is not None:
                event = event.model_copy(update={
                    "attributes": {**event.attributes, "capture": capture},
                })
                payload = None
            event = event.model_copy(update={"event_id": event_id})
        else:
            event, payload = bounded_payload(event, payload, capture_content, max_body_bytes)
            event = identified(event, payload, key)
        if _generated is not None:
            capture_value = event.attributes.get("capture")
            if capture_value == "metadata_only":
                capture = "metadata_only"
            elif capture_value == "oversized":
                capture = "oversized"
            else:
                capture = None
            _generated.append((event.event_id, capture))
        events.append((event, payload))
        if len(events) > MAX_EVENTS:
            raise CaptureFormatError("Pi session exceeds the 10000-event limit")
        return event

    for record in records[1:]:
        entry_id = string_value(record.get("id"))
        if entry_id in seen:
            raise CaptureFormatError("Duplicate Pi session entry ID")
        seen.add(entry_id)
        at = timestamp(record.get("timestamp"))
        latest = max(latest, at)
        if record.get("type") != "message":
            omitted += 1
            continue
        message = object_value(record.get("message"))
        role = message.get("role")
        attrs: dict[str, JsonValue] = {"original_event_id": entry_id}
        parent = record.get("parentId")
        if parent is not None:
            parent = string_value(parent)
            attrs["original_parent_id"] = parent
        event: Event | None = None
        if role == "system":
            content = message.get("content", "")
            sections = message.get("sections", {})
            added = message.get("toolsAdded", [])
            removed = message.get("toolsRemoved", [])
            if (
                not isinstance(content, str) or not isinstance(sections, dict)
                or not isinstance(added, list) or not isinstance(removed, list)
            ):
                raise CaptureFormatError("Invalid Pi system context")
            event = add(
                "session.context", "Pi-reported system context", at,
                Actor(type="system", name="Pi"), attrs,
                {"content": content, "sections": sections,
                 "tools_added": added, "tools_removed": removed},
                f"entry:{entry_id}",
            )
        elif role == "user":
            requests += 1
            event = add("user.message", "User request", at, Actor(type="human", name="User"),
                        attrs, {"content": _text(message.get("content"))}, f"entry:{entry_id}")
        elif role == "assistant":
            model = string_value(message.get("model", "Not reported"))
            attrs["model"] = model
            provider = message.get("provider")
            if isinstance(provider, str) and provider:
                attrs["provider"] = string_value(provider)
            content = message.get("content")
            if not isinstance(content, list):
                raise CaptureFormatError("Invalid Pi assistant content")
            stop_reason = message.get("stopReason")
            if isinstance(stop_reason, str) and stop_reason:
                attrs["stop_reason"] = string_value(stop_reason)
            response_status: Status = (
                "error" if stop_reason == "error"
                else "cancelled" if stop_reason == "aborted"
                else "ok"
            )
            error = message.get("errorMessage") if response_status == "error" else None
            if error is not None and not isinstance(error, str):
                raise CaptureFormatError("Invalid Pi response error")
            event = add("assistant.message", "Pi response", at, Actor(type="agent", name="Pi"),
                        attrs, {"content": _text(content)}, f"entry:{entry_id}",
                        response_status)
            if error is not None:
                error_event = add(
                    "assistant.error", "Pi-reported response error", at,
                    Actor(type="agent", name="Pi"), attrs, {"content": error},
                    f"entry:{entry_id}:error", "error",
                )
                edges.append(relation(error_event, event, "derived_from"))
            reported_usage = message.get("usage")
            if reported_usage is not None:
                values = object_value(reported_usage)
                counters: dict[str, int] = {}
                for key in ("input", "output", "cacheRead", "cacheWrite"):
                    value = values.get(key)
                    counters[key] = value if type(value) is int and 0 <= value <= 10**12 else -1
                total = values.get("totalTokens")
                total_basis = "reported"
                if total is None and all(value >= 0 for value in counters.values()):
                    total = sum(counters.values())
                    total_basis = "component_sum"
                if type(total) is not int or not 0 <= total <= 10**12:
                    total = -1
                input_tokens = (
                    counters["input"] + counters["cacheRead"] + counters["cacheWrite"]
                    if all(counters[key] >= 0 for key in ("input", "cacheRead", "cacheWrite"))
                    else -1
                )
                usage: dict[str, JsonValue] = {
                    "input_tokens": input_tokens, "output_tokens": counters["output"],
                    "cached_input_tokens": counters["cacheRead"],
                    "unclassified_cache_write_tokens": counters["cacheWrite"],
                    "total_tokens": total,
                }
                reasoning_tokens = values.get("reasoning")
                if reasoning_tokens is not None:
                    usage["reasoning_tokens"] = (
                        reasoning_tokens
                        if type(reasoning_tokens) is int and 0 <= reasoning_tokens <= 10**12
                        else -1
                    )
                usage_event = add(
                    "usage.reported", "Pi-reported model usage", at,
                    Actor(type="agent", name="Pi"),
                    {**attrs, "usage": usage, "usage_evidence": "reported",
                     "usage_total_basis": total_basis},
                    None, f"entry:{entry_id}:usage",
                )
                edges.append(relation(usage_event, event, "derived_from"))
            for block in content:
                if not isinstance(block, dict) or block.get("type") != "toolCall":
                    continue
                call_id = string_value(block.get("id"), MAX_TOOL_ID_CHARS)
                name = string_value(block.get("name"))
                arguments = object_value(block.get("arguments"))
                tool = add(
                    "tool.declared", "Reported tool call", at, Actor(type="tool", name=name),
                    {**attrs, "tool_call_id": call_id, "tool_name": name},
                    {"arguments": arguments}, f"entry:{entry_id}:tool:{call_id}",
                )
                edges.append(relation(tool, event, "derived_from"))
                tool_events[(entry_id, call_id)] = tool
        elif role == "toolResult":
            call_id = string_value(message.get("toolCallId"), MAX_TOOL_ID_CHARS)
            name = string_value(message.get("toolName"))
            if type(message.get("isError")) is not bool:
                raise CaptureFormatError("Invalid Pi tool result status")
            event = add(
                "tool.completed", "Reported tool result", at, Actor(type="tool", name=name),
                {**attrs, "tool_call_id": call_id, "tool_name": name},
                {"content": _text(message.get("content"))}, f"entry:{entry_id}",
                "error" if message["isError"] else "ok",
            )
            if isinstance(parent, str) and (parent, call_id) in tool_events:
                edges.append(relation(event, tool_events[(parent, call_id)], "derived_from"))
        elif role == "custom":
            custom_type = message.get("customType")
            actor_name = (
                string_value(custom_type)
                if isinstance(custom_type, str) and custom_type else "Pi extension"
            )
            attributes = dict(attrs)
            if isinstance(custom_type, str) and custom_type:
                attributes["custom_type"] = custom_type
            event = add(
                "user.message", "Extension context message", at,
                Actor(type="system", name=actor_name), attributes,
                {"content": _text(message.get("content"))}, f"entry:{entry_id}",
            )
        elif role == "bashExecution":
            command = message.get("command")
            output = message.get("output")
            if not isinstance(command, str) or not isinstance(output, str):
                raise CaptureFormatError("Invalid Pi shell command entry")
            exit_code = message.get("exitCode")
            if exit_code is not None and type(exit_code) is not int:
                raise CaptureFormatError("Invalid Pi shell command exit status")
            cancelled = message.get("cancelled")
            if type(cancelled) is not bool:
                raise CaptureFormatError("Invalid Pi shell command status")
            command_status: Status = (
                "cancelled" if cancelled
                else "error" if exit_code not in (0, None) else "ok"
            )
            event = add(
                "tool.completed", "Reported shell command", at,
                Actor(type="tool", name="bash"),
                {**attrs, "exit_code": exit_code, "cancelled": cancelled},
                {"command": command, "content": output}, f"entry:{entry_id}",
                command_status,
            )
        else:
            omitted += 1
        if event is not None:
            entry_events[entry_id] = event
            if isinstance(parent, str) and parent in entry_events:
                edges.append(relation(event, entry_events[parent], "references"))
    return TrailImport(trail, events, edges, "ok", requests, model, created, latest), omitted


class PiCollector:
    def __init__(self, store: Store, capture_content: bool, max_body_bytes: int,
                 *, root: Path | None = None,
                 on_session_update: Callable[[TrailImport], None] | None = None):
        self.store = store
        self.capture_content = capture_content
        self.max_body_bytes = max_body_bytes
        self.on_session_update = on_session_update
        self.root = root if root is not None else Path.home() / ".pi/agent/sessions"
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

    def import_reported_entry(
        self, path: Path, header: dict[str, JsonValue], entry: dict[str, JsonValue],
        *, ephemeral: bool = False,
    ) -> int:
        with self.store._temporary_policy_lock:
            batch, _ = normalize(
                path, [header, entry], self.capture_content, self.max_body_bytes,
                ephemeral=ephemeral,
            )
            if not batch.events:
                return 0
            imported = self.store.import_session(batch, incremental=True)
            self.imported_events += imported
            if self.on_session_update is not None:
                self.on_session_update(self.store.filter_recorded_preview(batch))
            return imported

    def _paths(self) -> list[Path]:
        if self.root.is_symlink():
            raise CaptureFormatError("Symlinked Pi discovery root is not supported")
        if not self.root.is_dir():
            return []
        source = self.root.resolve()
        home = self.store.home.resolve()
        if home == source or home.is_relative_to(source) or source.is_relative_to(home):
            raise CaptureFormatError("Recorder storage overlaps the Pi source")
        paths: list[Path] = []
        count = 0
        with os.scandir(self.root) as directories:
            for directory in directories:
                count += 1
                if count > MAX_DISCOVERY_ENTRIES:
                    raise CaptureFormatError("Pi discovery exceeds the entry limit")
                if directory.is_symlink() or not directory.is_dir(follow_symlinks=False):
                    continue
                with os.scandir(directory.path) as entries:
                    for entry in entries:
                        count += 1
                        if count > MAX_DISCOVERY_ENTRIES:
                            raise CaptureFormatError("Pi discovery exceeds the entry limit")
                        if entry.name.endswith(".jsonl") and entry.is_file(follow_symlinks=False):
                            paths.append(Path(entry.path))
                            if len(paths) > MAX_FILES:
                                raise CaptureFormatError("Pi discovery exceeds the 1000-file limit")
        return sorted(paths)

    def scan(self) -> None:
        with self.store._temporary_policy_lock:
            self._scan()

    def _scan(self) -> None:
        try:
            paths = self._paths()
            eligible = []
            cutoff = time.time() - MAX_SESSION_AGE_SECONDS
            for path in paths:
                info = path.stat(follow_symlinks=False)
                if info.st_mtime >= cutoff and (
                    info.st_mtime >= self.since or path in self._signatures
                    or path in self._failures
                ):
                    eligible.append(path)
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
                    raw = read_session(path)
                    after = path.stat(follow_symlinks=False)
                    if signature != (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_size):
                        raise CaptureFormatError("Pi session changed while reading; retrying")
                    records, partial = log_entries(raw)
                    cached = self._cache.get(path)
                    previous: tuple[CachedEvent, ...] = ()
                    # Positional identities are reusable only for an unchanged complete prefix.
                    if (
                        cached is not None
                        and cached.policy == (self.capture_content, self.max_body_bytes)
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
                    batch, omitted = normalize(path, records, self.capture_content,
                                               self.max_body_bytes, _cached=previous,
                                               _generated=generated)
                    if batch.events:
                        self.imported_events += self.store.import_session(batch)
                        if self.on_session_update is not None:
                            self.on_session_update(self.store.filter_recorded_preview(batch))
                    self._signatures[path] = signature
                    self._omitted[path] = omitted
                    if partial:
                        self._partials.add(path)
                    else:
                        self._partials.discard(path)
                    self._failures.pop(path, None)
                    self._retries.pop(path, None)
                    complete_size = raw.rfind(b"\n") + 1
                    self._remember_cache(path, _SnapshotCache(
                        complete_size,
                        hmac.digest(self._cache_key, memoryview(raw)[:complete_size], "sha256"),
                        (self.capture_content, self.max_body_bytes),
                        tuple(generated),
                    ))
                except (OSError, ValueError, sqlite3.Error) as exc:
                    message = str(exc) if isinstance(exc, CaptureFormatError) else (
                        f"Unable to read or persist Pi session ({type(exc).__name__})"
                    )
                    if self._failures.get(path) != message:
                        logger.warning("Pi collection: %s", message)
                    self._failures[path] = message
                    delay = (
                        min(retry.delay * 2, RETRY_MAX_SECONDS)
                        if retry is not None and retry.signature == signature
                        else RETRY_INITIAL_SECONDS
                    )
                    self._retries[path] = _ScanRetry(
                        signature, delay, time.monotonic() + delay,
                    )
            self.errors = sorted(set(self._failures.values()))[:20]
            self.partial_files = len(self._partials)
            self.omitted_entries = sum(self._omitted.values())
            self.status = (
                "degraded" if self.errors else "waiting_for_write" if self.partial_files
                else "watching" if self.files else "searching"
            )
        except (OSError, ValueError, sqlite3.Error) as exc:
            message = str(exc) if isinstance(exc, CaptureFormatError) else (
                f"Unable to discover Pi sessions ({type(exc).__name__})"
            )
            logger.warning("Pi discovery: %s", message)
            self.status = "degraded"
            self.errors = [message]
        self.last_scan = now().isoformat()

    def disclosure(self) -> dict[str, JsonValue]:
        value = sanitize({
            "enabled": True, "status": self.status, "root": str(self.root),
            "files": self.files, "imported_events": self.imported_events,
            "partial_files": self.partial_files, "omitted_entries": self.omitted_entries,
            "errors": [error for error in self.errors], "last_scan": self.last_scan,
            "poll_seconds": IDLE_POLL_SECONDS,
            "recent_seconds": RECENT_SECONDS, "max_session_age_days": MAX_SESSION_AGE_DAYS,
        }).value
        assert isinstance(value, dict)
        return value
