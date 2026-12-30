from __future__ import annotations

import logging
import os
import re
import stat
import tempfile
import time
from datetime import datetime, timedelta
from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import Field, JsonValue, ValidationError

from sitrails.capture import (
    MAX_TOOL_ID_CHARS,
    CaptureFormatError,
    bounded_payload,
    timestamp,
)
from sitrails.models import Actor, Event, Evidence, Source, Status, StrictModel, TrailImport, now
from sitrails.redaction import parse_json, sanitize
from sitrails.storage import canonical, is_linked_path, private_dir

if TYPE_CHECKING:
    from sitrails.agent_glass import AgentGlass
    from sitrails.pi import PiCollector

logger = logging.getLogger("sitrails")
PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----")
MAX_LIVE_STREAMS = 256
try:
    MAX_CONFIRMED_ENTRIES = int(os.getenv("SITRAILS_PI_LIVE_CORRELATION_LIMIT", "1024"))
except ValueError:
    raise ValueError("SITRAILS_PI_LIVE_CORRELATION_LIMIT must be a positive integer") from None
if MAX_CONFIRMED_ENTRIES < 1:
    raise ValueError("SITRAILS_PI_LIVE_CORRELATION_LIMIT must be a positive integer")
MAX_LIVE_TOOLS = 256
MAX_LIVE_TOOL_BYTES = 2 * 1024 * 1024
LIVE_TIMEOUT_SECONDS = 30


def install_extension(agent_dir: Path) -> Path:
    directory = agent_dir / "extensions"
    if is_linked_path(agent_dir) or is_linked_path(directory):
        raise ValueError("Symlinked Pi extension directories are not supported")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if is_linked_path(directory):
        raise ValueError("Symlinked Pi extension directories are not supported")
    target = directory / "sitrails-live.ts"
    payload = files("sitrails").joinpath("assets/pi-live.mjs").read_bytes()
    try:
        descriptor = os.open(
            target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600,
        )
    except FileExistsError:
        descriptor = os.open(
            target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
                raise ValueError("Existing Pi extension is not a regular managed file") from None
            existing = handle.read(1024 * 1024 + 1)
        if existing != payload:
            raise ValueError("Existing Pi extension differs; it was not overwritten") from None
        return target
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        target.unlink(missing_ok=True)
        raise
    return target


def publish_connection(
    home: Path, port: int, token: str, capture_content: bool, capture_reasoning: bool,
) -> None:
    private_dir(home)
    target = home / "pi-live.json"
    if target.is_symlink():
        raise OSError("Symlinked Pi connection file is not permitted")
    descriptor, temporary = tempfile.mkstemp(dir=home, prefix=".pi-live-")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(canonical({
                "version": 1, "port": port, "token": token,
                "capture_content": capture_content, "capture_pi_reasoning": capture_reasoning,
            }))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)


def remove_connection(home: Path, token: str) -> None:
    target = home / "pi-live.json"
    try:
        descriptor = os.open(
            target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
    except FileNotFoundError:
        return
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
            raise ValueError("Invalid Pi connection file; it was not removed")
        value = parse_json(handle.read(4097))
    if not isinstance(value, dict) or value.get("token") != token:
        raise ValueError("Pi connection file changed; it was not removed")
    target.unlink()


def preview_text(value: str, *, complete: bool) -> str:
    for match in PRIVATE_KEY_HEADER.finditer(value):
        if f"-----END {match.group(1)}-----" not in value[match.end():]:
            value = value[:match.start()] + "[REDACTED]"
            break
    if not complete:
        value = re.sub(r"\S+$", "", value)
    clean = sanitize(value).value
    assert isinstance(clean, str)
    return clean


class PiLiveFrame(StrictModel):
    version: Literal[1]
    type: Literal[
        "snapshot", "entry", "end", "gap", "tool_start", "tool_progress", "tool_end"
    ]
    stream_id: UUID
    sequence: int = Field(ge=1, le=10**12, strict=True)
    session_id: str = Field(min_length=1, max_length=200)
    session_path: str = Field(min_length=1, max_length=1000)
    session_started_at: str = Field(min_length=1, max_length=100)
    message_started_at: str | None = Field(default=None, max_length=100)
    ephemeral: bool = Field(default=False, strict=True)
    message_id: UUID
    model: str = Field(min_length=1, max_length=200)
    text: str = ""
    thinking: str | None = None
    running: bool = Field(strict=True)
    entry_id: str | None = Field(default=None, max_length=200)
    header: dict[str, JsonValue] | None = None
    entry: dict[str, JsonValue] | None = None
    tool_call_id: str | None = Field(default=None, max_length=MAX_TOOL_ID_CHARS)
    tool_name: str | None = Field(default=None, max_length=200)
    tool_parent_id: str | None = Field(default=None, max_length=MAX_TOOL_ID_CHARS)
    tool_arguments: dict[str, JsonValue] | None = None
    tool_result: str | None = None
    tool_error: bool = Field(default=False, strict=True)
    tool_duration_ms: float | None = Field(default=None, ge=0, le=10**12, allow_inf_nan=False)


class PiLiveReceiver:
    def __init__(self, collector: PiCollector, glass: AgentGlass, max_body_bytes: int):
        self.collector = collector
        self.glass = glass
        self.max_body_bytes = max_body_bytes
        self.sequences: dict[UUID, int] = {}
        self.identities: dict[UUID, tuple[str, str, str, bool]] = {}
        self.completed: set[UUID] = set()
        self.confirmed_entries: dict[tuple[UUID, UUID], str] = {}
        self.entry_results: dict[tuple[UUID, UUID], tuple[Status, str | None]] = {}
        self.tools: dict[tuple[UUID, str], dict[str, JsonValue]] = {}
        self.active_streams: dict[UUID, tuple[UUID, float, str]] = {}
        self.accepted = 0
        self.coverage_gaps = 0
        self.last_error: str | None = None
        self.started_at = now()
        self.boundaries: dict[UUID, datetime] = {}
        self.suppressed: set[tuple[UUID, UUID]] = set()
        self.last_capture_content = collector.capture_content
        self.last_audit_enabled = collector.store.audit_trails_enabled
        self.last_capture_reasoning = glass.capture_pi_reasoning
        self.last_gap_message: str | None = None

    def configure(self, collector: PiCollector, capture_reasoning: bool | None = None) -> None:
        reasoning = (
            self.glass.capture_pi_reasoning if capture_reasoning is None else capture_reasoning
        )
        if (
            (not self.last_capture_content and collector.capture_content)
            or (not self.last_audit_enabled and collector.store.audit_trails_enabled)
            or (not self.last_capture_reasoning and reasoning)
        ):
            boundary = now()
            self.boundaries.update({stream: boundary for stream in self.active_streams})
            self.tools = {
                key: value for key, value in self.tools.items() if key[0] not in self.active_streams
            }
        self.collector = collector
        self.last_capture_content = collector.capture_content
        self.last_audit_enabled = collector.store.audit_trails_enabled
        self.last_capture_reasoning = reasoning
        if not collector.capture_content:
            self.tools.clear()

    def gap(self, message: str) -> None:
        self.coverage_gaps += 1
        self.last_error = message
        if message != self.last_gap_message:
            self.last_gap_message = message
            logger.warning("Pi live capture: %s", message)

    def _record_gap(
        self, trail_id: UUID, path: str, created: str, model: str, stream: UUID,
        key: str, message: str, *, reported: bool = False,
    ) -> None:
        at = now()
        event = Event(
            event_id=uuid5(trail_id, f"pi-live:gap:{stream}:{key}"),
            trail_id=trail_id, timestamp=at,
            source=Source(type="pi_live", name="Pi live extension", instance=path),
            actor=Actor(type="system", name="Sitrails"), kind="capture.gap",
            subject="Pi live capture gap", status="error",
            evidence=Evidence(type="reported" if reported else "observed"),
            attributes={"agent": "Pi", "model": model, "reason": message},
        )
        batch = TrailImport(trail_id, [(event, None)], [], "error", 0, model,
                            timestamp(created), at)
        self.collector.store.import_session(batch, incremental=True)

    def ingest(self, value: JsonValue) -> None:
        try:
            frame = PiLiveFrame.model_validate(value)
        except ValidationError:
            raise CaptureFormatError("Invalid Pi live event") from None
        try:
            content_size = len(frame.text.encode("utf-8")) + len(
                (frame.thinking or "").encode("utf-8")
            )
            tool_size = len((frame.tool_result or "").encode("utf-8"))
        except UnicodeError:
            raise CaptureFormatError("Pi live content contains invalid text") from None
        if content_size > self.max_body_bytes:
            raise CaptureFormatError("Pi live content exceeds the capture limit")
        if frame.type == "end" and frame.running:
            raise CaptureFormatError("Pi live end event cannot remain active")
        tool_event = frame.type in {"tool_start", "tool_progress", "tool_end"}
        if not tool_event and (
            frame.tool_call_id is not None or frame.tool_name is not None
            or frame.tool_parent_id is not None or frame.tool_arguments is not None
            or frame.tool_result is not None or frame.tool_error
            or frame.tool_duration_ms is not None
        ):
            raise CaptureFormatError("Unexpected Pi live tool data")
        if frame.type != "tool_end" and (frame.tool_error or frame.tool_duration_ms is not None):
            raise CaptureFormatError("Unexpected Pi live tool completion data")
        if frame.type == "tool_start" and frame.tool_result is not None:
            raise CaptureFormatError("Unexpected Pi live tool result")
        if tool_size > self.max_body_bytes:
            raise CaptureFormatError("Pi live tool output exceeds the capture limit")
        path = Path(frame.session_path)
        if not path.is_absolute() or any(ord(char) < 32 for char in frame.session_path):
            raise CaptureFormatError("Invalid Pi live session path")
        created = timestamp(frame.session_started_at)
        identity = (frame.session_id, frame.session_path, created.isoformat(), frame.ephemeral)
        previous = self.sequences.get(frame.stream_id)
        if previous is None and len(self.sequences) >= MAX_LIVE_STREAMS:
            retired = next((stream for stream in self.sequences if stream in self.completed), None)
            if retired is None:
                raise CaptureFormatError("Pi live stream limit reached")
            self.sequences.pop(retired)
            self.identities.pop(retired)
            self.completed.discard(retired)
            self.confirmed_entries = {
                key: value for key, value in self.confirmed_entries.items() if key[0] != retired
            }
            self.entry_results = {
                key: value for key, value in self.entry_results.items() if key[0] != retired
            }
            self.tools = {key: value for key, value in self.tools.items() if key[0] != retired}
            self.active_streams.pop(retired, None)
            self.boundaries.pop(retired, None)
            self.suppressed = {key for key in self.suppressed if key[0] != retired}
        if previous is not None and self.identities[frame.stream_id] != identity:
            raise CaptureFormatError("Pi live session identity changed")
        if previous is not None and frame.sequence <= previous:
            raise CaptureFormatError("Pi live sequence is not increasing")
        trail_id = uuid5(
            NAMESPACE_URL, f"sitrails:pi:{path}:{frame.session_id}",
        )
        if frame.sequence != (previous or 0) + 1:
            message = "Pi live events were missed"
            self.gap(message)
            self._record_gap(trail_id, str(path), created.isoformat(), frame.model,
                             frame.stream_id, f"sequence:{frame.sequence}", message)
            if previous is None:
                self.boundaries[frame.stream_id] = self.started_at
        boundaries = [
            value for value in (
                self.collector.store.capture_after,
                self.collector.store.audit_resume_after
                if self.collector.store.audit_trails_enabled else None,
                self.boundaries.get(frame.stream_id),
            ) if value is not None
        ]
        if boundaries and frame.type != "gap":
            started = (
                timestamp(frame.message_started_at) if frame.message_started_at is not None
                else None
            )
            if started is not None and started > now() + timedelta(minutes=5):
                raise CaptureFormatError("Pi live message time is too far in the future")
            entry_time = (
                timestamp(frame.entry.get("timestamp"))
                if frame.type == "entry" and frame.entry is not None else None
            )
            if (
                started is None or started < max(boundaries)
                or (entry_time is not None and entry_time < max(boundaries))
            ):
                key = (frame.stream_id, frame.message_id)
                if key not in self.suppressed:
                    if len(self.suppressed) >= MAX_CONFIRMED_ENTRIES:
                        raise CaptureFormatError("Pi live retention boundary capacity exceeded")
                    self.suppressed.add(key)
                    message = "Pi live content predates the recording boundary"
                    self.gap(message)
                    self._record_gap(
                        trail_id, str(path), created.isoformat(), frame.model, frame.stream_id,
                        f"boundary:{frame.message_id}", message,
                    )
                self.glass.interrupt_pi_live(trail_id, frame.stream_id)
                self.active_streams.pop(frame.stream_id, None)
                self.confirmed_entries.pop(key, None)
                self.entry_results.pop(key, None)
                self.sequences[frame.stream_id] = frame.sequence
                self.identities[frame.stream_id] = identity
                if not frame.running:
                    self.completed.add(frame.stream_id)
                    self.suppressed.discard(key)
                self.accepted += 1
                return
        entry_id: str | None = None
        entry_message: JsonValue = None
        result_status: Status = "ok"
        reported_error: str | None = None
        thinking = frame.thinking
        if thinking is not None and (
            not self.collector.capture_content or not self.glass.capture_pi_reasoning
        ):
            self.gap("Pi reasoning was omitted because its capture setting is disabled")
            thinking = None
        if frame.type == "entry":
            header, entry = frame.header, frame.entry
            if (
                header is None or entry is None
                or header.get("id") != frame.session_id
                or timestamp(header.get("timestamp")) != created
                or not isinstance(entry.get("id"), str)
            ):
                raise CaptureFormatError("Invalid Pi live saved-entry identity")
            entry_value = entry.get("id")
            assert isinstance(entry_value, str)
            entry_id = entry_value
            if frame.entry_id is not None and frame.entry_id != entry_id:
                raise CaptureFormatError("Conflicting Pi live saved-entry identity")
            self.collector.import_reported_entry(path, header, entry, ephemeral=frame.ephemeral)
            entry_message = entry.get("message")
            if isinstance(entry_message, dict) and entry_message.get("role") == "assistant":
                key = (frame.stream_id, frame.message_id)
                if key not in self.confirmed_entries and len(self.confirmed_entries) >= (
                    MAX_CONFIRMED_ENTRIES
                ):
                    expired = next(iter(self.confirmed_entries))
                    self.confirmed_entries.pop(expired)
                    self.entry_results.pop(expired, None)
                    self.gap("Pi live correlation capacity was exceeded")
                self.confirmed_entries[key] = entry_id
                reason = entry_message.get("stopReason")
                result_status = (
                    "error" if reason == "error" else "cancelled" if reason == "aborted" else "ok"
                )
                error = entry_message.get("errorMessage")
                if result_status == "error" and isinstance(error, str):
                    clean_error = sanitize(error).value
                    assert isinstance(clean_error, str)
                    reported_error = clean_error
                self.entry_results[key] = (result_status, reported_error)
            if (
                thinking is not None and isinstance(entry_message, dict)
                and entry_message.get("role") == "assistant"
            ):
                at = timestamp(entry.get("timestamp"))
                event = Event(
                    event_id=uuid5(trail_id, f"pi-live:reasoning:{entry_id}"),
                    trail_id=trail_id, timestamp=at,
                    source=Source(type="pi_live", name="Pi live extension", instance=str(path)),
                    actor=Actor(type="agent", name="Pi"), kind="assistant.reasoning",
                    subject="Pi provider-reported thinking",
                    evidence=Evidence(type="reported"),
                    attributes={"agent": "Pi", "model": frame.model,
                                "reasoning_visibility": "provider_reported_pi_opt_in",
                                "original_event_id": entry_id,
                                "timestamp_source": "session_log"},
                )
                event, payload = bounded_payload(
                    event, {"visible_reasoning": thinking}, True, self.max_body_bytes,
                    preserve_reasoning=True,
                )
                batch = TrailImport(trail_id, [(event, payload)], [], "ok", 0, frame.model,
                                    created, at)
                self.collector.store.import_session(batch, incremental=True)
        elif frame.header is not None or frame.entry is not None:
            raise CaptureFormatError("Unexpected Pi live saved-entry data")
        elif frame.entry_id is not None:
            if self.confirmed_entries.get((frame.stream_id, frame.message_id)) != frame.entry_id:
                # The referenced saved entry was never confirmed (its entry frame may
                # have been rejected). Keep the frame but drop the unverified link so a
                # single failed import cannot leave the stream open past its completion.
                self.gap("Unconfirmed Pi live saved-entry identity")
            else:
                entry_id = frame.entry_id
                result_status, reported_error = self.entry_results.get(
                    (frame.stream_id, frame.message_id), ("ok", None),
                )
        if frame.type in {"tool_start", "tool_progress", "tool_end"}:
            if not frame.tool_call_id or not frame.tool_name:
                raise CaptureFormatError("Pi live tool identity is missing")
            tool_key = (frame.stream_id, frame.tool_call_id)
            if tool_key not in self.tools and len(self.tools) >= MAX_LIVE_TOOLS:
                self.tools.pop(next(iter(self.tools)))
                self.gap("Pi live tool preview capacity was exceeded")
            previous_tool = self.tools.get(tool_key, {})
            arguments: JsonValue = (
                frame.tool_arguments if frame.tool_arguments is not None
                else previous_tool.get("arguments")
            )
            at = now()
            status: Status = (
                "error" if frame.type == "tool_end" and frame.tool_error
                else "ok" if frame.type == "tool_end" else "active"
            )
            event = Event(
                event_id=uuid5(trail_id, f"pi-live:tool:{frame.stream_id}:{frame.sequence}"),
                trail_id=trail_id, timestamp=at,
                source=Source(type="pi_live", name="Pi live extension", instance=str(path)),
                actor=Actor(type="tool", name=frame.tool_name),
                kind="tool.started" if frame.type == "tool_start" else (
                    "tool.completed" if frame.type == "tool_end" else "tool.reported"
                ),
                subject="Pi-reported tool " + frame.type.removeprefix("tool_"),
                status=status, evidence=Evidence(type="reported"),
                duration_ms=frame.tool_duration_ms if frame.type == "tool_end" else None,
                attributes={"agent": "Pi", "model": frame.model, "tool": frame.tool_name,
                            "tool_call_id": frame.tool_call_id,
                            "parent_tool_call_id": frame.tool_parent_id,
                            "timestamp_source": "extension_receipt",
                            "reported_phase": frame.type},
            )
            event, payload = bounded_payload(
                event, {"arguments": arguments, "content": frame.tool_result},
                self.collector.capture_content, self.max_body_bytes,
            )
            batch = TrailImport(trail_id, [(event, payload)], [], "ok", 0, frame.model, created, at)
            self.collector.store.import_session(batch, incremental=True)
            tool: dict[str, JsonValue] = {
                "name": frame.tool_name, "call_id": frame.tool_call_id,
                "status": "reported error" if status == "error" else (
                    "reported result" if frame.type == "tool_end" else "reported active"
                ),
                "timestamp": at.isoformat(), "timestamp_precision": "live_receipt",
            }
            if self.collector.capture_content:
                clean_args = sanitize(arguments).value
                tool["arguments"] = clean_args
                if frame.tool_result is not None:
                    tool["result"] = preview_text(
                        frame.tool_result, complete=frame.type == "tool_end",
                    )
                elif "result" in previous_tool:
                    tool["result"] = previous_tool["result"]
            if frame.type == "tool_end" and frame.tool_duration_ms is not None:
                tool["duration_ms"] = frame.tool_duration_ms
            budget = min(self.max_body_bytes, MAX_LIVE_TOOL_BYTES)
            if len(canonical(tool)) > budget:
                tool.pop("arguments", None)
                tool.pop("result", None)
                tool["truncated"] = True
                self.gap("Pi live tool preview exceeds its byte limit")
            self.tools.pop(tool_key, None)
            self.tools[tool_key] = tool
            evicted = 0
            while sum(len(canonical(item)) for item in self.tools.values()) > budget:
                self.tools.pop(next(iter(self.tools)))
                evicted += 1
            if evicted:
                self.gap("Pi live tool preview byte limit was reached")
        if frame.type == "gap":
            message = "Pi extension reported lost live events"
            self.gap(message)
            self._record_gap(trail_id, str(path), created.isoformat(), frame.model,
                             frame.stream_id, f"reported:{frame.sequence}", message, reported=True)
            if not frame.running:
                self.glass.interrupt_pi_live(trail_id, frame.stream_id)
        elif frame.type != "entry" or (
            isinstance(entry_message, dict) and entry_message.get("role") == "assistant"
        ):
            try:
                self.glass.sync_pi_live(
                    trail_id, frame.message_id, created, frame.model,
                    frame.text if self.collector.capture_content else "",
                    running=frame.running, entry_id=entry_id, thinking=thinking,
                    tools=[tool for (stream, _), tool in self.tools.items()
                           if stream == frame.stream_id],
                    activity_id=frame.stream_id,
                    result_status=result_status, error=reported_error,
                )
            except ValueError:
                raise CaptureFormatError("Pi live preview could not be accepted") from None
        if frame.running:
            self.active_streams[frame.stream_id] = (trail_id, time.monotonic(), frame.model)
        else:
            self.active_streams.pop(frame.stream_id, None)
        if not frame.running:
            if frame.type in {"end", "entry"}:
                self.confirmed_entries.pop((frame.stream_id, frame.message_id), None)
                self.entry_results.pop((frame.stream_id, frame.message_id), None)
            self.completed.add(frame.stream_id)
            self.tools = {
                key: value for key, value in self.tools.items()
                if key[0] != frame.stream_id
            }
        else:
            self.completed.discard(frame.stream_id)
        self.sequences[frame.stream_id] = frame.sequence
        self.identities[frame.stream_id] = identity
        self.accepted += 1

    def expire(self) -> None:
        cutoff = time.monotonic() - LIVE_TIMEOUT_SECONDS
        expired = [
            stream for stream, (_, seen, _) in self.active_streams.items() if seen < cutoff
        ]
        for stream in expired:
            trail, _, model = self.active_streams.pop(stream)
            self.glass.interrupt_pi_live(trail, stream)
            self.completed.add(stream)
            self.tools = {
                key: value for key, value in self.tools.items() if key[0] != stream
            }
            message = "Pi live stream stopped without a completion event"
            self.gap(message)
            _, path, created, _ = self.identities[stream]
            self._record_gap(trail, path, created, model, stream, "timeout", message)

    def close(self) -> None:
        for stream, (trail, _, _) in self.active_streams.items():
            self.glass.interrupt_pi_live(trail, stream)
        self.active_streams.clear()

    def disclosure(self) -> dict[str, JsonValue]:
        return {
            "enabled": True,
            "status": (
                "degraded" if self.coverage_gaps else "watching" if self.accepted else "waiting"
            ),
            "accepted_events": self.accepted,
            "coverage_gaps": self.coverage_gaps,
            "last_error": self.last_error,
        }
