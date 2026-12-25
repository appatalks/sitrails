from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from pydantic import JsonValue

from sitrails.models import Event, Status, TrailImport
from sitrails.pi_stream import preview_text
from sitrails.redaction import parse_json, sanitize
from sitrails.storage import first_line

FRAME_BOUNDARY = re.compile(rb"(?:\r\n|\r|\n){2}")
MAX_GLASS_SESSIONS = 256
MAX_SESSION_SNAPSHOT_SIGNATURES = 1024
MAX_PREVIEW_ACTIVE_REQUESTS = 256
MAX_SDK_TOOL_CONTEXT_COUNT = 256
MAX_SDK_TOOL_CONTEXT_BYTES = 256 * 1024
MAX_PI_PREVIEW_ENTRIES = 128
MAX_PI_REASONING_BYTES = 256 * 1024


def after_cursor(item: dict[str, JsonValue], cursor: int) -> bool:
    seq = item.get("seq")
    return isinstance(seq, int) and not isinstance(seq, bool) and seq > cursor


def snapshot_signature(value: JsonValue) -> str:
    canonical = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


class SSEFrames:
    def __init__(self, limit: int):
        self.buffer = bytearray()
        self.limit = limit
        self.discarded = False

    def feed(self, chunk: bytes) -> list[dict[str, JsonValue]]:
        if self.discarded:
            return []
        self.buffer.extend(chunk)
        if len(self.buffer) > self.limit:
            self.buffer.clear()
            self.discarded = True
            return []
        result: list[dict[str, JsonValue]] = []
        while match := FRAME_BOUNDARY.search(self.buffer):
            frame = bytes(self.buffer[: match.start()])
            del self.buffer[: match.end()]
            data = b"\n".join(
                line[5:].lstrip(b" ")
                for line in frame.splitlines()
                if line.startswith(b"data:")
            )
            if not data or data.strip() == b"[DONE]":
                continue
            try:
                value = parse_json(data)
            except (ValueError, UnicodeError, RecursionError):
                continue
            if isinstance(value, dict):
                result.append(value)
        return result


@dataclass
class GlassSession:
    session_id: UUID
    trail_id: UUID
    agent: str
    model: str
    path: str
    started_at: str
    title: str | None = None
    group_key: str | None = None
    status: Status = "active"
    active_requests: int = 0
    last_activity: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_seq: int = 0
    truncated: bool = False
    byte_count: int = 0
    items: list[dict[str, JsonValue]] = field(default_factory=list)
    snapshot_signatures: dict[tuple[UUID, str], str] = field(default_factory=dict)
    snapshot_limit_reached: bool = False
    active_request_limit_reached: bool = False
    sdk_tools: dict[str, list[dict[str, JsonValue]]] = field(default_factory=dict)
    sdk_tool_order: dict[tuple[str, str], None] = field(default_factory=dict)
    sdk_tool_context_truncated: bool = False
    sdk_active_requests: set[str] = field(default_factory=set)
    otel_active_requests: set[tuple[UUID, str]] = field(default_factory=set)
    pi_active_messages: set[UUID] = field(default_factory=set)
    pi_reasoning: dict[str, str] = field(default_factory=dict)
    preview_id: UUID = field(default_factory=uuid4)


class AgentGlass:
    def __init__(
        self,
        capture_content: bool,
        max_session_bytes: int,
        capture_copilot_reasoning: bool = False,
        capture_pi_reasoning: bool = False,
    ):
        self.capture_content = capture_content
        self.max_session_bytes = max_session_bytes
        self.capture_copilot_reasoning = capture_copilot_reasoning
        self.capture_pi_reasoning = capture_pi_reasoning
        self.sessions: dict[UUID, GlassSession] = {}
        self.request_sessions: dict[UUID, UUID] = {}
        self.copilot_active: dict[UUID, set[str]] = {}
        self.copilot_group_by_trail: dict[UUID, str] = {}
        self.cursor = 0
        self.retired_session_count = 0
        self.retired_active_session_count = 0
        self.retired_active_request_limit_count = 0

    def configure(
        self, capture_content: bool, capture_copilot_reasoning: bool = False,
        capture_pi_reasoning: bool = False,
    ) -> None:
        self.capture_content = capture_content
        self.capture_copilot_reasoning = capture_copilot_reasoning
        self.capture_pi_reasoning = capture_pi_reasoning

    @staticmethod
    def _content(payload: JsonValue) -> str:
        if isinstance(payload, str):
            return payload
        if isinstance(payload, list):
            return "\n".join(part for part in payload if isinstance(part, str))
        if isinstance(payload, dict):
            value = payload.get("content")
            if isinstance(value, str):
                return value
            if isinstance(value, list):
                return "\n".join(part for part in value if isinstance(part, str))
        return ""

    @staticmethod
    def _user_input(payload: JsonValue) -> str:
        if not isinstance(payload, dict):
            return ""
        messages = payload.get("messages")
        if isinstance(messages, list):
            for message in reversed(messages):
                if isinstance(message, dict) and message.get("role") == "user":
                    content = AgentGlass._otel_content(
                        message.get("content", message.get("parts"))
                    )
                    if content:
                        return content
            return ""
        return AgentGlass._otel_content(payload.get("prompt", payload.get("input")))

    @staticmethod
    def _short_title(value: str) -> str | None:
        clean = sanitize(value).value
        if not isinstance(clean, str):
            return None
        title = first_line(clean)
        return title[:61] + "..." if title and len(title) > 64 else title

    @staticmethod
    def _native_stream(instance: str) -> tuple[str, str]:
        parts = instance.replace("\\", "/").rstrip("/").split("/")
        for index, part in enumerate(parts[:-1]):
            if (
                part.lower() == "user"
                and index > 0
                and index + 2 < len(parts)
                and parts[index + 1].lower() == "workspacestorage"
                and parts[index - 1] in {"Code", "Code - Insiders"}
            ):
                product = parts[index - 1]
                workspace = parts[index + 2]
                label = "VS Code Insiders" if product == "Code - Insiders" else "VS Code"
                return (
                    f"vscode:{product.lower()}:{workspace}",
                    f"{label} / Copilot · {workspace[:6]}",
                )
        identity = hashlib.sha256(instance.encode()).hexdigest()[:16]
        return f"vscode-source:{identity}", f"VS Code Copilot · {identity[:6]}"

    def start(self, event: Event, payload: JsonValue, group_key: str | None = None) -> None:
        agent = str(event.attributes.get("agent", "Unidentified client"))
        path = str(event.attributes.get("path", ""))
        session = self._matching_session(group_key, agent, event.actor.name, path)
        limit_rollover = (
            session is not None and session.active_requests >= MAX_PREVIEW_ACTIVE_REQUESTS
        )
        if limit_rollover and session is not None:
            self._retire_session(session.session_id, active_request_limit=True)
            session = None
        if session is None:
            session = GlassSession(
                session_id=event.event_id,
                trail_id=event.trail_id,
                agent=agent,
                model=event.actor.name,
                path=path,
                started_at=event.timestamp.isoformat(),
                title=self._short_title(agent) if agent != "Unidentified client" else None,
                group_key=group_key,
                active_request_limit_reached=limit_rollover,
                truncated=limit_rollover,
            )
            self.sessions[event.event_id] = session
        session.active_requests += 1
        session.status = "active"
        session.last_activity = datetime.now(UTC)
        self.request_sessions[event.event_id] = session.session_id
        self._append(
            session,
            "request",
            sanitize(payload, omit_reasoning=False).value if self.capture_content else None,
        )
        self._trim_sessions()

    def delta(self, request_id: UUID, payload: JsonValue) -> None:
        session = self._request_session(request_id)
        if session is None:
            return
        self._append(
            session,
            "stream",
            sanitize(payload, omit_reasoning=False).value if self.capture_content else None,
        )

    def complete(
        self,
        request_id: UUID,
        status: Status,
        payload: JsonValue,
        streamed: bool,
    ) -> None:
        session = self._request_session(request_id)
        if session is None:
            return
        self.request_sessions.pop(request_id, None)
        session.active_requests = max(0, session.active_requests - 1)
        session.status = "active" if session.active_requests else status
        session.last_activity = datetime.now(UTC)
        content = None
        if self.capture_content and not streamed and payload is not None:
            content = sanitize(payload, omit_reasoning=False).value
        self._append(session, "complete", content)

    def sync_pi_live(
        self, trail_id: UUID, message_id: UUID, started_at: datetime, model: str, text: str,
        *, running: bool, entry_id: str | None = None, thinking: str | None = None,
        tools: list[dict[str, JsonValue]] | None = None, activity_id: UUID | None = None,
        result_status: Status = "ok", error: str | None = None,
    ) -> None:
        if sum(len(value.encode("utf-8")) for value in (text, thinking or "", error or "")) > (
            self.max_session_bytes
        ):
            raise ValueError("Pi live message exceeds the preview limit")
        if started_at.tzinfo is None or started_at.utcoffset() is None:
            raise ValueError("Pi live timestamp must include a timezone")
        if not model or len(model) > 200:
            raise ValueError("Invalid Pi live model")
        if entry_id is not None and (not entry_id or len(entry_id) > 200):
            raise ValueError("Invalid Pi saved entry identifier")
        session_id = uuid5(trail_id, "sitrails:agent-glass:pi")
        session = self.sessions.get(session_id)
        clean_model = sanitize(model).value
        assert isinstance(clean_model, str)
        if session is None:
            session = GlassSession(
                session_id=session_id, trail_id=trail_id, agent="Pi", model=clean_model,
                path="Pi live extension", started_at=started_at.astimezone(UTC).isoformat(),
                group_key=f"pi:{trail_id}", status="ok",
            )
            self.sessions[session_id] = session
        previous = (session.status, session.active_requests, session.truncated)
        previous_seq = session.updated_seq
        previous_model = session.model
        active_id = activity_id or message_id
        if running:
            if (
                active_id not in session.pi_active_messages
                and len(session.pi_active_messages) >= MAX_PREVIEW_ACTIVE_REQUESTS
            ):
                raise ValueError("Pi live preview exceeds the active-message limit")
            session.pi_active_messages.add(active_id)
        else:
            session.pi_active_messages.discard(active_id)
        session.model = clean_model
        session.path = "Pi live extension"
        session.active_requests = len(session.pi_active_messages)
        session.status = "active" if session.active_requests else result_status
        session.last_activity = datetime.now(UTC)
        live_key = f"pi-live:{message_id}"
        request_id = (
            "pi:" + hashlib.sha256(entry_id.encode()).hexdigest()
            if entry_id is not None else live_key
        )
        snapshot: dict[str, JsonValue] = {
            "request_id": request_id, "status": "active" if running else result_status,
        }
        if entry_id is not None:
            snapshot["replaces_request_id"] = live_key
        if self.capture_content:
            complete = entry_id is not None or not running
            snapshot["response"] = preview_text(text, complete=complete)
            if error is not None:
                snapshot["error"] = preview_text(error, complete=True)
            if thinking is not None and self.capture_pi_reasoning:
                clean_thinking = preview_text(thinking, complete=complete)
                snapshot["reasoning"] = clean_thinking
                if entry_id is not None:
                    session.pi_reasoning.pop(request_id, None)
                    session.pi_reasoning[request_id] = clean_thinking
                    budget = min(self.max_session_bytes, MAX_PI_REASONING_BYTES)
                    while (
                        len(session.pi_reasoning) > MAX_PI_PREVIEW_ENTRIES
                        or sum(
                            len(value.encode("utf-8")) for value in session.pi_reasoning.values()
                        ) > budget
                    ):
                        session.pi_reasoning.pop(next(iter(session.pi_reasoning)))
                        session.truncated = True
        if tools:
            tool_values: list[JsonValue] = [tool for tool in tools]
            snapshot["tools"] = sanitize(tool_values).value
        snapshot_key = (trail_id, live_key)
        if snapshot_key not in session.snapshot_signatures:
            live_keys = [
                key for key in session.snapshot_signatures if key[1].startswith("pi-live:")
            ]
            if len(live_keys) >= MAX_PI_PREVIEW_ENTRIES:
                session.snapshot_signatures.pop(live_keys[0])
                session.truncated = True
        if self._admit_snapshot(session, snapshot_key):
            signature = snapshot_signature(snapshot)
            if session.snapshot_signatures.get(snapshot_key) != signature:
                self._append(session, "pi_snapshot", snapshot)
                session.snapshot_signatures[snapshot_key] = signature
        self._publish_metadata_change(session, previous, previous_seq)
        if session.updated_seq == previous_seq and session.model != previous_model:
            self.cursor += 1
            session.updated_seq = self.cursor
        self._trim_sessions()

    def interrupt_pi_live(self, trail_id: UUID, activity_id: UUID) -> None:
        session_id = uuid5(trail_id, "sitrails:agent-glass:pi")
        session = self.sessions.get(session_id)
        if session is None or activity_id not in session.pi_active_messages:
            return
        previous = (session.status, session.active_requests, session.truncated)
        previous_seq = session.updated_seq
        session.pi_active_messages.discard(activity_id)
        session.active_requests = len(session.pi_active_messages)
        session.status = "active" if session.active_requests else "error"
        session.truncated = True
        self._publish_metadata_change(session, previous, previous_seq)

    def sync_pi(self, batch: TrailImport) -> None:
        if not batch.events:
            return
        snapshots: dict[str, dict[str, JsonValue]] = {}
        for event, payload in batch.events:
            original = event.attributes.get("original_event_id")
            if not isinstance(original, str):
                continue
            key = hashlib.sha256(original.encode()).hexdigest()
            snapshot = snapshots.setdefault(key, {
                "request_id": f"pi:{key}", "status": event.status,
            })
            if event.kind == "session.context" and self.capture_content:
                context = sanitize(payload).value
                snapshot["context"] = json.dumps(context, ensure_ascii=True)
            elif event.kind == "user.message" and self.capture_content:
                snapshot["input"] = self._content(payload)
            elif event.kind == "assistant.message":
                snapshot["status"] = event.status
                if self.capture_content:
                    snapshot["response"] = self._content(payload)
            elif event.kind == "assistant.error":
                snapshot["status"] = event.status
                if self.capture_content:
                    snapshot["error"] = self._content(payload)
            elif event.kind in {"tool.declared", "tool.completed"}:
                tools = snapshot.setdefault("tools", [])
                assert isinstance(tools, list)
                tool: dict[str, JsonValue] = {
                    "name": event.actor.name,
                    "call_id": event.attributes.get("tool_call_id"),
                    "status": (
                        "requested" if event.kind == "tool.declared"
                        else "reported error" if event.status == "error" else "reported result"
                    ),
                    "timestamp": event.timestamp.isoformat(),
                    "timestamp_precision": (
                        "model_response" if event.kind == "tool.declared" else "session_log"
                    ),
                }
                if self.capture_content and isinstance(payload, dict):
                    if event.kind == "tool.declared":
                        tool["arguments"] = payload.get("arguments")
                    else:
                        tool["result"] = payload.get("content")
                tools.append(tool)
        if not snapshots:
            return
        selected = list(snapshots)[-MAX_PI_PREVIEW_ENTRIES:]
        session_id = uuid5(batch.trail_id, "sitrails:agent-glass:pi")
        session = self.sessions.get(session_id)
        clean_model = sanitize(batch.model).value
        assert isinstance(clean_model, str)
        if session is None:
            session = GlassSession(
                session_id=session_id, trail_id=batch.trail_id, agent="Pi",
                model=clean_model, path="Pi saved session", started_at=batch.started_at.isoformat(),
                group_key=f"pi:{batch.trail_id}", status="ok",
            )
            self.sessions[session_id] = session
        previous_metadata = (session.status, session.active_requests, session.truncated)
        previous_seq = session.updated_seq
        previous_model = session.model
        session.model = clean_model
        session.last_activity = datetime.now(UTC)
        session.truncated |= batch.truncated or len(snapshots) > MAX_PI_PREVIEW_ENTRIES
        retained = {(batch.trail_id, key) for key in selected}
        session.snapshot_signatures = {
            key: value for key, value in session.snapshot_signatures.items()
            if key in retained or key[1].startswith("pi-live:")
        }
        for key in selected:
            reasoning = session.pi_reasoning.get(f"pi:{key}")
            if reasoning is not None and self.capture_pi_reasoning and self.capture_content:
                snapshots[key]["reasoning"] = reasoning
            clean = sanitize(snapshots[key]).value
            snapshot_key = (batch.trail_id, key)
            signature = snapshot_signature(clean)
            if session.snapshot_signatures.get(snapshot_key) != signature:
                self._append(session, "pi_snapshot", clean)
                session.snapshot_signatures[snapshot_key] = signature
        self._publish_metadata_change(session, previous_metadata, previous_seq)
        if session.updated_seq == previous_seq and session.model != previous_model:
            self.cursor += 1
            session.updated_seq = self.cursor
        self._trim_sessions()

    def sync_cli(self, batch: TrailImport) -> None:
        """Mirror bounded saved-session snapshots for the AI coding CLI collectors."""
        if not batch.events:
            return
        source = batch.events[0][0].source
        if source.type not in {
            "claude_code_session", "codex_session", "gemini_cli_session",
        }:
            return
        prefix = source.type.split("_", 1)[0]
        agent = source.name.removesuffix(" session").removesuffix(" chat log")
        snapshots: dict[str, dict[str, JsonValue]] = {}
        for event, payload in batch.events:
            original = event.attributes.get("original_event_id")
            key_source = original if isinstance(original, str) else str(event.event_id)
            key = hashlib.sha256(key_source.encode()).hexdigest()
            snapshot = snapshots.setdefault(key, {
                "request_id": f"{prefix}:{key}", "status": event.status,
            })
            if event.kind == "user.message" and self.capture_content:
                snapshot["input"] = self._content(payload)
            elif event.kind == "assistant.message":
                snapshot["status"] = event.status
                if self.capture_content:
                    snapshot["response"] = self._content(payload)
            elif event.kind in {"tool.declared", "tool.completed"}:
                tools = snapshot.setdefault("tools", [])
                assert isinstance(tools, list)
                tool: dict[str, JsonValue] = {
                    "name": event.actor.name,
                    "call_id": event.attributes.get("tool_call_id"),
                    "status": (
                        "requested" if event.kind == "tool.declared"
                        else "reported error" if event.status == "error" else "reported result"
                    ),
                    "timestamp": event.timestamp.isoformat(),
                    "timestamp_precision": (
                        "model_response" if event.kind == "tool.declared" else "session_log"
                    ),
                }
                if self.capture_content and isinstance(payload, dict):
                    if event.kind == "tool.declared":
                        tool["arguments"] = payload.get("arguments")
                    else:
                        tool["result"] = payload.get("content")
                tools.append(tool)
        if not snapshots:
            return
        selected = list(snapshots)[-MAX_PI_PREVIEW_ENTRIES:]
        session_id = uuid5(batch.trail_id, f"sitrails:agent-glass:{prefix}")
        session = self.sessions.get(session_id)
        clean_model = sanitize(batch.model).value
        assert isinstance(clean_model, str)
        if session is None:
            session = GlassSession(
                session_id=session_id, trail_id=batch.trail_id, agent=agent,
                model=clean_model, path=source.name, started_at=batch.started_at.isoformat(),
                group_key=f"{prefix}:{batch.trail_id}", status="ok",
            )
            self.sessions[session_id] = session
        previous_metadata = (session.status, session.active_requests, session.truncated)
        previous_seq = session.updated_seq
        previous_model = session.model
        session.model = clean_model
        session.last_activity = datetime.now(UTC)
        session.truncated |= batch.truncated or len(snapshots) > MAX_PI_PREVIEW_ENTRIES
        retained = {(batch.trail_id, key) for key in selected}
        session.snapshot_signatures = {
            key: value for key, value in session.snapshot_signatures.items()
            if key in retained
        }
        for key in selected:
            clean = sanitize(snapshots[key]).value
            snapshot_key = (batch.trail_id, key)
            signature = snapshot_signature(clean)
            if session.snapshot_signatures.get(snapshot_key) != signature:
                self._append(session, "cli_snapshot", clean)
                session.snapshot_signatures[snapshot_key] = signature
        self._publish_metadata_change(session, previous_metadata, previous_seq)
        if session.updated_seq == previous_seq and session.model != previous_model:
            self.cursor += 1
            session.updated_seq = self.cursor
        self._trim_sessions()

    def sync_copilot(self, batch: TrailImport) -> None:
        if not batch.events:
            return
        source_name = batch.events[0][0].source.name
        if source_name == "Copilot OpenTelemetry":
            self._sync_copilot_otel(batch)
            return
        if source_name == "Copilot SDK session":
            self._sync_copilot_sdk(batch)
            return
        if source_name != "Copilot VS Code session":
            return

        requests: dict[str, list[tuple[Event, JsonValue]]] = {}
        for event, payload in batch.events:
            request_id = event.attributes.get("request_id")
            if isinstance(request_id, str):
                requests.setdefault(request_id, []).append((event, payload))

        active = {
            request_id
            for request_id, items in requests.items()
            if any(
                event.kind == "assistant.message" and event.status == "active"
                for event, _ in items
            )
        }
        previous = self.copilot_active.get(batch.trail_id, set())
        changed = active | previous
        if not changed:
            return

        source = batch.events[0][0].source
        stream_key, label = self._native_stream(source.instance)
        session_id = uuid5(NAMESPACE_URL, f"sitrails:agent-glass:{stream_key}")
        session = self.sessions.get(session_id)

        def new_session(*, limit_reached: bool = False) -> GlassSession:
            result = GlassSession(
                session_id=session_id,
                trail_id=batch.trail_id,
                agent=label,
                model=batch.model,
                path="VS Code Copilot Chat",
                started_at=batch.started_at.isoformat(),
                group_key=stream_key,
                active_request_limit_reached=limit_reached,
                truncated=limit_reached,
            )
            self.sessions[session_id] = result
            return result

        if session is None:
            session = new_session()
        selected = set([request_id for request_id in requests if request_id in active][
            -MAX_PREVIEW_ACTIVE_REQUESTS:
        ])
        other_active = sum(
            len(request_ids)
            for trail_id, request_ids in self.copilot_active.items()
            if trail_id != batch.trail_id
            and self.copilot_group_by_trail.get(trail_id) == stream_key
        )
        overflow = other_active + len(active) > MAX_PREVIEW_ACTIVE_REQUESTS
        unchanged_overflow = (
            session.active_request_limit_reached
            and len(active) > MAX_PREVIEW_ACTIVE_REQUESTS
            and not other_active
            and selected == previous
        )
        if overflow and not unchanged_overflow:
            self._retire_session(session_id, active_request_limit=True)
            session = new_session(limit_reached=True)
            previous = set()
        active = selected
        changed = active | previous

        previous_metadata = (session.status, session.active_requests, session.truncated)
        previous_seq = session.updated_seq
        self.copilot_group_by_trail[batch.trail_id] = stream_key
        session.trail_id = batch.trail_id
        session.model = batch.model
        session.agent = label
        session.truncated |= batch.truncated
        session.started_at = min(session.started_at, batch.started_at.isoformat())
        session.active_requests = sum(
            len(request_ids)
            for trail_id, request_ids in self.copilot_active.items()
            if self.copilot_group_by_trail.get(trail_id) == stream_key
        )
        session.status = "active" if session.active_requests else batch.status
        session.last_activity = datetime.now(UTC)
        for request_id, items in requests.items():
            if request_id not in changed:
                continue
            user_payload: JsonValue = None
            assistant_payload: JsonValue = None
            assistant_status: Status = "ok"
            tools: list[JsonValue] = []
            for event, payload in items:
                if event.kind == "user.message":
                    user_payload = payload
                elif event.kind == "assistant.message":
                    assistant_payload = payload
                    assistant_status = event.status
                elif event.kind == "tool.reported":
                    tool: dict[str, JsonValue] = {
                        "name": event.actor.name,
                        "status": event.status,
                        "timestamp": event.timestamp.isoformat(),
                        "timestamp_precision": event.attributes.get("timestamp_precision"),
                        "call_id": event.attributes.get("tool_call_id"),
                    }
                    if isinstance(payload, dict):
                        if payload:
                            tool["details"] = payload
                        keys = (
                            ("invocationMessage", "pastTenseMessage")
                            if event.status == "active"
                            else ("pastTenseMessage", "invocationMessage")
                        )
                        for key in keys:
                            value = payload.get(key)
                            if isinstance(value, str):
                                tool["message"] = value
                                break
                    tools.append(tool)

            status = "active" if request_id in active else assistant_status
            snapshot: dict[str, JsonValue] = {
                "request_id": f"{batch.trail_id}:{request_id}",
                "trail_id": str(batch.trail_id),
                "status": status,
            }
            if self.capture_content:
                snapshot.update(
                    {
                        "input": self._content(user_payload),
                        "response": self._content(assistant_payload),
                        "tools": tools,
                    }
                )
                if isinstance(assistant_payload, dict):
                    if self.capture_copilot_reasoning:
                        reasoning = self._content(assistant_payload.get("visible_reasoning"))
                        if reasoning:
                            snapshot["reasoning"] = reasoning
                    error = assistant_payload.get("error")
                    if isinstance(error, str):
                        snapshot["error"] = error
            clean = sanitize(snapshot, omit_reasoning=False).value
            snapshot_key = (batch.trail_id, request_id)
            if not self._admit_snapshot(session, snapshot_key):
                continue
            signature = snapshot_signature(clean)
            if session.snapshot_signatures.get(snapshot_key) != signature:
                self._append(session, "copilot_snapshot", clean)
            session.snapshot_signatures[snapshot_key] = signature

        if active:
            self.copilot_active[batch.trail_id] = active
        else:
            self.copilot_active.pop(batch.trail_id, None)
            self.copilot_group_by_trail.pop(batch.trail_id, None)
        session.active_requests = sum(
            len(request_ids)
            for trail_id, request_ids in self.copilot_active.items()
            if self.copilot_group_by_trail.get(trail_id) == stream_key
        )
        session.status = "active" if session.active_requests else batch.status
        self._publish_metadata_change(session, previous_metadata, previous_seq)
        self._trim_sessions()

    @staticmethod
    def _otel_content(value: JsonValue) -> str:
        if isinstance(value, str):
            return value
        if isinstance(value, list):
            return "\n".join(
                text for item in value if (text := AgentGlass._otel_content(item))
            )
        if isinstance(value, dict):
            for key in ("messages", "content", "parts", "text", "reasoning", "arguments", "result"):
                child = value.get(key)
                if child is not None:
                    text = AgentGlass._otel_content(child)
                    if text:
                        return text
        return ""

    def _sync_copilot_otel(self, batch: TrailImport) -> None:
        if not batch.events:
            return
        first = batch.events[0][0]
        stream_id = first.attributes.get("stream_id")
        stream_label = first.attributes.get("stream_label")
        if not isinstance(stream_id, str):
            stream_id = first.source.instance
        if not isinstance(stream_label, str):
            stream_label = "VS Code Copilot"
        session_id = uuid5(NAMESPACE_URL, f"sitrails:agent-glass:copilot-otel:{stream_id}")

        spans: dict[str, dict[str, JsonValue]] = {}
        for event, payload in batch.events:
            if event.span_id is None:
                continue
            snapshot = spans.setdefault(
                event.span_id,
                {
                    "request_id": f"{event.trace_id}:{event.span_id}",
                    "trail_id": str(batch.trail_id),
                    "trace_id": event.trace_id or "",
                    "operation": event.attributes.get("operation", "unknown"),
                    "status": event.status,
                    "input": "",
                    "response": "",
                    "tools": [],
                    "errors": [],
                },
            )
            content = self._otel_content(payload) if self.capture_content else ""
            if event.kind == "model.request":
                snapshot["input"] = content
                snapshot["user_input"] = self._user_input(payload) if self.capture_content else ""
            elif event.kind == "assistant.message":
                snapshot["response"] = content
            elif event.kind == "assistant.reasoning" and self.capture_copilot_reasoning:
                snapshot["reasoning"] = content
            elif event.kind == "tool.completed":
                tools = snapshot["tools"]
                if isinstance(tools, list):
                    tool: dict[str, JsonValue] = {
                        "name": event.attributes.get("tool_name", event.actor.name),
                        "status": event.status,
                        "call_id": event.span_id,
                        "completed_at": event.timestamp.isoformat(),
                        "timestamp_precision": "span",
                    }
                    if event.duration_ms is not None:
                        tool["started_at"] = (
                            event.timestamp - timedelta(milliseconds=event.duration_ms)
                        ).isoformat()
                        tool["duration_ms"] = event.duration_ms
                    if self.capture_content and payload is not None:
                        tool["details"] = payload
                    tools.append(tool)
            elif event.status == "error":
                errors = snapshot["errors"]
                error_type = event.attributes.get("error_type")
                if isinstance(errors, list):
                    errors.append(str(error_type or event.subject))

        snapshots = [
            (span_id, snapshot)
            for span_id, snapshot in spans.items()
            if any(
                snapshot.get(key)
                for key in ("input", "response", "reasoning", "tools", "errors")
            )
        ]
        if not snapshots:
            return

        session = self.sessions.get(session_id)

        def new_session(*, limit_reached: bool = False) -> GlassSession:
            result = GlassSession(
                session_id=session_id,
                trail_id=batch.trail_id,
                agent=stream_label,
                model=batch.model,
                path="VS Code Copilot Chat",
                started_at=batch.started_at.isoformat(),
                group_key=f"copilot-otel:{stream_id}",
                active_request_limit_reached=limit_reached,
                truncated=limit_reached,
            )
            self.sessions[session_id] = result
            return result

        if session is None:
            session = new_session()
        previous_active = session.otel_active_requests
        observed = {(batch.trail_id, span_id) for span_id, _ in snapshots}
        incoming_order = [
            (batch.trail_id, span_id)
            for span_id, snapshot in snapshots
            if snapshot["status"] == "active"
        ]
        incoming_active = set(incoming_order)
        remaining_active = previous_active - observed
        selected = set(incoming_order[-MAX_PREVIEW_ACTIVE_REQUESTS:])
        overflow = len(remaining_active | incoming_active) > MAX_PREVIEW_ACTIVE_REQUESTS
        unchanged_overflow = (
            session.active_request_limit_reached
            and len(incoming_active) > MAX_PREVIEW_ACTIVE_REQUESTS
            and not remaining_active
            and selected == previous_active
        )
        if overflow and not unchanged_overflow:
            self._retire_session(session_id, active_request_limit=True)
            session = new_session(limit_reached=True)
            previous_active = set()
            remaining_active = set()
        active = remaining_active | selected
        previous_metadata = (session.status, session.active_requests, session.truncated)
        previous_seq = session.updated_seq
        session.trail_id = batch.trail_id
        session.agent = stream_label
        session.model = batch.model
        session.started_at = min(session.started_at, batch.started_at.isoformat())
        session.otel_active_requests = active
        session.active_requests = len(active)
        session.status = "active" if active else batch.status
        session.last_activity = datetime.now(UTC)

        for span_id, snapshot in snapshots:
            clean = sanitize(snapshot, omit_reasoning=False).value
            snapshot_key = (batch.trail_id, span_id)
            if snapshot["status"] == "active" and snapshot_key not in active:
                continue
            if (
                session.active_request_limit_reached
                and snapshot["status"] != "active"
                and snapshot_key not in previous_active
                and snapshot_key not in session.snapshot_signatures
            ):
                continue
            if not self._admit_snapshot(session, snapshot_key):
                continue
            signature = snapshot_signature(clean)
            if session.snapshot_signatures.get(snapshot_key) != signature:
                self._append(session, "copilot_snapshot", clean)
                session.snapshot_signatures[snapshot_key] = signature
        self._publish_metadata_change(session, previous_metadata, previous_seq)
        self._trim_sessions()

    def _sync_copilot_sdk(self, batch: TrailImport, *, limit_rollover: bool = False) -> None:
        session_id = uuid5(batch.trail_id, "sitrails:agent-glass:copilot-sdk")
        existing_session = self.sessions.get(session_id)
        request_order: list[str] = []
        request_input: dict[str, str] = {}
        responses: dict[str, list[str]] = {}
        reasoning: dict[str, list[str]] = {}
        tools: dict[str, dict[str, dict[str, JsonValue]]] = {}
        statuses: dict[str, Status] = {}
        original_requests: dict[str, str] = {}
        turn_requests: dict[str, str] = {}
        open_turns: set[str] = set()
        touched_tools: dict[tuple[str, str], None] = {}
        clean_tool_keys: dict[tuple[str, str], tuple[str, str]] = {}
        current_request: str | None = None

        def ensure_request(request_id: str) -> None:
            if request_id in request_input:
                return
            request_order.append(request_id)
            request_input[request_id] = ""
            responses[request_id] = []
            reasoning[request_id] = []
            tools[request_id] = {}
            statuses[request_id] = "ok"
            if existing_session is not None and self.capture_content:
                for tool in existing_session.sdk_tools.get(request_id, []):
                    call_id = tool.get("call_id")
                    if isinstance(call_id, str):
                        tools[request_id][call_id] = dict(tool)

        for event, payload in batch.events:
            original_id = event.attributes.get("original_event_id")
            parent_id = event.attributes.get("original_parent_id")
            original = original_id if isinstance(original_id, str) else None
            parent = parent_id if isinstance(parent_id, str) else None
            request_id: str | None = None
            sdk_request = event.attributes.get("sdk_request_id")
            reported_request = sdk_request if isinstance(sdk_request, str) else None
            if event.kind == "user.message":
                request_id = reported_request or original or str(event.event_id)
                ensure_request(request_id)
                request_input[request_id] = self._content(payload)
                current_request = request_id
                if original:
                    original_requests[original] = request_id
            elif event.kind == "assistant.turn_start":
                turn_id = event.attributes.get("turn_id")
                request_id = (
                    reported_request or original_requests.get(parent or "") or current_request
                )
                if not isinstance(turn_id, str):
                    continue
                request_id = request_id or turn_id
                ensure_request(request_id)
                turn_requests[turn_id] = request_id
                open_turns.add(turn_id)
                statuses[request_id] = "active"
                if original:
                    original_requests[original] = request_id
            elif event.kind == "assistant.turn_end":
                turn_id = event.attributes.get("turn_id")
                request_id = (
                    turn_requests.get(turn_id) if isinstance(turn_id, str) else None
                ) or reported_request
                if isinstance(turn_id, str):
                    open_turns.discard(turn_id)
                if request_id:
                    statuses[request_id] = "ok"
                if original and request_id:
                    original_requests[original] = request_id
            else:
                request_id = (
                    reported_request or original_requests.get(parent or "") or current_request
                )
                if request_id is None:
                    continue
                ensure_request(request_id)
                if original:
                    original_requests[original] = request_id
                if event.kind == "assistant.message":
                    content = self._content(payload)
                    if content:
                        responses[request_id].append(content)
                    statuses[request_id] = event.status
                    if self.capture_copilot_reasoning and isinstance(payload, dict):
                        visible = self._content(payload.get("visible_reasoning"))
                        if visible:
                            reasoning[request_id].append(visible)
                elif event.kind == "assistant.reasoning":
                    if self.capture_copilot_reasoning and isinstance(payload, dict):
                        visible = self._content(payload.get("visible_reasoning"))
                        if visible:
                            reasoning[request_id].append(visible)
                elif event.kind in {"tool.started", "tool.completed"}:
                    call_id = event.attributes.get("tool_call_id")
                    key = (
                        call_id
                        if isinstance(call_id, str)
                        else f"{event.actor.name}:{len(tools[request_id])}"
                    )
                    tool = tools[request_id].pop(key, {"call_id": key})
                    touched_key = (request_id, key)
                    touched_tools.pop(touched_key, None)
                    touched_tools[touched_key] = None
                    tool.update(
                        name=event.actor.name, status=event.status,
                        timestamp_precision="event",
                    )
                    if event.kind == "tool.started":
                        tool["started_at"] = event.timestamp.isoformat()
                        if self.capture_content and isinstance(payload, dict):
                            tool["arguments"] = payload.get("arguments")
                    else:
                        tool["completed_at"] = event.timestamp.isoformat()
                        started = tool.get("started_at")
                        if isinstance(started, str):
                            duration = (
                                event.timestamp - datetime.fromisoformat(started)
                            ).total_seconds() * 1000
                            if duration >= 0:
                                tool["duration_ms"] = duration
                        if self.capture_content and isinstance(payload, dict):
                            tool["result"] = payload.get("result")
                            tool["error"] = payload.get("error")
                    tools[request_id][key] = tool

        active = {turn_requests[turn_id] for turn_id in open_turns if turn_id in turn_requests}
        previous = existing_session.sdk_active_requests if existing_session else set()
        selected = set([request_id for request_id in request_order if request_id in active][
            -MAX_PREVIEW_ACTIVE_REQUESTS:
        ])
        overflow = len(active) > MAX_PREVIEW_ACTIVE_REQUESTS
        unchanged_overflow = (
            existing_session is not None
            and existing_session.active_request_limit_reached
            and selected == previous
        )
        if overflow and not limit_rollover and not unchanged_overflow:
            if existing_session is None:
                self.sessions[session_id] = GlassSession(
                    session_id=session_id,
                    trail_id=batch.trail_id,
                    agent="Copilot SDK",
                    model=batch.model,
                    path="Copilot SDK session",
                    started_at=batch.started_at.isoformat(),
                    group_key=f"copilot-sdk:{batch.trail_id}",
                )
            self._retire_session(session_id, active_request_limit=True)
            self._sync_copilot_sdk(batch, limit_rollover=True)
            return
        active = selected
        changed = set(request_order) | previous
        if not changed:
            return

        session = existing_session
        if session is None:
            session = GlassSession(
                session_id=session_id,
                trail_id=batch.trail_id,
                agent="Copilot SDK",
                model=batch.model,
                path="Copilot SDK session",
                started_at=batch.started_at.isoformat(),
                group_key=f"copilot-sdk:{batch.trail_id}",
                active_request_limit_reached=limit_rollover,
                truncated=limit_rollover,
            )
            self.sessions[session_id] = session

        previous_metadata = (session.status, session.active_requests, session.truncated)
        previous_seq = session.updated_seq
        session.model = batch.model
        session.truncated |= batch.truncated
        session.active_requests = len(active)
        session.status = "active" if active else batch.status
        session.last_activity = datetime.now(UTC)
        if session.active_request_limit_reached:
            changed = active | previous
        for request_id in request_order:
            if request_id not in changed:
                continue
            snapshot: dict[str, JsonValue] = {
                "request_id": request_id,
                "status": "active" if request_id in active else statuses[request_id],
            }
            if self.capture_content:
                snapshot.update(
                    {
                        "input": request_input[request_id],
                        "response": "\n".join(responses[request_id]),
                        "tools": list(tools[request_id].values()),
                    }
                )
                if self.capture_copilot_reasoning and reasoning[request_id]:
                    snapshot["reasoning"] = "\n".join(reasoning[request_id])
            clean = sanitize(snapshot, omit_reasoning=False).value
            snapshot_key = (batch.trail_id, request_id)
            if not self._admit_snapshot(session, snapshot_key):
                continue
            signature = snapshot_signature(clean)
            if session.snapshot_signatures.get(snapshot_key) != signature:
                self._append(session, "copilot_snapshot", clean)
            session.snapshot_signatures[snapshot_key] = signature
            clean_tools = clean.get("tools") if isinstance(clean, dict) else None
            if isinstance(clean_tools, list):
                retained_tools = [
                    tool for tool in clean_tools if isinstance(tool, dict)
                ]
                for raw_key, tool in zip(tools[request_id], retained_tools, strict=True):
                    clean_call_id = tool.get("call_id")
                    if isinstance(clean_call_id, str):
                        clean_tool_keys[(request_id, raw_key)] = (request_id, clean_call_id)
                if retained_tools:
                    session.sdk_tools[request_id] = retained_tools
                else:
                    session.sdk_tools.pop(request_id, None)
            else:
                session.sdk_tools.pop(request_id, None)

        retained_requests = set(request_order)
        for request_id in list(session.sdk_tools):
            if request_id not in retained_requests:
                session.sdk_tools.pop(request_id)

        self._limit_sdk_tool_context(session, [
            clean_tool_keys[key] for key in touched_tools if key in clean_tool_keys
        ])
        session.sdk_active_requests = active
        self._publish_metadata_change(session, previous_metadata, previous_seq)
        self._trim_sessions()

    def _request_session(self, request_id: UUID) -> GlassSession | None:
        session_id = self.request_sessions.get(request_id)
        return self.sessions.get(session_id) if session_id is not None else None

    def _matching_session(
        self,
        group_key: str | None,
        agent: str,
        model: str,
        path: str,
    ) -> GlassSession | None:
        sessions = reversed(self.sessions.values())
        if group_key is not None:
            return next((session for session in sessions if session.group_key == group_key), None)
        cutoff = datetime.now(UTC) - timedelta(minutes=15)
        return next(
            (
                session
                for session in sessions
                if session.group_key is None
                and session.active_requests == 0
                and session.agent == agent
                and session.model == model
                and session.path == path
                and session.last_activity >= cutoff
            ),
            None,
        )

    def clear_completed(self) -> list[str]:
        completed = [
            session_id for session_id, session in self.sessions.items()
            if session.status != "active" and session.active_requests == 0
        ]
        for session_id in completed:
            self._remove_session(session_id)
        if completed:
            self.cursor += 1
        return [str(session_id) for session_id in completed]

    def snapshot(self, since: int = 0, item_limit: int = 300) -> dict[str, JsonValue]:
        changed: list[JsonValue] = []
        for session in self.sessions.values():
            if session.updated_seq <= since:
                continue
            items: list[JsonValue] = [
                item for item in session.items if after_cursor(item, since)
            ]
            changed.append(
                {
                    "session_id": str(session.session_id),
                    "preview_id": str(session.preview_id),
                    "trail_id": str(session.trail_id),
                    "agent": session.agent,
                    "title": session.title,
                    "model": session.model,
                    "path": session.path,
                    "started_at": session.started_at,
                    "last_activity": session.last_activity.isoformat(),
                    "active_requests": session.active_requests,
                    "status": session.status,
                    "truncated": session.truncated,
                    "snapshot_limit_reached": session.snapshot_limit_reached,
                    "active_request_limit_reached": session.active_request_limit_reached,
                    "sdk_tool_context_truncated": session.sdk_tool_context_truncated,
                    "viewer_truncated": len(items) > item_limit,
                    "items": items[-item_limit:],
                }
            )
        return {
            "cursor": self.cursor,
            "capture_content": self.capture_content,
            "capture_copilot_reasoning": self.capture_copilot_reasoning,
            "capture_pi_reasoning": self.capture_pi_reasoning,
            "retired_session_count": self.retired_session_count,
            "retired_active_session_count": self.retired_active_session_count,
            "retired_active_request_limit_count": self.retired_active_request_limit_count,
            "preview_coverage_incomplete": self.retired_session_count > 0,
            "retained_sessions": [
                {"session_id": str(session.session_id), "preview_id": str(session.preview_id)}
                for session in self.sessions.values()
            ],
            "sessions": changed,
        }

    def session_log(self, session_id: UUID) -> str:
        session = self.sessions.get(session_id)
        if session is None:
            raise LookupError("Agent Glass session not found")
        header: dict[str, JsonValue] = {
            "format": "sitrails.agent-glass",
            "schema_version": 1,
            "session_id": str(session.session_id),
            "trail_id": str(session.trail_id),
            "agent": session.agent,
            "title": session.title,
            "model": session.model,
            "path": session.path,
            "started_at": session.started_at,
            "status": session.status,
            "truncated": session.truncated,
            "snapshot_limit_reached": session.snapshot_limit_reached,
            "active_request_limit_reached": session.active_request_limit_reached,
            "sdk_tool_context_truncated": session.sdk_tool_context_truncated,
        }
        return "\n".join(
            json.dumps(item, ensure_ascii=True, separators=(",", ":"))
            for item in [header, *session.items]
        ) + "\n"

    def _publish_metadata_change(
        self,
        session: GlassSession,
        previous: tuple[Status, int, bool],
        previous_seq: int,
    ) -> None:
        if (
            session.updated_seq == previous_seq
            and (session.status, session.active_requests, session.truncated) != previous
        ):
            self.cursor += 1
            session.updated_seq = self.cursor

    def _admit_snapshot(self, session: GlassSession, key: tuple[UUID, str]) -> bool:
        if key in session.snapshot_signatures:
            return True
        if not session.snapshot_limit_reached:
            if len(session.snapshot_signatures) < MAX_SESSION_SNAPSHOT_SIGNATURES:
                return True
            session.snapshot_limit_reached = True
            session.truncated = True
            self.cursor += 1
            session.updated_seq = self.cursor
        return False

    def _limit_sdk_tool_context(
        self, session: GlassSession, touched: list[tuple[str, str]],
    ) -> None:
        available: dict[tuple[str, str], dict[str, JsonValue]] = {}
        discarded = False
        for request_id, tools in session.sdk_tools.items():
            for tool in tools:
                call_id = tool.get("call_id")
                if isinstance(call_id, str):
                    discarded |= (request_id, call_id) in available
                    available[(request_id, call_id)] = tool
                else:
                    discarded = True
        order = {key: None for key in session.sdk_tool_order if key in available}
        for key in available:
            order.setdefault(key, None)
        for key in touched:
            if key in order:
                order.pop(key)
                order[key] = None

        budget = min(MAX_SDK_TOOL_CONTEXT_BYTES, self.max_session_bytes)
        used = 4
        kept: list[tuple[str, str]] = []
        requests: dict[str, int] = {}
        for request_id, call_id in reversed(order):
            tool = available[(request_id, call_id)]
            extra = len(json.dumps(
                [request_id, call_id], ensure_ascii=True, separators=(",", ":"),
            ).encode())
            extra += len(json.dumps(tool, ensure_ascii=True, separators=(",", ":")).encode())
            if kept:
                extra += 1
            if request_id in requests:
                extra += 1
            else:
                extra += len(json.dumps(request_id, ensure_ascii=True).encode()) + 3
                if requests:
                    extra += 1
            if len(kept) >= MAX_SDK_TOOL_CONTEXT_COUNT or used + extra > budget:
                continue
            used += extra
            kept.append((request_id, call_id))
            requests[request_id] = requests.get(request_id, 0) + 1

        session.sdk_tools = {}
        session.sdk_tool_order = {}
        for key in reversed(kept):
            session.sdk_tool_order[key] = None
            session.sdk_tools.setdefault(key[0], []).append(available[key])
        if (discarded or len(kept) < len(order)) and not session.sdk_tool_context_truncated:
            session.sdk_tool_context_truncated = True
            session.truncated = True
            self.cursor += 1
            session.updated_seq = self.cursor

    def _append(self, session: GlassSession, kind: str, payload: JsonValue) -> None:
        if session.title is None and self.capture_content:
            candidate = ""
            if kind == "request":
                candidate = self._user_input(payload)
            elif kind in {"copilot_snapshot", "pi_snapshot"} and isinstance(payload, dict):
                candidate = self._content(payload.get("user_input", payload.get("input")))
            if candidate:
                session.title = self._short_title(candidate)
        self.cursor += 1
        item: dict[str, JsonValue] = {
            "seq": self.cursor,
            "timestamp": datetime.now(UTC).isoformat(),
            "kind": kind,
            "payload": payload,
        }
        size = len(json.dumps(item, ensure_ascii=True, separators=(",", ":")).encode())
        if size > self.max_session_bytes:
            item["payload"] = None
            item["payload_truncated"] = True
            session.truncated = True
            size = len(json.dumps(item, ensure_ascii=True, separators=(",", ":")).encode())
            if size > self.max_session_bytes:
                session.updated_seq = self.cursor
                return
        session.items.append(item)
        session.byte_count += size
        session.updated_seq = self.cursor
        while session.byte_count > self.max_session_bytes and len(session.items) > 1:
            removed = session.items.pop(0)
            session.byte_count -= len(
                json.dumps(removed, ensure_ascii=True, separators=(",", ":")).encode()
            )
            session.truncated = True

    def _remove_session(self, session_id: UUID) -> None:
        session = self.sessions.pop(session_id)
        for request_id, owner in list(self.request_sessions.items()):
            if owner == session_id:
                self.request_sessions.pop(request_id)
        if session.group_key is not None:
            trails = [
                trail_id for trail_id, group in self.copilot_group_by_trail.items()
                if group == session.group_key
            ]
            for trail_id in trails:
                self.copilot_group_by_trail.pop(trail_id)
                self.copilot_active.pop(trail_id, None)

    def _retire_session(self, session_id: UUID, *, active_request_limit: bool = False) -> None:
        session = self.sessions[session_id]
        self.retired_session_count += 1
        if session.status == "active" or session.active_requests:
            self.retired_active_session_count += 1
        if active_request_limit:
            self.retired_active_request_limit_count += 1
        self._remove_session(session_id)
        self.cursor += 1

    def _trim_sessions(self) -> None:
        while len(self.sessions) > MAX_GLASS_SESSIONS:
            session_id = next(
                (
                    session_id for session_id, session in self.sessions.items()
                    if session.status != "active" and session.active_requests == 0
                ),
                next(iter(self.sessions)),
            )
            self._retire_session(session_id)
