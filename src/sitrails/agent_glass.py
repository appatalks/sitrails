from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import JsonValue

from sitrails.models import Event, Status, TrailImport
from sitrails.redaction import parse_json, sanitize
from sitrails.storage import first_line

FRAME_BOUNDARY = re.compile(rb"(?:\r\n|\r|\n){2}")


def after_cursor(item: dict[str, JsonValue], cursor: int) -> bool:
    seq = item.get("seq")
    return isinstance(seq, int) and not isinstance(seq, bool) and seq > cursor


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


class AgentGlass:
    def __init__(
        self,
        capture_content: bool,
        max_session_bytes: int,
        capture_copilot_reasoning: bool = False,
    ):
        self.capture_content = capture_content
        self.max_session_bytes = max_session_bytes
        self.capture_copilot_reasoning = capture_copilot_reasoning
        self.sessions: dict[UUID, GlassSession] = {}
        self.request_sessions: dict[UUID, UUID] = {}
        self.copilot_active: dict[UUID, set[str]] = {}
        self.copilot_group_by_trail: dict[UUID, str] = {}
        self.copilot_snapshots: dict[tuple[UUID, str], str] = {}
        self.otel_snapshots: dict[tuple[UUID, str], str] = {}
        self.cursor = 0

    def configure(self, capture_content: bool, capture_copilot_reasoning: bool = False) -> None:
        self.capture_content = capture_content
        self.capture_copilot_reasoning = capture_copilot_reasoning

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
        if session is None:
            session = GlassSession(
                session_id=session_id,
                trail_id=batch.trail_id,
                agent=label,
                model=batch.model,
                path="VS Code Copilot Chat",
                started_at=batch.started_at.isoformat(),
                group_key=stream_key,
            )
            self.sessions[session_id] = session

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
            signature = json.dumps(clean, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            snapshot_key = (batch.trail_id, request_id)
            if self.copilot_snapshots.get(snapshot_key) != signature:
                self._append(session, "copilot_snapshot", clean)
            if request_id in active:
                self.copilot_snapshots[snapshot_key] = signature
            else:
                self.copilot_snapshots.pop(snapshot_key, None)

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
        if session is None:
            session = GlassSession(
                session_id=session_id,
                trail_id=batch.trail_id,
                agent=stream_label,
                model=batch.model,
                path="VS Code Copilot Chat",
                started_at=batch.started_at.isoformat(),
                group_key=f"copilot-otel:{stream_id}",
            )
            self.sessions[session_id] = session
        session.trail_id = batch.trail_id
        session.agent = stream_label
        session.model = batch.model
        session.started_at = min(session.started_at, batch.started_at.isoformat())
        session.status = batch.status
        session.active_requests = sum(
            1
            for _, snapshot in snapshots
            if snapshot["status"] == "active"
        )
        session.last_activity = datetime.now(UTC)

        for span_id, snapshot in snapshots:
            clean = sanitize(snapshot, omit_reasoning=False).value
            signature = json.dumps(clean, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            snapshot_key = (session_id, f"otel:{batch.trail_id}:{span_id}")
            if self.otel_snapshots.get(snapshot_key) != signature:
                self._append(session, "copilot_snapshot", clean)
                self.otel_snapshots[snapshot_key] = signature
        self._trim_sessions()

    def _sync_copilot_sdk(self, batch: TrailImport) -> None:
        request_order: list[str] = []
        request_input: dict[str, str] = {}
        responses: dict[str, list[str]] = {}
        reasoning: dict[str, list[str]] = {}
        tools: dict[str, dict[str, dict[str, JsonValue]]] = {}
        statuses: dict[str, Status] = {}
        original_requests: dict[str, str] = {}
        turn_requests: dict[str, str] = {}
        open_turns: set[str] = set()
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
            previous = self.copilot_snapshots.get((batch.trail_id, request_id))
            if previous and self.capture_content:
                snapshot = parse_json(previous)
                previous_tools = snapshot.get("tools") if isinstance(snapshot, dict) else None
                if isinstance(previous_tools, list):
                    for tool in previous_tools:
                        if not isinstance(tool, dict):
                            continue
                        call_id = tool.get("call_id")
                        if isinstance(call_id, str):
                            tools[request_id][call_id] = tool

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
                    tool = tools[request_id].setdefault(key, {"call_id": key})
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

        active = {turn_requests[turn_id] for turn_id in open_turns if turn_id in turn_requests}
        previous = self.copilot_active.get(batch.trail_id, set())
        changed = set(request_order) | previous
        if not changed:
            return

        session_id = uuid5(batch.trail_id, "sitrails:agent-glass:copilot-sdk")
        session = self.sessions.get(session_id)
        if session is None:
            session = GlassSession(
                session_id=session_id,
                trail_id=batch.trail_id,
                agent="Copilot SDK",
                model=batch.model,
                path="Copilot SDK session",
                started_at=batch.started_at.isoformat(),
                group_key=f"copilot-sdk:{batch.trail_id}",
            )
            self.sessions[session_id] = session

        session.model = batch.model
        session.truncated |= batch.truncated
        session.active_requests = len(active)
        session.status = "active" if active else batch.status
        session.last_activity = datetime.now(UTC)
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
            signature = json.dumps(clean, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            snapshot_key = (batch.trail_id, request_id)
            if self.copilot_snapshots.get(snapshot_key) != signature:
                self._append(session, "copilot_snapshot", clean)
            self.copilot_snapshots[snapshot_key] = signature

        retained_requests = set(request_order)
        for snapshot_key in list(self.copilot_snapshots):
            if snapshot_key[0] == batch.trail_id and snapshot_key[1] not in retained_requests:
                self.copilot_snapshots.pop(snapshot_key)

        if active:
            self.copilot_active[batch.trail_id] = active
        else:
            self.copilot_active.pop(batch.trail_id, None)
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
            del self.sessions[session_id]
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
                    "viewer_truncated": len(items) > item_limit,
                    "items": items[-item_limit:],
                }
            )
        return {
            "cursor": self.cursor,
            "capture_content": self.capture_content,
            "capture_copilot_reasoning": self.capture_copilot_reasoning,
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
        }
        return "\n".join(
            json.dumps(item, ensure_ascii=True, separators=(",", ":"))
            for item in [header, *session.items]
        ) + "\n"

    def _append(self, session: GlassSession, kind: str, payload: JsonValue) -> None:
        if session.title is None and self.capture_content:
            candidate = ""
            if kind == "request":
                candidate = self._user_input(payload)
            elif kind == "copilot_snapshot" and isinstance(payload, dict):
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
        session.items.append(item)
        session.byte_count += size
        session.updated_seq = self.cursor
        while session.byte_count > self.max_session_bytes and len(session.items) > 1:
            removed = session.items.pop(0)
            session.byte_count -= len(
                json.dumps(removed, ensure_ascii=True, separators=(",", ":")).encode()
            )
            session.truncated = True

    def _trim_sessions(self) -> None:
        if len(self.sessions) <= 256:
            return
        for session_id, session in list(self.sessions.items()):
            if session.status != "active":
                del self.sessions[session_id]
                if len(self.sessions) <= 256:
                    return
