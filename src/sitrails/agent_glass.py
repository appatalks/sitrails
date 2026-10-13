from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

from pydantic import JsonValue

from sitrails.models import Event, Status
from sitrails.redaction import parse_json, sanitize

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
    status: Status = "active"
    updated_seq: int = 0
    truncated: bool = False
    byte_count: int = 0
    items: list[dict[str, JsonValue]] = field(default_factory=list)


class AgentGlass:
    def __init__(self, capture_content: bool, max_session_bytes: int):
        self.capture_content = capture_content
        self.max_session_bytes = max_session_bytes
        self.sessions: dict[UUID, GlassSession] = {}
        self.cursor = 0

    def configure(self, capture_content: bool) -> None:
        self.capture_content = capture_content

    def start(self, event: Event, payload: JsonValue) -> None:
        session = GlassSession(
            session_id=event.event_id,
            trail_id=event.trail_id,
            agent=str(event.attributes.get("agent", "Unidentified client")),
            model=event.actor.name,
            path=str(event.attributes.get("path", "")),
            started_at=event.timestamp.isoformat(),
        )
        self.sessions[event.event_id] = session
        self._append(
            session,
            "request",
            sanitize(payload, omit_reasoning=False).value if self.capture_content else None,
        )
        self._trim_sessions()

    def delta(self, session_id: UUID, payload: JsonValue) -> None:
        session = self.sessions.get(session_id)
        if session is None:
            return
        self._append(
            session,
            "stream",
            sanitize(payload, omit_reasoning=False).value if self.capture_content else None,
        )

    def complete(
        self,
        session_id: UUID,
        status: Status,
        payload: JsonValue,
        streamed: bool,
    ) -> None:
        session = self.sessions.get(session_id)
        if session is None:
            return
        session.status = status
        content = None
        if self.capture_content and not streamed and payload is not None:
            content = sanitize(payload, omit_reasoning=False).value
        self._append(session, "complete", content)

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
                    "model": session.model,
                    "path": session.path,
                    "started_at": session.started_at,
                    "status": session.status,
                    "truncated": session.truncated,
                    "viewer_truncated": len(items) > item_limit,
                    "items": items[-item_limit:],
                }
            )
        return {
            "cursor": self.cursor,
            "capture_content": self.capture_content,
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
