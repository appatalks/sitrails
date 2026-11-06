from __future__ import annotations

import codecs
import os
import sqlite3
import stat
import time
import weakref
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import BinaryIO, Protocol
from uuid import UUID, uuid4

import ijson
from pydantic import JsonValue

from sitrails.capture import CaptureFormatError, object_value, relation, string_value, timestamp
from sitrails.copilot import CopilotAdapter, reconstruct
from sitrails.models import Actor, Event, Status, TrailImport
from sitrails.redaction import parse_json, retain_unredacted, sanitize
from sitrails.sdk_tail import ANCHOR_BYTES, checkpoint_key, fingerprint
from sitrails.storage import Store, canonical

CHUNK_BYTES = 32 * 1024
MAX_BATCH_BYTES = 8 * 1024 * 1024
MAX_BATCH_SECONDS = 1.0
MAX_RECORDS = 256
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_SCALAR_BYTES = 2 * 1024 * 1024
MAX_REQUEST_NODES = 20000
MAX_REQUESTS = 2000
MAX_PARTS = 1024


class Parser(Protocol):
    def send(self, data: bytes) -> None: ...
    def close(self) -> None: ...


class StringLimiter:
    def __init__(self) -> None:
        self.quoted = False
        self.escaped = False
        self.unicode_remaining = 0
        self.utf8_remaining = 0
        self.size = 0
        self.clipped = False
        self.tokens: deque[tuple[bool, int]] = deque()
        self.decoder = codecs.getincrementaldecoder("utf-8")()
        self.number_size = 0

    def feed(self, raw: bytes) -> bytes:
        try:
            self.decoder.decode(raw, final=False)
        except UnicodeError:
            raise CaptureFormatError("Invalid native JSON UTF-8") from None
        out = bytearray()
        for byte in raw:
            if not self.quoted:
                self.number_size = self.number_size + 1 if byte in b"0123456789+-.eE" else 0
                if self.number_size > 128:
                    raise CaptureFormatError("Native JSON number exceeds the scalar limit")
                out.append(byte)
                if byte == 34:
                    self.quoted = True
                    self.size = 0
                    self.clipped = False
                continue
            closing = byte == 34 and not self.escaped and not self.unicode_remaining
            if closing:
                out.append(byte)
                self.tokens.append((self.clipped, self.size))
                self.quoted = False
                continue
            safe = not self.escaped and not self.unicode_remaining and not self.utf8_remaining
            if safe and self.size >= MAX_SCALAR_BYTES:
                self.clipped = True
            if not self.clipped:
                out.append(byte)
            self.size += 1
            if self.unicode_remaining:
                if byte not in b"0123456789abcdefABCDEF":
                    raise CaptureFormatError("Invalid native JSON string escape")
                self.unicode_remaining -= 1
            elif self.escaped:
                if byte not in b'"\\/bfnrtu':
                    raise CaptureFormatError("Invalid native JSON string escape")
                self.escaped = False
                if byte == 117:
                    self.unicode_remaining = 4
            elif byte == 92:
                self.escaped = True
            elif byte < 32:
                raise CaptureFormatError("Invalid control character in native JSON string")
            if self.utf8_remaining:
                if not 128 <= byte <= 191:
                    raise CaptureFormatError("Invalid native JSON UTF-8")
                self.utf8_remaining -= 1
            elif byte >= 128:
                if 194 <= byte <= 223:
                    self.utf8_remaining = 1
                elif 224 <= byte <= 239:
                    self.utf8_remaining = 2
                elif 240 <= byte <= 244:
                    self.utf8_remaining = 3
                else:
                    raise CaptureFormatError("Invalid native JSON UTF-8")
        return bytes(out)


@dataclass
class Frame:
    value: dict[str, JsonValue] | list[JsonValue] | None
    key: str = ""


class Builder:
    def __init__(self, request: bool = False):
        self.frames: list[Frame] = []
        self.value: JsonValue = None
        self.size = 0
        self.nodes = 0
        self.oversized = False
        self.limit_diagnostics: dict[str, JsonValue] = {}
        self.request = request

    def _append(self, value: JsonValue) -> None:
        if not self.frames:
            self.value = value
        elif isinstance(self.frames[-1].value, dict):
            self.frames[-1].value[self.frames[-1].key] = value
        elif isinstance(self.frames[-1].value, list):
            self.frames[-1].value.append(value)

    def event(
        self, prefix: str, event: str, value: JsonValue,
        clipped: bool = False, scalar_bytes: int = 0,
    ) -> None:
        if len(self.frames) > 64:
            raise CaptureFormatError("Native JSON nesting exceeds 64 levels")
        if event == "map_key":
            if clipped:
                raise CaptureFormatError("Native property label exceeds the scalar limit")
            assert isinstance(value, str)
            self.frames[-1].key = value
            return
        if event in {"end_map", "end_array"}:
            self.frames.pop()
            return
        metadata = (
            prefix in {
                "", "requestId", "timestamp", "modelId", "modelState", "modelState.value",
                "modelState.completedAt", "message", "response", "response.item",
                "response.item.kind", "response.item.toolId", "response.item.toolCallId",
                "response.item.isComplete", "responseTimestamp", "isCanceled",
                "promptTokens", "completionTokens",
            }
        )
        if not self.request:
            metadata |= (
                not prefix.startswith("v.")
                or prefix in {"v", "k", "k.item", "kind", "i"}
                or prefix.removeprefix("v.") in {
                    "requestId", "timestamp", "modelId", "modelState", "modelState.value",
                    "modelState.completedAt", "responseTimestamp", "promptTokens",
                    "completionTokens", "isCanceled", "message", "response",
                    "response.item", "response.item.kind", "response.item.toolId",
                    "response.item.toolCallId", "response.item.isComplete",
                }
            )
        allowed = True
        if self.request:
            roots = (
                "message.text", "result", "response.item.value", "response.item.content",
                "response.item.toolSpecificData", "response.item.resultDetails",
                "response.item.resultError", "response.item.invocationMessage",
                "response.item.pastTenseMessage",
            )
            allowed = metadata or any(
                prefix == root or prefix.startswith(root + ".") for root in roots
            )
        self.nodes += 1
        self.size += len(canonical(value)) + 16
        for kind, observed, limit in (
            ("scalar_bytes", scalar_bytes if clipped else 0, MAX_SCALAR_BYTES),
            ("request_budget_bytes", self.size, MAX_REQUEST_BYTES),
            ("request_nodes", self.nodes, MAX_REQUEST_NODES),
        ):
            if observed > limit:
                previous = self.limit_diagnostics.get(kind)
                previous_observed = previous.get("observed", 0) if isinstance(previous, dict) else 0
                if not isinstance(previous_observed, int) or observed > previous_observed:
                    self.limit_diagnostics[kind] = {
                        "kind": kind, "limit": limit, "observed": observed,
                    }
        if clipped or self.size > MAX_REQUEST_BYTES or self.nodes > MAX_REQUEST_NODES:
            self.oversized = True
        allowed &= metadata or not self.oversized
        allowed &= not self.frames or self.frames[-1].value is not None
        if event in {"start_map", "start_array"}:
            container: dict[str, JsonValue] | list[JsonValue] | None = (
                {} if event == "start_map" else []
            ) if allowed else None
            if allowed:
                self._append(container)
            self.frames.append(Frame(container))
        elif allowed:
            self._append(value)


def project_request(
    value: dict[str, JsonValue], adapter: CopilotAdapter, floor: float | None,
    oversized: bool = False,
    limit_diagnostics: dict[str, JsonValue] | None = None,
    *, redaction_enabled: bool = True,
) -> dict[str, JsonValue]:
    def retained(child: JsonValue, *, omit_reasoning: bool = True) -> JsonValue:
        return (sanitize(child, omit_reasoning=omit_reasoning).value if redaction_enabled
                else retain_unredacted(child, omit_reasoning=omit_reasoning))

    eligible = floor is None or timestamp(value.get("timestamp")).timestamp() >= floor
    string_value(value.get("requestId"))
    timestamp(value.get("timestamp"))
    string_value(value.get("modelId") or "Not reported")
    oversized |= value.get("_native_oversized") is True
    bodies = adapter.capture_content and eligible and not oversized
    clean: dict[str, JsonValue] = {
        key: value[key] for key in (
            "requestId", "timestamp", "modelId", "modelState", "isCanceled",
            "responseTimestamp", "promptTokens", "completionTokens",
        ) if key in value
    }
    message = object_value(value.get("message"))
    clean["message"] = {"text": message.get("text", "") if bodies else ""}
    parts = value.get("response", [])
    if not isinstance(parts, list) or len(parts) > MAX_PARTS:
        raise CaptureFormatError("Native response exceeds the 1024-part limit")
    projected: list[JsonValue] = []
    for raw in parts:
        part = object_value(raw)
        kind = part.get("kind")
        result: dict[str, JsonValue]
        if kind == "thinking":
            result = {"kind": kind}
            if bodies and adapter.capture_reasoning:
                result["value"] = retained(
                    part.get("value"), omit_reasoning=False
                )
        elif kind == "toolInvocationSerialized":
            result = {
                key: part[key] for key in ("kind", "toolId", "toolCallId", "isComplete")
                if key in part
            }
            if part.get("resultError"):
                result["resultError"] = (
                    retained(part["resultError"]) if bodies else True
                )
            if bodies:
                result.update({
                    key: retained(part[key])
                    for key in (
                        "toolSpecificData", "resultDetails", "invocationMessage", "pastTenseMessage"
                    ) if key in part
                })
        elif kind == "markdownContent":
            content = part.get("content")
            text = content.get("value", "") if isinstance(content, dict) else ""
            result = {"kind": kind, "content": {"value": retained(text) if bodies else ""}}
        elif kind is None and isinstance(part.get("value"), str):
            result = {"value": retained(part["value"]) if bodies else ""}
        else:
            result = {"kind": kind}
        projected.append(result)
    clean["response"] = projected
    if bodies and "result" in value:
        clean["result"] = retained(value["result"])
    context = sanitize(clean["message"], identify=bodies)
    if redaction_enabled:
        clean["message"] = context.value
    clean["_native_body_omitted"] = oversized or not bodies
    clean["_native_oversized"] = oversized
    previous_limits = value.get("_native_limit_diagnostics")
    clean["_native_limit_diagnostics"] = {
        **(previous_limits if isinstance(previous_limits, dict) else {}),
        **(limit_diagnostics or {}),
    }
    projected_request = object_value(retained(clean, omit_reasoning=False))
    if redaction_enabled and bodies and context.counts:
        projected_request["_native_context_redactions"] = dict(context.counts)
        projected_request["_native_context_identifiers"] = [
            dict(item) for item in context.identifiers
        ]
    return projected_request


@dataclass
class Runtime:
    path: Path
    source: str
    offset: int
    document: dict[str, JsonValue]
    identity: tuple[int, int]
    size: int
    modified: int
    generation: str = field(default_factory=lambda: str(uuid4()))
    limiter: StringLimiter = field(default_factory=StringLimiter)
    operation: Builder = field(default_factory=Builder)
    request: Builder | None = None
    request_prefix: str = ""
    count: int = 0
    root_done: bool = False
    ignored: str | None = None
    parser: Parser | None = None
    prefix_size: int = 0
    prefix_hash: str = ""
    anchor_hash: str = ""


class _EphemeralNativeState:
    def __init__(self, store: Store):
        self.evidence = store
        self.capture_after = store.capture_after
        self.redaction_enabled = store.redaction_enabled
        self.database = sqlite3.connect(":memory:", check_same_thread=False)
        self.database.row_factory = sqlite3.Row
        self.database.execute("PRAGMA page_size=4096")
        self.database.execute("PRAGMA max_page_count=16384")
        self.database.executescript(
            "CREATE TABLE source_cursors(source TEXT PRIMARY KEY,checkpoint TEXT NOT NULL);"
            "CREATE TABLE native_requests(source TEXT NOT NULL,ordinal INTEGER NOT NULL,"
            "generation TEXT NOT NULL,request TEXT NOT NULL,summary TEXT NOT NULL DEFAULT '{}',"
            "PRIMARY KEY(source,generation,ordinal));"
        )
        weakref.finalize(self, self.database.close)

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        with self.database:
            yield self.database

    def source_checkpoint(self, source: str) -> dict[str, JsonValue] | None:
        with self.connection() as db:
            row = db.execute(
                "SELECT checkpoint FROM source_cursors WHERE source=?", (source,)
            ).fetchone()
        return object_value(parse_json(row[0])) if row else None

    def _checkpoint(
        self, db: sqlite3.Connection, checkpoint: tuple[str, dict[str, JsonValue]],
    ) -> None:
        Store._checkpoint(db, checkpoint)

    def event(self, event_id: UUID) -> JsonValue:
        return self.evidence.event(event_id)

    def import_session(
        self, batch: TrailImport, *, session_counts: tuple[int, int] | None = None,
    ) -> int:
        return self.evidence.import_session(
            batch, session_counts=session_counts, capture_time_retention=True,
        )


class NativeTailer:
    def __init__(self, store: Store, adapter: CopilotAdapter):
        self.store = (
            _EphemeralNativeState(store)
            if not store.audit_trails_enabled or store.audit_resume_after is not None else store
        )
        self.adapter = adapter
        self.streams: dict[Path, Runtime] = {}
        self.backlog = False
        self.imported_events = 0
        self.bytes_read = 0
        self._hydrated: set[Path] = set()
        self._active: dict[Path, set[int]] = {}
        self.gaps = 0

    def _event(self, runtime: Runtime, prefix: str, event: str, value: JsonValue) -> None:
        clipped = False
        scalar_bytes = 0
        if event in {"map_key", "string"}:
            clipped, scalar_bytes = runtime.limiter.tokens.popleft()
        if runtime.request is not None:
            relative = prefix[len(runtime.request_prefix):].lstrip(".")
            runtime.request.event(relative, event, value, clipped, scalar_bytes)
            if prefix == runtime.request_prefix and event == "end_map":
                request = project_request(
                    object_value(runtime.request.value), self.adapter,
                    self.store.capture_after.timestamp() if self.store.capture_after else None,
                    runtime.request.oversized,
                    runtime.request.limit_diagnostics,
                    redaction_enabled=self.store.redaction_enabled,
                )
                if runtime.count >= MAX_REQUESTS:
                    raise CaptureFormatError("Native session exceeds 2000 requests")
                with self.store.connection() as db:
                    db.execute(
                        "INSERT INTO native_requests(source,generation,ordinal,request) "
                        "VALUES (?,?,?,?)",
                        (
                            runtime.source, runtime.generation, runtime.count,
                            canonical(request).decode(),
                        ),
                    )
                runtime.count += 1
                runtime.request = None
            return
        snapshot = runtime.path.suffix == ".json"
        operation = runtime.operation.value
        if not snapshot and isinstance(operation, dict):
            snapshot = operation.get("kind") == 0
        base = "" if runtime.path.suffix == ".json" else "v."
        requests = base + "requests" if snapshot else "v"
        streamed_array = snapshot or (
            isinstance(operation, dict) and operation.get("k") == ["requests"]
        )
        if streamed_array and prefix == requests + ".item" and event == "start_map":
            runtime.request = Builder(request=True)
            runtime.request_prefix = prefix
            runtime.request.event("", event, value, clipped)
            return
        if streamed_array and prefix.startswith(requests + ".item"):
            raise CaptureFormatError("Native request array contains a non-object")
        if runtime.ignored is not None:
            if prefix == runtime.ignored and event not in {"start_map", "start_array", "map_key"}:
                runtime.ignored = None
            return
        if snapshot and event == "map_key":
            document_prefix = "" if runtime.path.suffix == ".json" else "v"
            if prefix == document_prefix and value not in {
                "version", "sessionId", "creationDate", "requests"
            }:
                runtime.ignored = document_prefix + ("." if document_prefix else "") + str(value)
                return
        runtime.operation.event(prefix, event, value, clipped, scalar_bytes)
        if prefix == "" and event == "end_map":
            runtime.root_done = True

    def _runtime(self, path: Path, saved: dict[str, JsonValue] | None) -> Runtime:
        info = path.stat()
        offset = saved.get("offset", 0) if saved is not None else 0
        if type(offset) is not int or offset < 0:
            raise CaptureFormatError("Invalid durable native offset")
        document = object_value(saved.get("document", {})) if saved is not None else {}
        runtime = Runtime(
            path, checkpoint_key(path), offset, document,
            (info.st_dev, info.st_ino), info.st_size, info.st_mtime_ns,
        )

        class Sink:
            def send(inner, value: tuple[str, str, JsonValue]) -> None:
                self._event(runtime, *value)

        runtime.parser = ijson.parse_coro(
            Sink(), multiple_values=path.suffix == ".jsonl", use_float=True
        )
        return runtime

    def _checkpoint(self, runtime: Runtime, handle: BinaryIO) -> dict[str, JsonValue]:
        size = min(ANCHOR_BYTES, runtime.offset)
        return {
            "format": "native", "offset": runtime.offset,
            "device": runtime.identity[0], "inode": runtime.identity[1],
            "size": runtime.size, "modified": runtime.modified,
            "prefix_size": min(ANCHOR_BYTES, runtime.offset),
            "prefix_hash": fingerprint(handle, 0, min(ANCHOR_BYTES, runtime.offset)),
            "anchor_hash": fingerprint(handle, runtime.offset - size, size),
            "document": runtime.document,
            "policy": [self.adapter.capture_content, self.adapter.capture_reasoning,
                       self.adapter.max_body_bytes],
        }

    def _accepted(self, runtime: Runtime, checkpoint: dict[str, JsonValue]) -> None:
        op = object_value(runtime.operation.value)
        if runtime.path.suffix == ".json":
            op = {"kind": 0, "v": op}
        kind = op.get("kind")
        if type(kind) is not int or kind not in {0, 1, 2, 3}:
            raise CaptureFormatError("Unsupported VS Code mutation operation")
        document = dict(runtime.document)
        start = 0
        count = 0
        with self.store.connection() as db:
            current_count = db.execute(
                "SELECT count(*) FROM native_requests WHERE source=? AND generation='state'",
                (runtime.source,),
            ).fetchone()[0]
            if kind == 0:
                document = object_value(op.get("v"))
                self.adapter.native(document)
                duplicate = db.execute(
                    "SELECT json_extract(request,'$.requestId') FROM native_requests "
                    "WHERE source=? AND generation=? "
                    "GROUP BY json_extract(request,'$.requestId') HAVING count(*)>1 LIMIT 1",
                    (runtime.source, runtime.generation),
                ).fetchone()
                if duplicate is not None:
                    raise CaptureFormatError("Duplicate request ID in a session")
                db.execute(
                    "DELETE FROM native_requests WHERE source=? AND generation='state'",
                    (runtime.source,),
                )
                db.execute(
                    "UPDATE native_requests SET generation='state' "
                    "WHERE source=? AND generation=?",
                    (runtime.source, runtime.generation),
                )
                count = runtime.count
            else:
                path = op.get("k")
                if not isinstance(path, list) or not path or len(path) > 64:
                    raise CaptureFormatError("Invalid mutation path")
                if not document:
                    raise CaptureFormatError("Mutation log is missing its initial document")
                if path == ["requests"] and kind in {1, 2}:
                    index = op.get("i", current_count) if kind == 2 else 0
                    if type(index) is not int or not 0 <= index <= current_count:
                        raise CaptureFormatError("Invalid native request truncation index")
                    start, count = index, runtime.count
                    if index + count > MAX_REQUESTS:
                        raise CaptureFormatError("Native session exceeds 2000 requests")
                    db.execute(
                        "DELETE FROM native_requests WHERE source=? AND generation='state' "
                        "AND ordinal>=?", (runtime.source, index),
                    )
                    db.execute(
                        "UPDATE native_requests SET generation='state',ordinal=ordinal+? "
                        "WHERE source=? AND generation=?",
                        (index, runtime.source, runtime.generation),
                    )
                elif path[0] == "requests":
                    if len(path) < 2 or type(path[1]) is not int:
                        raise CaptureFormatError("Invalid native request destination")
                    index = path[1]
                    row = db.execute(
                        "SELECT request FROM native_requests "
                        "WHERE source=? AND generation='state' AND ordinal=?",
                        (runtime.source, index),
                    ).fetchone()
                    if row is None:
                        raise CaptureFormatError(
                            "Mutation path does not match the session document"
                        )
                    request = object_value(parse_json(row[0]))
                    if len(path) == 2:
                        if kind != 1:
                            raise CaptureFormatError("Unsupported native request replacement")
                        request = object_value(op.get("v"))
                    else:
                        relative = path[2:]
                        body_path = relative[0] in {"message", "result"} or (
                            relative[0] == "response" and len(relative) > 2
                            and relative[2] not in {
                                "kind", "toolId", "toolCallId", "isComplete", "resultError"
                            }
                        )
                        if not (body_path and request.get("_native_body_omitted")):
                            request = reconstruct([
                                {"kind": 0, "v": request}, {**op, "k": relative},
                            ])
                    request = project_request(
                        request, self.adapter,
                        self.store.capture_after.timestamp() if self.store.capture_after else None,
                        runtime.operation.oversized,
                        runtime.operation.limit_diagnostics,
                        redaction_enabled=self.store.redaction_enabled,
                    )
                    db.execute(
                        "UPDATE native_requests SET request=? "
                        "WHERE source=? AND generation='state' AND ordinal=?",
                        (canonical(request).decode(), runtime.source, index),
                    )
                    start, count = index, min(2, current_count - index)
                elif path[0] in {"version", "sessionId", "creationDate"}:
                    document = reconstruct([{"kind": 0, "v": document}, op])
                    self.adapter.native(document)
                    count = current_count
            runtime.document = document
            checkpoint["document"] = document
            checkpoint["pending"] = {"next": start, "end": start + count}
            self.store._checkpoint(db, (runtime.source, checkpoint))
            db.execute(
                "DELETE FROM native_requests WHERE source=? AND generation NOT IN ('state',?)",
                (runtime.source, runtime.generation),
            )

    def _normalize(self, source: str, checkpoint: dict[str, JsonValue]) -> TrailImport | None:
        pending = object_value(checkpoint["pending"])
        start, end = pending["next"], pending["end"]
        assert type(start) is int and type(end) is int
        document = object_value(checkpoint["document"])
        deadline = time.monotonic() + MAX_BATCH_SECONDS
        processed = 0
        result = None
        while start < end and processed < 32 and time.monotonic() < deadline:
            with self.store.connection() as db:
                row = db.execute(
                    "SELECT request FROM native_requests "
                    "WHERE source=? AND generation='state' AND ordinal=?",
                    (source, start),
                ).fetchone()
            if row is None:
                raise CaptureFormatError("Native pending checkpoint references an absent request")
            request = object_value(parse_json(row[0]))
            eligible = self.store.capture_after is None or (
                timestamp(request.get("timestamp")) >= self.store.capture_after
            )
            adapter = self.adapter
            if request.get("_native_body_omitted"):
                adapter = CopilotAdapter(
                    self.adapter.directory, False, self.adapter.max_body_bytes,
                    self.adapter.capture_reasoning,
                )
            batch = adapter.native({**document, "requests": [request]})
            observations = request.get("_native_context_redactions")
            if adapter.capture_content and isinstance(observations, dict):
                counts = {key: count for key, count in observations.items() if type(count) is int}
                identifiers = request.get("_native_context_identifiers", [])
                batch.events = [
                    (event.model_copy(update={
                        "redactions": counts,
                        "attributes": {**event.attributes, "context_identifiers": identifiers},
                    }) if event.kind == "user.message" else event, payload)
                    for event, payload in batch.events
                ]
            if not eligible:
                batch.events = []
                batch.relationships = []
            if request.get("_native_oversized") and eligible:
                gap, payload = adapter.event(
                    batch.trail_id, adapter.source("VS Code"), "capture.gap",
                    "Native request body exceeds streaming limits", batch.last_activity,
                    Actor(type="system", name="Sitrails"),
                    {"request_id": request.get("requestId"),
                     "reason": "Oversized native scalar or request body omitted",
                     "omitted": "request_content",
                     "limit_diagnostics": list(object_value(
                         request.get("_native_limit_diagnostics", {})
                     ).values())},
                    None, f"native-gap:{request.get('requestId')}", status="error",
                )
                batch.events.append((gap, payload))
                if batch.status != "active":
                    batch.status = "error"
            assistant = next(
                (event for event, _ in batch.events if event.kind == "assistant.message"), None
            )
            summary: dict[str, JsonValue] = {
                "status": batch.status, "latest": batch.last_activity.isoformat(),
                "model": batch.model, "tokens": batch.tokens, "eligible": eligible,
                "request_id": request.get("requestId"),
                "assistant": str(assistant.event_id) if assistant else None,
                "oversized": request.get("_native_oversized") is True,
                "errors": sum(event.status == "error" for event, _ in batch.events),
                "cancelled": sum(event.status == "cancelled" for event, _ in batch.events),
            }
            with self.store.connection() as db:
                db.execute(
                    "UPDATE native_requests SET summary=? "
                    "WHERE source=? AND generation='state' AND ordinal=?",
                    (canonical(summary).decode(), source, start),
                )
                summaries = [
                    object_value(parse_json(row[0])) for row in db.execute(
                        "SELECT summary FROM native_requests WHERE source=? "
                        "AND generation='state' AND json_extract(summary,'$.eligible')=1 "
                        "ORDER BY ordinal", (source,),
                    )
                ]
                previous = db.execute(
                    "SELECT json_extract(summary,'$.assistant') FROM native_requests "
                    "WHERE source=? AND generation='state' AND ordinal=?",
                    (source, start - 1),
                ).fetchone()
            user = next((event for event, _ in batch.events if event.kind == "user.message"), None)
            if previous is not None and isinstance(previous[0], str) and user is not None:
                try:
                    prior = Event.model_validate(self.store.event(UUID(previous[0])))
                except LookupError:
                    if not isinstance(self.store, _EphemeralNativeState):
                        raise
                else:
                    batch.relationships.append(relation(user, prior, "followed_by"))
            if summaries:
                statuses = {row.get("status") for row in summaries}
                overall: Status = (
                    "active" if "active" in statuses else "error" if "error" in statuses
                    else "cancelled" if "cancelled" in statuses else "ok"
                )
                tokens = [
                    row["tokens"] for row in summaries if type(row.get("tokens")) is int
                ]
                batch = replace(
                    batch, status=overall, request_count=len(summaries),
                    model=str(summaries[-1]["model"]),
                    last_activity=max(timestamp(row["latest"]) for row in summaries),
                    tokens=(
                        sum(token for token in tokens if isinstance(token, int)) if tokens else None
                    ),
                )
            errors = sum(
                count for row in summaries
                if isinstance(count := row.get("errors"), int)
            )
            cancelled = sum(
                count for row in summaries
                if isinstance(count := row.get("cancelled"), int)
            )
            self.imported_events += self.store.import_session(
                batch, session_counts=(errors, cancelled)
            )
            result = batch if batch.events else result
            start += 1
            processed += 1
            pending["next"] = start
            with self.store.connection() as db:
                if start == end:
                    checkpoint.pop("pending")
                self.store._checkpoint(db, (source, checkpoint))
        if start == end and "pending" in checkpoint:
            checkpoint.pop("pending")
            with self.store.connection() as db:
                self.store._checkpoint(db, (source, checkpoint))
        self.backlog = (
            "pending" in checkpoint or checkpoint["offset"] != checkpoint["size"]
        )
        return result

    def _source_state(self, source: str) -> tuple[dict[str, JsonValue] | None, int]:
        with self.store.connection() as db:
            row = db.execute(
                "SELECT checkpoint FROM source_cursors WHERE source=?", (source,),
            ).fetchone()
            saved = object_value(parse_json(row[0])) if row is not None else None
            gaps = db.execute(
                "SELECT count(*) FROM native_requests WHERE source=? "
                "AND generation='state' AND json_extract(summary,'$.oversized')=1",
                (source,),
            ).fetchone()[0] if saved is not None else 0
        return saved, gaps

    def scan(self, path: Path) -> tuple[TrailImport | None, bool]:
        if isinstance(self.store, Store) and (
            not self.store.audit_trails_enabled or self.store.audit_resume_after is not None
        ):
            self.store = _EphemeralNativeState(self.store)
            self.streams.clear()
            self._hydrated.clear()
            self._active.clear()
        deadline = time.monotonic() + MAX_BATCH_SECONDS
        total = 0
        result = None
        partial = False
        try:
            source = checkpoint_key(path)
            saved, self.gaps = self._source_state(source)
            for _ in range(MAX_RECORDS):
                before = (
                    canonical(saved) if saved is not None and "pending" in saved else None
                )
                batch, partial = self._scan(path, MAX_BATCH_BYTES - total, saved)
                total += self.bytes_read
                if batch is not None:
                    result = batch
                if self.bytes_read or before is not None:
                    saved, self.gaps = self._source_state(source)
                if (
                    partial or not self.backlog or total >= MAX_BATCH_BYTES
                    or time.monotonic() >= deadline
                    or self.bytes_read == 0 and (before is None or before == canonical(saved))
                ):
                    break
            self.bytes_read = total
            if saved is not None and (result is not None or path not in self._hydrated):
                live = self._live(path, saved)
                if live is not None:
                    return live, partial
            return result, partial
        except (OSError, ValueError, sqlite3.Error):
            self.streams.pop(path, None)
            raise

    def acknowledge_update(self, path: Path) -> None:
        self._hydrated.add(path)

    def forget(self, path: Path) -> None:
        self.streams.pop(path, None)
        self._hydrated.discard(path)
        self._active.pop(path, None)
        if isinstance(self.store, _EphemeralNativeState):
            source = checkpoint_key(path)
            with self.store.connection() as db:
                db.execute("DELETE FROM native_requests WHERE source=?", (source,))
                db.execute("DELETE FROM source_cursors WHERE source=?", (source,))

    def _live(self, path: Path, checkpoint: dict[str, JsonValue]) -> TrailImport | None:
        source = checkpoint_key(path)
        with self.store.connection() as db:
            summaries = db.execute(
                "SELECT ordinal,summary FROM native_requests WHERE source=? "
                "AND generation='state' AND json_extract(summary,'$.eligible')=1 "
                "ORDER BY ordinal", (source,),
            ).fetchall()
        active = {
            row["ordinal"] for row in summaries
            if object_value(parse_json(row["summary"])).get("status") == "active"
        }
        if len(active) > 128:
            raise CaptureFormatError("Native live preview exceeds 128 concurrent requests")
        selected = active | self._active.get(path, set()) | {
            row["ordinal"] for row in summaries[-4:]
        }
        document = object_value(checkpoint.get("document"))
        events: list[tuple[Event, JsonValue]] = []
        relationships = []
        size = 0
        last = None
        truncated = False
        for index in sorted(selected):
            with self.store.connection() as db:
                row = db.execute(
                    "SELECT request FROM native_requests "
                    "WHERE source=? AND generation='state' AND ordinal=?",
                    (source, index),
                ).fetchone()
            if row is None:
                continue
            request = object_value(parse_json(row[0]))
            count = len(canonical(request))
            if size + count > self.adapter.max_body_bytes:
                request = project_request(
                    request, CopilotAdapter(self.adapter.directory, False, 1), None
                )
                truncated = True
            else:
                size += count
            last = self.adapter.native({**document, "requests": [request]})
            events.extend(last.events)
            relationships.extend(last.relationships)
        if last is None:
            return None
        self._active[path] = active
        return replace(last, events=events, relationships=relationships, truncated=truncated)

    def _scan(
        self, path: Path, allowance: int, saved: dict[str, JsonValue] | None,
    ) -> tuple[TrailImport | None, bool]:
        self.bytes_read = 0
        if path.is_symlink():
            raise CaptureFormatError("Symlinked session files are not collected")
        source = checkpoint_key(path)
        if saved is not None and "pending" in saved:
            return self._normalize(source, saved), False
        info = path.stat()
        runtime = self.streams.get(path)
        fd = os.open(
            path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(fd, "rb", buffering=0) as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise CaptureFormatError("Session source must be a regular file")
            policy = [
                self.adapter.capture_content, self.adapter.capture_reasoning,
                self.adapter.max_body_bytes,
            ]
            reset = runtime is not None and (
                runtime.identity != (info.st_dev, info.st_ino) or info.st_size < runtime.offset
                or info.st_size == runtime.size and info.st_mtime_ns != runtime.modified
                or fingerprint(handle, 0, runtime.prefix_size) != runtime.prefix_hash
                or fingerprint(
                    handle, runtime.offset - min(ANCHOR_BYTES, runtime.offset),
                    min(ANCHOR_BYTES, runtime.offset),
                ) != runtime.anchor_hash
            )
            if runtime is None and saved is not None:
                offset = saved.get("offset")
                assert type(offset) is int
                prefix_size = saved.get("prefix_size")
                assert type(prefix_size) is int
                size = min(ANCHOR_BYTES, offset)
                reset = (
                    saved.get("device") != info.st_dev or saved.get("inode") != info.st_ino
                    or info.st_size < offset or saved.get("policy") != policy
                    or fingerprint(handle, 0, prefix_size) != saved.get("prefix_hash")
                    or fingerprint(handle, offset - size, size) != saved.get("anchor_hash")
                    or info.st_size == saved.get("size")
                    and info.st_mtime_ns != saved.get("modified")
                    or path.suffix == ".json" and info.st_size != saved.get("size")
                )
            if reset:
                runtime = None
                saved = None
                self._hydrated.discard(path)
            if runtime is None:
                if saved is not None and saved.get("offset") == info.st_size:
                    self.backlog = False
                    return None, False
                runtime = self._runtime(path, saved)
                runtime.prefix_size = min(ANCHOR_BYTES, info.st_size)
                runtime.prefix_hash = fingerprint(handle, 0, runtime.prefix_size)
                size = min(ANCHOR_BYTES, runtime.offset)
                runtime.anchor_hash = fingerprint(handle, runtime.offset - size, size)
                self.streams[path] = runtime
                with self.store.connection() as db:
                    db.execute(
                        "DELETE FROM native_requests WHERE source=? AND generation!='state'",
                        (source,),
                    )
            handle.seek(runtime.offset)
            deadline = time.monotonic() + MAX_BATCH_SECONDS
            self.bytes_read = 0
            records = 0
            while self.bytes_read < allowance and records < MAX_RECORDS:
                if time.monotonic() >= deadline:
                    break
                remaining = min(allowance - self.bytes_read, info.st_size - runtime.offset)
                if remaining <= 0:
                    break
                raw = (
                    handle.readline(min(CHUNK_BYTES, remaining))
                    if path.suffix == ".jsonl"
                    else handle.read(min(CHUNK_BYTES, remaining))
                )
                if not raw:
                    break
                self.bytes_read += len(raw)
                runtime.offset = handle.tell()
                assert runtime.parser is not None
                try:
                    filtered = runtime.limiter.feed(raw)
                    # Empty chunks signal EOF to ijson; clipped strings can yield no bytes.
                    if filtered:
                        runtime.parser.send(filtered)
                except ijson.JSONError:
                    self.streams.pop(path, None)
                    message = (
                        "Malformed complete JSONL record" if path.suffix == ".jsonl"
                        else "Malformed native JSON document"
                    )
                    raise CaptureFormatError(message) from None
                runtime.size = info.st_size
                runtime.modified = info.st_mtime_ns
                complete = runtime.root_done and (
                    path.suffix == ".json" and runtime.offset == info.st_size
                    or path.suffix == ".jsonl" and raw.endswith(b"\n")
                )
                if complete:
                    if fingerprint(handle, 0, runtime.prefix_size) != runtime.prefix_hash:
                        raise CaptureFormatError("Native source changed while reading; retrying")
                    checkpoint = self._checkpoint(runtime, handle)
                    self._accepted(runtime, checkpoint)
                    self.streams.pop(path, None)
                    records += 1
                    return self._normalize(source, checkpoint), False
            partial = runtime.offset >= info.st_size
            if fingerprint(handle, 0, runtime.prefix_size) != runtime.prefix_hash:
                raise CaptureFormatError("Native source changed while reading; retrying")
            size = min(ANCHOR_BYTES, runtime.offset)
            runtime.anchor_hash = fingerprint(handle, runtime.offset - size, size)
            self.backlog = not partial
            if partial and runtime.offset == 0:
                self.streams.pop(path, None)
            return None, partial
