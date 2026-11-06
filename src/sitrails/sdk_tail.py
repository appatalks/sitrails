from __future__ import annotations

import hashlib
import os
import stat
import time
from collections import deque
from dataclasses import replace
from pathlib import Path
from typing import BinaryIO
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError

from sitrails.capture import CaptureFormatError, object_value
from sitrails.copilot import MAX_FILES, CopilotAdapter, SDKProgress
from sitrails.models import Actor, Event, TrailImport
from sitrails.redaction import parse_json, sanitize
from sitrails.storage import Store, canonical

MAX_RECORD_BYTES = 2 * 1024 * 1024
MAX_BATCH_BYTES = 8 * 1024 * 1024
MAX_BATCH_RECORDS = 256
MAX_BATCH_EVENTS = 1000
MAX_BATCH_SECONDS = 1.0
ANCHOR_BYTES = 4096


def checkpoint_key(path: Path) -> str:
    return hashlib.sha256(os.fsencode(path)).hexdigest()


class Checkpoint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device: int
    inode: int
    offset: int = Field(default=0, ge=0)
    size: int = Field(ge=0)
    modified: int
    prefix_size: int = Field(default=0, ge=0, le=ANCHOR_BYTES)
    prefix_hash: str = ""
    anchor_hash: str = ""
    generation: UUID = Field(default_factory=uuid4)
    policy: tuple[bool, bool, int]
    progress: SDKProgress | None = None
    discarding: int | None = None
    gaps: int = Field(default=0, ge=0)
    pending_gap: str | None = None


def fingerprint(handle: BinaryIO, start: int, size: int) -> str:
    handle.seek(start)
    return hashlib.sha256(handle.read(size)).hexdigest()


def unchanged(handle: BinaryIO, info: os.stat_result, cursor: Checkpoint) -> bool:
    if (info.st_dev, info.st_ino) != (cursor.device, cursor.inode):
        return False
    if info.st_size < cursor.offset:
        return False
    if info.st_size == cursor.size and info.st_mtime_ns != cursor.modified:
        return False
    if fingerprint(handle, 0, cursor.prefix_size) != cursor.prefix_hash:
        return False
    size = min(ANCHOR_BYTES, cursor.offset)
    return fingerprint(handle, cursor.offset - size, size) == cursor.anchor_hash


class SDKJSONLTailer:
    def __init__(self, store: Store, adapter: CopilotAdapter):
        self.store = store
        self.adapter = adapter
        self.backlog = False
        self.gaps = 0
        self.bytes_read = 0
        self.imported_events = 0
        self._hydrated = False
        self._live_events: deque[tuple[Event, JsonValue, int]] = deque()
        self._live_bytes = 0
        self._live_truncated = False

    def acknowledge_update(self) -> None:
        self._hydrated = True

    def _rotated(self, path: Path, cursor: Checkpoint) -> Path:
        try:
            info = path.stat()
        except FileNotFoundError:
            info = None
        if info is not None and (info.st_dev, info.st_ino) == (cursor.device, cursor.inode):
            return path
        for count, candidate in enumerate(path.parent.iterdir(), 1):
            if count > MAX_FILES:
                raise CaptureFormatError("SDK rotation search exceeds the 1000-file limit")
            details = candidate.stat(follow_symlinks=False)
            if (
                stat.S_ISREG(details.st_mode)
                and (details.st_dev, details.st_ino) == (cursor.device, cursor.inode)
                and details.st_size > cursor.offset
            ):
                return candidate
        return path

    def scan(self, path: Path) -> tuple[TrailImport | None, bool]:
        if path.is_symlink():
            raise CaptureFormatError("Symlinked session files are not collected")
        source = checkpoint_key(path)
        saved = self.store.source_checkpoint(source)
        try:
            cursor = Checkpoint.model_validate(saved) if saved is not None else None
        except ValidationError:
            raise CaptureFormatError(
                "Invalid durable SDK cursor; source was not advanced"
            ) from None
        selected = self._rotated(path, cursor) if cursor is not None else path
        if selected.is_symlink():
            raise CaptureFormatError("Symlinked session files are not collected")
        fd = os.open(
            selected, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise CaptureFormatError("Session source must be a regular file")
            policy = (
                self.adapter.capture_content, self.adapter.capture_reasoning,
                self.adapter.max_body_bytes,
            )
            if cursor is None or cursor.policy != policy or not unchanged(handle, info, cursor):
                previous = cursor.progress if cursor is not None else None
                pending_gap = (
                    "Unread prior SDK tail unavailable after source replacement or compaction"
                    if cursor is not None and cursor.offset < cursor.size
                    and (
                        (info.st_dev, info.st_ino) != (cursor.device, cursor.inode)
                        or info.st_size < cursor.size
                    )
                    else None
                )
                cursor = Checkpoint(
                    device=info.st_dev, inode=info.st_ino, size=info.st_size,
                    modified=info.st_mtime_ns, policy=policy, progress=previous,
                    pending_gap=pending_gap,
                )
            prefix_size = min(ANCHOR_BYTES, info.st_size)
            prefix_before = fingerprint(handle, 0, prefix_size)
            old_offset = cursor.offset
            anchor_size = min(ANCHOR_BYTES, old_offset)
            anchor_before = fingerprint(handle, old_offset - anchor_size, anchor_size)
            batch, partial, links, expected_tail = self._read(handle, cursor)
            end = os.fstat(handle.fileno())
            if (
                end.st_size < cursor.offset
                or fingerprint(handle, 0, prefix_size) != prefix_before
                or fingerprint(handle, old_offset - anchor_size, anchor_size) != anchor_before
            ):
                raise CaptureFormatError("SDK source changed while reading; retrying")
            prefix_size = min(ANCHOR_BYTES, cursor.offset)
            cursor.prefix_size = prefix_size
            cursor.prefix_hash = fingerprint(handle, 0, prefix_size)
            size = min(ANCHOR_BYTES, cursor.offset)
            cursor.anchor_hash = fingerprint(handle, cursor.offset - size, size)
            if cursor.anchor_hash != expected_tail:
                raise CaptureFormatError("SDK source changed while reading; retrying")
            cursor.size = end.st_size
            cursor.modified = end.st_mtime_ns
            self.backlog = cursor.offset < end.st_size and not partial or selected != path
            self.gaps = cursor.gaps
            if batch is not None:
                metadata = sanitize(cursor.model_dump(mode="json")).value
                assert isinstance(metadata, dict)
                if batch.events or links or metadata != saved:
                    self.imported_events += self._import_batch(
                        batch, source, metadata, links,
                    )
                progress = cursor.progress
                assert progress is not None
                if batch.events:
                    self._hydrated = False
                if batch.events or not self._hydrated:
                    if not self.store.audit_trails_enabled:
                        for event, payload in batch.events:
                            clean_event = Event.model_validate(
                                sanitize(event.model_dump(mode="json"), omit_reasoning=False).value
                            )
                            clean_payload = sanitize(payload, omit_reasoning=False).value
                            event_size = len(canonical(clean_event.model_dump(mode="json")))
                            size = event_size + len(canonical(clean_payload))
                            if size > self.adapter.max_body_bytes:
                                clean_payload = None
                                size = event_size + len(canonical(clean_payload))
                                self._live_truncated = True
                            self._live_events.append((clean_event, clean_payload, size))
                            self._live_bytes += size
                        while self._live_events and (
                            len(self._live_events) > 256
                            or self._live_bytes > self.adapter.max_body_bytes
                        ):
                            _, _, size = self._live_events.popleft()
                            self._live_bytes -= size
                            self._live_truncated = True
                        live = replace(
                            batch,
                            events=[(event, payload) for event, payload, _ in self._live_events],
                            truncated=batch.truncated or self._live_truncated,
                        )
                    else:
                        live = self._saved_live_batch(batch, progress)
                    return live, partial
            return None, partial

    def _import_batch(
        self, batch: TrailImport, source: str, metadata: dict[str, JsonValue],
        links: dict[str, UUID | None],
    ) -> int:
        with self.store._temporary_policy_lock:
            if self.store.audit_trails_enabled or not batch.relationships:
                return self.store.import_session(
                    batch, checkpoint=(source, metadata), sdk_links=links, incremental=True,
                )
            temporary = self.store._temporary_for_capture()
            self.store._sync_temporary_policy()
            with temporary._budget_lock:
                local = {str(event.event_id) for event, _ in batch.events}
                endpoints = {
                    str(identity) for edge in batch.relationships
                    for identity in (edge.source_event_id, edge.target_event_id)
                }
                missing = sorted(endpoints - local)
                saved: set[str] = set()
                with temporary.connection() as db:
                    for offset in range(0, len(missing), 500):
                        part = missing[offset:offset + 500]
                        local.update(row[0] for row in db.execute(
                            "SELECT event_id FROM events WHERE event_id IN ("
                            + ",".join("?" for _ in part) + ")", part,
                        ))
                missing = sorted(endpoints - local)
                with self.store.connection() as db:
                    for offset in range(0, len(missing), 500):
                        part = missing[offset:offset + 500]
                        saved.update(row[0] for row in db.execute(
                            "SELECT event_id FROM events WHERE event_id IN ("
                            + ",".join("?" for _ in part) + ")", part,
                        ))
                if endpoints - local - saved:
                    raise CaptureFormatError("SDK relationship references unavailable evidence")
                internal = []
                external = []
                for edge in batch.relationships:
                    if {str(edge.source_event_id), str(edge.target_event_id)} <= local:
                        internal.append(edge)
                    else:
                        external.append(edge)
                return temporary.import_session(
                    replace(batch, relationships=internal), checkpoint=(source, metadata),
                    sdk_links=links, incremental=True, external_relationships=external,
                )

    def _saved_live_batch(self, batch: TrailImport, progress: SDKProgress) -> TrailImport:
        limit = self.adapter.max_body_bytes
        with self.store._temporary_policy_lock:
            saved = self.store.sdk_live_batch(
                batch, progress.turns, progress.current_request, limit,
            )
            temporary = self.store._temporary
            if temporary is None:
                return saved
            with temporary._budget_lock:
                transient = temporary.sdk_live_batch(
                    batch, progress.turns, progress.current_request, limit,
                )
                if not transient.events:
                    return saved

                # Temporary evidence stays in memory; do not promote it to the saved store.
                combined = {event.event_id: (event, payload) for event, payload in saved.events}
                for event, payload in transient.events:
                    saved_copy = combined.get(event.event_id)
                    if saved_copy is not None and saved_copy[1] is not None:
                        continue
                    clean = sanitize(event.model_dump(mode="json"), omit_reasoning=False).value
                    assert isinstance(clean, dict)
                    clean["redactions"] = dict(event.redactions)
                    clean_event = Event.model_validate(clean)
                    combined[event.event_id] = (
                        clean_event, sanitize(payload, omit_reasoning=False).value,
                    )
                identities = [str(identity) for identity in combined]
                order: dict[str, int] = {}
                with self.store.review_connection() as db:
                    for offset in range(0, len(identities), 500):
                        part = identities[offset:offset + 500]
                        order.update({
                            row["event_id"]: row["seq"] for row in db.execute(
                                "SELECT event_id,seq FROM events WHERE trail_id=? AND event_id IN ("
                                + ",".join("?" for _ in part) + ")",
                                (str(batch.trail_id), *part),
                            )
                        })
                if len(order) != len(combined):
                    raise CaptureFormatError("SDK live evidence changed during hydration")
                ordered = sorted(combined.values(), key=lambda item: order[str(item[0].event_id)])
        recent = ordered[-256:]
        request_ids = {progress.current_request} if progress.current_request else set()
        context = []
        for event, payload in ordered[:-256]:
            if (
                event.kind == "assistant.turn_start"
                and event.attributes.get("turn_id") in progress.turns
            ):
                context.append((event, payload))
                request_id = event.attributes.get("sdk_request_id")
                if isinstance(request_id, str):
                    request_ids.add(request_id)
        for event, _ in recent:
            if event.kind == "assistant.turn_start":
                request_id = event.attributes.get("sdk_request_id")
                if isinstance(request_id, str):
                    request_ids.add(request_id)
        context.extend(
            (event, payload) for event, payload in ordered[:-256]
            if event.kind == "user.message"
            and event.attributes.get("original_event_id") in request_ids
        )
        selected_ids = {event.event_id for event, _ in [*context, *recent]}
        size = 0
        truncated = saved.truncated or transient.truncated or len(selected_ids) < len(ordered)
        events = []
        for event, payload in ordered:
            if event.event_id not in selected_ids:
                continue
            count = len(canonical(payload))
            if size + count > limit:
                payload = None
                truncated = True
            else:
                size += count
            events.append((event, payload))
        return replace(batch, events=events, relationships=[], truncated=truncated)

    def _read(
        self, handle: BinaryIO, cursor: Checkpoint
    ) -> tuple[TrailImport | None, bool, dict[str, UUID | None], str]:
        events: list[tuple[Event, JsonValue]] = []
        relationships = []
        links: dict[str, UUID | None] = {}
        originals: dict[str, Event] = {}
        tools: dict[str, Event] = {}
        progress = cursor.progress
        partial = False
        consumed = 0
        records = 0
        deadline = time.monotonic() + MAX_BATCH_SECONDS
        event_budget = MAX_BATCH_EVENTS - int(cursor.pending_gap is not None)
        self.bytes_read = 0
        size = min(ANCHOR_BYTES, cursor.offset)
        handle.seek(cursor.offset - size)
        tail = handle.read(size)

        def lookup(trail: UUID, key: str) -> Event | None:
            if key in links:
                return originals.get(key)
            return self.store.sdk_event(trail, key)

        def tool_lookup(trail: UUID, key: str) -> Event | None:
            return tools.get(key) or self.store.sdk_tool(trail, key)

        while (
            consumed < MAX_BATCH_BYTES and records < MAX_BATCH_RECORDS
            and len(events) < event_budget and time.monotonic() < deadline
        ):
            start = handle.tell()
            allowance = min(MAX_RECORD_BYTES + 1, MAX_BATCH_BYTES - consumed)
            raw = handle.readline(allowance)
            consumed += len(raw)
            self.bytes_read = consumed
            if not raw:
                partial = cursor.discarding is not None
                break
            complete = raw.endswith(b"\n")
            if cursor.discarding is not None:
                tail = (tail + raw)[-ANCHOR_BYTES:]
                cursor.offset = handle.tell()
                if complete:
                    cursor.discarding = None
                    records += 1
                continue
            if len(raw) > MAX_RECORD_BYTES:
                if progress is None:
                    raise CaptureFormatError("SDK session.start exceeds the 2 MiB record limit")
                template = self.adapter.sdk([], progress)
                gap, payload = self.adapter.event(
                    template.trail_id, self.adapter.source("SDK"), "capture.gap",
                    "Oversized SDK record omitted", progress.latest,
                    Actor(type="system", name="Sitrails"),
                    {"reason": "SDK record exceeds the 2 MiB limit", "source_offset": start},
                    None, f"sdk-gap:{cursor.generation}:{start}", status="error", revision=False,
                )
                events.append((gap, payload))
                cursor.gaps += 1
                cursor.offset = handle.tell()
                tail = (tail + raw)[-ANCHOR_BYTES:]
                cursor.discarding = None if complete else start
                continue
            if not complete:
                handle.seek(start)
                partial = handle.tell() + len(raw) >= os.fstat(handle.fileno()).st_size
                break
            records += 1
            cursor.offset = handle.tell()
            tail = (tail + raw)[-ANCHOR_BYTES:]
            if not raw.strip():
                continue
            try:
                previous_progress = progress.model_copy(deep=True) if progress else None
                record = object_value(parse_json(raw))
                if start == 0 and record.get("type") == "session.start":
                    progress = SDKProgress.start(record)
                if progress is None:
                    raise CaptureFormatError("SDK log must start with session.start")
                normalized = self.adapter.sdk([record], progress, lookup, tool_lookup)
                if len(normalized.events) > event_budget:
                    raise CaptureFormatError("SDK record exceeds the normalized-event batch limit")
                if len(events) + len(normalized.events) > event_budget:
                    progress = previous_progress
                    cursor.offset = start
                    handle.seek(max(0, start - ANCHOR_BYTES))
                    tail = handle.read(min(ANCHOR_BYTES, start))
                    break
            except (ValueError, UnicodeError, RecursionError) as exc:
                if isinstance(exc, CaptureFormatError):
                    raise
                raise CaptureFormatError("Malformed complete SDK JSONL record") from None
            original_id = next(iter(progress._links))
            if original_id in links:
                raise CaptureFormatError("Duplicate SDK event ID")
            if self.store.sdk_seen(normalized.trail_id, original_id, cursor.generation):
                raise CaptureFormatError("Duplicate SDK event ID in the current source generation")
            links.update(progress._links)
            for event, payload in normalized.events:
                events.append((event, payload))
                if event.event_id == links[original_id]:
                    originals[original_id] = event
                call = event.attributes.get("tool_call_id")
                if isinstance(call, str) and event.kind in {"tool.started", "assistant.reasoning"}:
                    tools[call] = event
            if links[original_id] is not None and original_id not in originals:
                original = tool_lookup(
                    normalized.trail_id, str(object_value(record.get("data")).get("toolCallId"))
                )
                if original is not None:
                    originals[original_id] = original
            relationships.extend(normalized.relationships)
        cursor.progress = progress
        expected_tail = hashlib.sha256(tail).hexdigest()
        if progress is None:
            return None, True, links, expected_tail
        batch = self.adapter.sdk([], progress)
        if cursor.pending_gap is not None:
            gap, payload = self.adapter.event(
                batch.trail_id, self.adapter.source("SDK"), "capture.gap",
                "SDK source replaced with unread history", progress.latest,
                Actor(type="system", name="Sitrails"),
                {"reason": cursor.pending_gap},
                None, f"sdk-gap:{cursor.generation}:replacement", status="error", revision=False,
            )
            events.append((gap, payload))
            cursor.gaps += 1
            cursor.pending_gap = None
        batch.events = events
        batch.relationships = relationships
        return batch, partial, links, expected_tail
