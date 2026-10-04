from __future__ import annotations

import logging
import sqlite3
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import JsonValue, TypeAdapter

from sitrails.capture import (
    CaptureFormatError,
    bounded_payload,
    identified,
    relation,
    string_value,
    timestamp,
)
from sitrails.models import Actor, Event, Evidence, Relationship, Source, TrailImport, now
from sitrails.redaction import sanitize
from sitrails.storage import Store

logger = logging.getLogger("sitrails")
ROWS: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])
MAX_ROWS = 10000


class EvaCollector:
    def __init__(self, path: Path, store: Store, capture_content: bool, max_body_bytes: int):
        self.path = path
        self.store = store
        self.capture_content = capture_content
        self.max_body_bytes = max_body_bytes
        self.status = "searching"
        self.errors: list[str] = []
        self.imported_events = 0
        self.unresolved_links = 0
        self.last_scan: str | None = None
        self._signature: tuple[int, ...] | None = None
        self._db: sqlite3.Connection | None = None
        self._inode: int | None = None

    def database(self) -> sqlite3.Connection:
        if "protected" in self.path.name.lower():
            raise CaptureFormatError("Protected EVA memory is outside capture scope")
        if self.path.is_symlink() or not self.path.is_file():
            raise CaptureFormatError("EVA database must be a regular, non-symlinked file")
        inode = self.path.stat().st_ino
        if self._db is not None and inode != self._inode:
            self.close()
        if self._db is None:
            self._db = sqlite3.connect(
                self.path.resolve().as_uri() + "?mode=ro",
                uri=True,
                timeout=2,
                check_same_thread=False,
            )
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA query_only=ON")
            self._inode = inode
        self._db.set_progress_handler(None, 0)
        return self._db

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None
        self._inode = None

    def event(
        self,
        trail: UUID,
        kind: str,
        subject: str,
        at: datetime,
        actor: Actor,
        attributes: dict[str, JsonValue],
        payload: JsonValue,
        key: str,
    ) -> tuple[Event, JsonValue]:
        event = Event(
            trail_id=trail,
            kind=kind,
            subject=subject,
            timestamp=at,
            actor=actor,
            source=Source(type="eva_sqlite", name="EVA SQLite", instance=str(self.path)),
            evidence=Evidence(type="reported"),
            attributes={"agent": "EVA", "timestamp_source": "eva_store", **attributes},
        )
        event, payload = bounded_payload(
            event,
            payload,
            self.capture_content,
            self.max_body_bytes,
        )
        return identified(event, payload, key), payload

    def rows(
        self,
        db: sqlite3.Connection,
        table: str,
        required: set[str],
        body: str | None = None,
        optional: bool = False,
    ) -> list[dict[str, JsonValue]]:
        columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
        if not columns and optional:
            return []
        if not required <= columns:
            raise CaptureFormatError(f"EVA {table} schema is not supported")
        selected = [f'"{column}"' for column in sorted(required - ({body} if body else set()))]
        if body is not None:
            selected.append(
                f'CASE WHEN length(CAST("{body}" AS BLOB)) <= {self.max_body_bytes} '
                f'THEN "{body}" ELSE NULL END AS "{body}"'
                if self.capture_content
                else f'NULL AS "{body}"'
            )
            selected.append(f'length(CAST("{body}" AS BLOB)) > {self.max_body_bytes} AS _oversized')
        records = db.execute(
            f"SELECT rowid AS _rowid,{','.join(selected)} FROM {table} ORDER BY rowid "
            f"LIMIT {MAX_ROWS + 1}"
        ).fetchall()
        if len(records) > MAX_ROWS:
            raise CaptureFormatError(f"EVA {table} exceeds the 10000-row capture limit")
        return [ROWS.validate_python(dict(row)) for row in records]

    def load(self) -> list[TrailImport]:
        deadline = time.monotonic() + 5
        db = self.database()
        try:
            db.execute("PRAGMA query_only=ON")
            db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
            db.execute("BEGIN")
            conversations = self.rows(
                db,
                "Conversations",
                {
                    "SessionId",
                    "Timestamp",
                    "Role",
                    "Provider",
                    "Model",
                    "Content",
                    "TurnId",
                },
                body="Content",
            )
            memories = self.rows(
                db,
                "MemoryAtoms",
                {
                    "MemoryId",
                    "Entity",
                    "Relation",
                    "Value",
                    "Kind",
                    "Trust",
                    "Status",
                    "Scope",
                    "Confidence",
                    "SourceRef",
                    "CreatedAt",
                    "UpdatedAt",
                },
                body="Value",
                optional=True,
            )
            links = self.rows(
                db,
                "MemoryEvidenceLinks",
                {
                    "LinkId",
                    "MemoryId",
                    "SessionId",
                    "TurnId",
                    "ConversationRowId",
                    "Role",
                },
                optional=True,
            )
        finally:
            db.rollback()
            db.set_progress_handler(None, 0)
        groups: dict[str, list[tuple[Event, JsonValue]]] = defaultdict(list)
        group_edges: dict[str, list[Relationship]] = defaultdict(list)
        source_rows: dict[str, Event] = {}
        previous: dict[str, Event] = {}
        for row in conversations:
            role = row["Role"]
            if role not in {"user", "assistant"}:
                continue
            session = string_value(row["SessionId"])
            model = string_value(row["Model"] or "Not reported")
            at = timestamp(row["Timestamp"])
            trail = uuid5(NAMESPACE_URL, f"sitrails:eva:{self.path}:session:{session}")
            payload: JsonValue = {"content": row["Content"]} if row["Content"] is not None else None
            attrs: dict[str, JsonValue] = {
                "model": model,
                "provider": row["Provider"],
                "model_evidence": "reported",
                "session_id": session,
                "turn_id": row["TurnId"],
                "source_row_id": row["_rowid"],
            }
            if row["_oversized"]:
                attrs["capture"] = "oversized"
            event, payload = self.event(
                trail,
                f"eva.turn.{role}",
                f"EVA {'user request' if role == 'user' else 'response'}",
                at,
                Actor(
                    type="human" if role == "user" else "agent",
                    name="User" if role == "user" else "EVA",
                ),
                attrs,
                payload,
                f"conversation:{row['_rowid']}",
            )
            groups[session].append((event, payload))
            source_rows[str(row["_rowid"])] = event
            if session in previous:
                group_edges[session].append(relation(event, previous[session], "followed_by"))
            previous[session] = event
        batches: list[TrailImport] = []
        for session, events in groups.items():
            times = [event.timestamp for event, _ in events]
            batches.append(
                TrailImport(
                    events[0][0].trail_id,
                    events,
                    group_edges[session],
                    "ok",
                    sum(event.kind == "eva.turn.user" for event, _ in events),
                    str(events[-1][0].attributes["model"]),
                    min(times),
                    max(times),
                )
            )
        self.unresolved_links = 0
        for row in memories:
            memory_id = string_value(row["MemoryId"])
            matching: list[Event] = []
            unresolved = 0
            for link in links:
                if link["MemoryId"] != memory_id:
                    continue
                target = source_rows.get(str(link["ConversationRowId"]))
                if target is None and link["TurnId"]:
                    matches = [
                        event
                        for event in source_rows.values()
                        if (
                            event.attributes["session_id"] == link["SessionId"]
                            and event.attributes["turn_id"] == link["TurnId"]
                            and event.kind == f"eva.turn.{link['Role']}"
                        )
                    ]
                    target = matches[0] if len(matches) == 1 else None
                if target is not None and (
                    target.attributes["session_id"] == link["SessionId"]
                    and (not link["TurnId"] or target.attributes["turn_id"] == link["TurnId"])
                    and (not link["Role"] or target.kind == f"eva.turn.{link['Role']}")
                ):
                    matching.append(target)
                else:
                    unresolved += 1
            self.unresolved_links += unresolved
            trail = uuid5(NAMESPACE_URL, f"sitrails:eva:{self.path}:memory:{memory_id}")
            at = timestamp(row["UpdatedAt"] or row["CreatedAt"])
            payload = (
                None
                if row["Value"] is None
                else {
                    "entity": row["Entity"],
                    "relation": row["Relation"],
                    "value": row["Value"],
                    "source_ref": row["SourceRef"],
                }
            )
            attrs = {
                "model": "Memory store",
                "memory_id": memory_id,
                "memory_kind": row["Kind"],
                "trust": row["Trust"],
                "memory_status": row["Status"],
                "scope": row["Scope"],
                "source_confidence": row["Confidence"],
                "unresolved_lineage_links": unresolved,
            }
            if row["_oversized"]:
                attrs["capture"] = "oversized"
            event, payload = self.event(
                trail,
                "eva.memory.snapshot",
                "EVA memory snapshot",
                at,
                Actor(type="system", name="EVA memory"),
                attrs,
                payload,
                f"memory:{memory_id}",
            )
            batches.append(
                TrailImport(
                    trail,
                    [(event, payload)],
                    [relation(event, target, "derived_from") for target in matching],
                    "ok",
                    0,
                    "Memory store",
                    timestamp(row["CreatedAt"]),
                    at,
                )
            )
        return batches

    def scan(self) -> None:
        self.last_scan = now().isoformat()
        if not self.path.exists():
            self.close()
            self.status = "not_found"
            self.errors = []
            return
        try:
            info = self.path.stat()
            wal = Path(str(self.path) + "-wal")
            wal_info = wal.stat() if wal.exists() else None
            signature = (
                info.st_ino,
                self.database().execute("PRAGMA data_version").fetchone()[0],
                info.st_mtime_ns,
                info.st_size,
                wal_info.st_mtime_ns if wal_info else 0,
                wal_info.st_size if wal_info else 0,
            )
            if signature == self._signature:
                return
            batches = self.load()
            for batch in batches:
                self.imported_events += self.store.import_session(batch)
            self._signature = signature
            self.status = "watching"
            self.errors = []
        except (OSError, sqlite3.Error, ValueError) as exc:
            message = (
                str(exc)
                if isinstance(exc, CaptureFormatError)
                else (f"Unable to read EVA evidence ({type(exc).__name__})")
            )
            self.status = "degraded"
            self.errors = [message]
            logger.warning("EVA capture: %s", message)

    def disclosure(self) -> dict[str, JsonValue]:
        value = sanitize(
            {
                "enabled": True,
                "status": self.status,
                "database": str(self.path),
                "imported_events": self.imported_events,
                "unresolved_links": self.unresolved_links,
                "errors": [message for message in self.errors],
                "last_scan": self.last_scan,
                "scope": "Saved conversations, memory snapshots, and explicit conversation lineage",
                "history": "Existing saved history is included; protected memory is never read",
            }
        ).value
        assert isinstance(value, dict)
        return value
