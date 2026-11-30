from __future__ import annotations

import hashlib
import logging
import sqlite3
import time
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import JsonValue

from sitrails.capture import CaptureFormatError, relation, string_value
from sitrails.collector import (
    IDLE_POLL_SECONDS,
    MAX_DISCOVERY_ENTRIES,
    RECENT_SECONDS,
    discovery_roots,
)
from sitrails.models import Actor, Event, Evidence, Source, TrailImport, now
from sitrails.redaction import sanitize
from sitrails.storage import Store, canonical

logger = logging.getLogger("sitrails")
MAX_ROWS = 10000
MAX_DATABASES = 1000
MAX_OPEN_DATABASES = 16
MAX_USAGE_BYTES = 2 * 1024 * 1024

BASE = """
WITH receipts AS (
 SELECT u.turn_id,t.event_id,
 CASE WHEN json_valid(u.usage) AND length(CAST(u.usage AS BLOB)) <= ?
 THEN u.usage ELSE '{}' END document,
 NOT json_valid(u.usage) OR length(CAST(u.usage AS BLOB)) > ? invalid
 FROM turn_usage u LEFT JOIN turns t ON t.id=u.turn_id
 ORDER BY u.turn_id LIMIT ?
)
"""

TOTALS = (
    BASE
    + """
SELECT r.turn_id,r.event_id,r.invalid,
json_extract(r.document,'$._meta."vscode.modelCall".sdkSessionId') sdk_session_id,
json_extract(p.value,'$.model') model,
CASE WHEN json_type(p.value,'$.inputTokens')='integer'
THEN json_extract(p.value,'$.inputTokens') END input_tokens,
json_type(p.value,'$.inputTokens') input_type,
CASE WHEN json_type(p.value,'$.outputTokens')='integer'
THEN json_extract(p.value,'$.outputTokens') END output_tokens,
json_type(p.value,'$.outputTokens') output_type,
CASE WHEN json_type(p.value,'$.cachedTokens')='integer'
THEN json_extract(p.value,'$.cachedTokens') END cached_tokens,
json_type(p.value,'$.cachedTokens') cached_type
FROM receipts r LEFT JOIN json_each(r.document,'$._meta.turnTokenTotals') p
LIMIT ?
"""
)

CREDITS = (
    BASE
    + """
SELECT turn_id,event_id,invalid,
CASE WHEN json_type(document,'$._meta.copilotUsage.totalNanoAiu') IN ('integer','real')
THEN json_extract(document,'$._meta.copilotUsage.totalNanoAiu') END nano_aiu,
json_type(document,'$._meta.copilotUsage.totalNanoAiu') nano_type
FROM receipts
WHERE json_type(document,'$._meta.turnTokenTotals')='array' OR invalid
"""
)


def numeric(value: object, kind: object, *, credit: bool = False) -> int | float | None:
    if kind is None or kind == "null":
        return None
    if (
        kind not in ({"integer", "real"} if credit else {"integer"})
        or isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not 0 <= value <= (10**15 if credit else 10**12)
    ):
        raise CaptureFormatError("VS Code usage metadata contains an invalid numeric counter")
    return value


class VSCodeUsageCollector:
    def __init__(self, store: Store, roots: list[Path] | None = None):
        self.store = store
        self.roots = (
            roots
            if roots is not None
            else [
                root.parent.parent / "agentSessionData"
                for root in discovery_roots()
                if root.name == "workspaceStorage"
            ]
        )
        self.since = time.time() - RECENT_SECONDS
        self.status = "searching"
        self.errors: list[str] = []
        self.imported_events = 0
        self.databases = 0
        self.last_scan: str | None = None
        self._signatures: dict[Path, tuple[int, ...]] = {}
        self._failures: dict[Path, str] = {}
        self._databases: dict[Path, tuple[tuple[int, int], sqlite3.Connection]] = {}
        self._link_marker = 0

    def close(self) -> None:
        for _, database in self._databases.values():
            database.close()
        self._databases.clear()
        self._signatures.clear()

    def _database(self, path: Path) -> sqlite3.Connection:
        signature = self._signature(path)
        identity = (signature[0], signature[1])
        existing = self._databases.get(path)
        if existing is not None and existing[0] != identity:
            existing[1].close()
            self._databases.pop(path)
            self._signatures.pop(path, None)
            existing = None
        if existing is None:
            if len(self._databases) >= MAX_OPEN_DATABASES:
                oldest = next(iter(self._databases))
                self._databases.pop(oldest)[1].close()
                if oldest in self._signatures:
                    # Preserve recency eligibility but force a reload on a new connection.
                    self._signatures[oldest] = ()
            database = sqlite3.connect(
                path.resolve().as_uri() + "?mode=ro",
                uri=True,
                timeout=2,
                check_same_thread=False,
            )
            try:
                database.row_factory = sqlite3.Row
                database.execute("PRAGMA query_only=ON")
                database.set_authorizer(self._authorize)
                self._databases[path] = (identity, database)
            finally:
                if path not in self._databases:
                    database.close()
        else:
            self._databases.pop(path)
            self._databases[path] = existing
        database = self._databases[path][1]
        database.set_progress_handler(None, 0)
        return database

    def _collect(self, path: Path) -> bool:
        signature = self._signature(path)
        if (
            max(signature[2], signature[6]) / 10**9 < self.since
            and path not in self._signatures
            and path not in self._failures
        ):
            return False
        database = self._database(path)
        version = database.execute("PRAGMA data_version").fetchone()[0]
        combined = (*signature, version, self._link_marker)
        if self._signatures.get(path) != combined:
            batch = self.load(path)
            self.imported_events += self.store.import_session(batch)
            database.set_progress_handler(None, 0)
            if (
                self._signature(path) == signature
                and database.execute("PRAGMA data_version").fetchone()[0] == version
            ):
                self._signatures[path] = combined
        self._failures.pop(path, None)
        return True

    @staticmethod
    def _signature(path: Path) -> tuple[int, ...]:
        values: list[int] = []
        for candidate in (path, Path(str(path) + "-wal")):
            if candidate.is_symlink():
                raise CaptureFormatError("Symlinked VS Code usage sources are not supported")
            if candidate.exists():
                stat = candidate.stat()
                if not candidate.is_file():
                    raise CaptureFormatError("VS Code usage source must be a regular file")
                values.extend((stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size))
            else:
                values.extend((0, 0, 0, 0))
        return tuple(values)

    @staticmethod
    def _authorize(
        action: int,
        table: str | None,
        column: str | None,
        database: str | None,
        trigger: str | None,
    ) -> int:
        allowed = {
            "turn_usage": {"turn_id", "usage"},
            "turns": {"id", "event_id", "ROWID", ""},
            "sqlite_master": {"name", "type", "sql", "tbl_name", "rootpage"},
            "json_each": {"value", "key", "type", "atom", "id", "parent", "fullkey", "path"},
        }
        if action == sqlite3.SQLITE_READ and (table not in allowed or column not in allowed[table]):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    def load(self, path: Path) -> TrailImport:
        self._signature(path)
        deadline = time.monotonic() + 5
        db = self._database(path)
        try:
            db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
            db.execute("BEGIN")
            for table, required in (
                ("turn_usage", {"turn_id", "usage"}),
                ("turns", {"id", "event_id"}),
            ):
                columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                if not required <= columns:
                    raise CaptureFormatError("VS Code numeric usage schema is unsupported")
            params = (MAX_USAGE_BYTES, MAX_USAGE_BYTES, MAX_ROWS + 1)
            credits = db.execute(CREDITS, params).fetchall()
            if len(credits) > MAX_ROWS:
                raise CaptureFormatError("VS Code usage source exceeds the 10000-turn limit")
            totals = db.execute(TOTALS, (*params, MAX_ROWS + 1)).fetchall()
            if len(totals) > MAX_ROWS:
                raise CaptureFormatError("VS Code usage source exceeds the 10000-receipt limit")
        finally:
            db.rollback()
            db.set_progress_handler(None, 0)

        observed = now()
        trail_id = uuid5(NAMESPACE_URL, f"sitrails:vscode-usage:{path}")
        source = Source(type="vscode_usage", name="VS Code numeric usage", instance=str(path))
        events: list[tuple[Event, JsonValue]] = []
        relationships = []
        seen: set[tuple[str, str]] = set()
        previous_receipts: dict[str, Event] = {}
        linked_events: dict[str, list[Event]] = {}
        references = sorted(
            {
                string_value(row["event_id"], 4096)
                for row in totals
                if isinstance(row["event_id"], str)
            }
        )
        with self.store.review_connection() as recorder:
            existing = recorder.execute(
                "SELECT envelope FROM events WHERE seq IN ("
                "SELECT max(seq) FROM events WHERE trail_id=? "
                "AND kind IN ('usage.turn','usage.credit') "
                "GROUP BY json_extract(envelope,'$.attributes.receipt_key')) LIMIT ?",
                (str(trail_id), MAX_ROWS + 1),
            ).fetchall()
            if len(existing) > MAX_ROWS:
                raise CaptureFormatError("Recorded usage exceeds the receipt-index limit")
            for record in existing:
                prior = Event.model_validate_json(record[0])
                key = prior.attributes.get("receipt_key")
                if isinstance(key, str):
                    previous_receipts[key] = prior
            for offset in range(0, len(references), 900):
                keys = references[offset : offset + 900]
                placeholders = ",".join("?" for _ in keys)
                rows = recorder.execute(
                    "SELECT envelope FROM events WHERE kind='user.message' "
                    "AND json_extract(envelope,'$.source.type')='copilot_session' "
                    "AND json_extract(envelope,'$.attributes.original_event_id') "
                    f"IN ({placeholders})",
                    keys,
                ).fetchall()
                for record in rows:
                    parent = Event.model_validate_json(record[0])
                    key = parent.attributes.get("original_event_id")
                    if isinstance(key, str):
                        linked_events.setdefault(key, []).append(parent)

        def receipt(
            row: sqlite3.Row,
            kind: str,
            suffix: str,
            fields: dict[str, JsonValue],
            label: str,
        ) -> None:
            if row["invalid"]:
                raise CaptureFormatError(
                    "VS Code usage JSON is invalid or exceeds the receipt limit"
                )
            turn_id = string_value(row["turn_id"], 4096)
            attributes: dict[str, JsonValue] = {
                "agent": "VS Code / Copilot",
                "turn_id": turn_id,
                "usage_scope": "reported_turn",
                "timestamp_source": "receipt_observation",
                "observed_at": observed.isoformat(),
                **fields,
            }
            event_ref = row["event_id"]
            if isinstance(event_ref, str):
                attributes["sdk_event_id"] = string_value(event_ref, 4096)
            receipt_key = str(
                uuid5(trail_id, canonical(sanitize([turn_id, suffix]).value).decode())
            )
            attributes["receipt_key"] = receipt_key
            clean = sanitize(
                {key: value for key, value in attributes.items() if key != "observed_at"}
            ).value
            digest = hashlib.sha256(canonical(clean)).hexdigest()
            at = observed
            linked = linked_events.get(event_ref, []) if isinstance(event_ref, str) else []
            previous = previous_receipts.get(receipt_key)
            if self.store.capture_after is not None and previous is None and not linked:
                baseline = self.store.receipt_baseline(receipt_key)
                if baseline is None:
                    self.store.baseline_receipt(receipt_key, digest)
                    return
                if baseline == digest:
                    return
            attributes["numeric_digest"] = digest
            if previous is not None and previous.attributes.get("numeric_digest") == digest:
                at = previous.timestamp
                attributes["observed_at"] = at.isoformat()
                event_id = previous.event_id
            else:
                event_id = uuid5(
                    trail_id,
                    f"{receipt_key}:{digest}:{previous.event_id if previous else 'initial'}",
                )
            event = Event(
                event_id=event_id,
                trail_id=trail_id,
                timestamp=at,
                source=source,
                actor=Actor(type="model" if kind == "usage.turn" else "system", name=label),
                kind=kind,
                subject="Reported VS Code turn usage",
                attributes=attributes,
                evidence=Evidence(type="reported"),
            )
            if len(linked) == 1:
                parent = linked[0]
                event = event.model_copy(
                    update={
                        "attributes": {
                            **event.attributes,
                            "turn_started_at": parent.timestamp.isoformat(),
                        }
                    }
                )
                edge = relation(event, parent, "references")
                relationships.append(
                    edge.model_copy(
                        update={
                            "evidence": Evidence(
                                type="correlated",
                                confidence=1,
                                rationale=(
                                    "The recorded SDK user event ID exactly matches "
                                    "the VS Code turn event ID."
                                ),
                            )
                        }
                    )
                )
            events.append((event, None))

        for row in totals:
            if row["invalid"]:
                raise CaptureFormatError(
                    "VS Code usage JSON is invalid or exceeds the receipt limit"
                )
            if row["model"] is None:
                continue
            model = string_value(row["model"])
            model_key = (string_value(row["turn_id"], 4096), model)
            if model_key in seen:
                raise CaptureFormatError("VS Code usage repeats a model within a turn snapshot")
            seen.add(model_key)
            usage: dict[str, JsonValue] = {}
            for name, field, type_field in (
                ("input_tokens", "input_tokens", "input_type"),
                ("output_tokens", "output_tokens", "output_type"),
                ("cached_input_tokens", "cached_tokens", "cached_type"),
            ):
                value = numeric(row[field], row[type_field])
                if value is not None:
                    usage[name] = value
            fields: dict[str, JsonValue] = {
                "model": model,
                "usage": usage,
                "usage_evidence": "reported",
                "token_scope": "whole_turn_inclusive",
            }
            if isinstance(row["sdk_session_id"], str):
                fields["sdk_session_id"] = string_value(row["sdk_session_id"], 4096)
            receipt(row, "usage.turn", model, fields, model)
        for row in credits:
            value = numeric(row["nano_aiu"], row["nano_type"], credit=True)
            if value is not None:
                receipt(
                    row,
                    "usage.credit",
                    "credits",
                    {"nano_aiu": value, "credits_scope": "whole_turn_inclusive"},
                    "Copilot credits",
                )
        if len(events) > MAX_ROWS:
            raise CaptureFormatError("VS Code usage snapshot exceeds the 10000-event limit")
        return TrailImport(
            trail_id,
            events,
            relationships,
            "ok",
            0,
            "Reported turn usage",
            min((event.timestamp for event, _ in events), default=observed),
            max((event.timestamp for event, _ in events), default=observed),
        )

    def scan(self) -> None:
        if self.store.capture_after is not None:
            with self.store.review_connection() as db:
                self._link_marker = db.execute(
                    "SELECT coalesce(max(seq),0) FROM events WHERE kind='user.message' "
                    "AND json_extract(envelope,'$.source.type')='copilot_session'"
                ).fetchone()[0]
        errors: list[str] = []
        sources: set[Path] = set()
        for root in self.roots:
            try:
                if root.is_symlink():
                    raise CaptureFormatError("Symlinked VS Code usage roots are unsupported")
                if not root.is_dir():
                    continue
                if root.resolve().is_relative_to(
                    self.store.home.resolve()
                ) or self.store.home.resolve().is_relative_to(root.resolve()):
                    raise CaptureFormatError("Usage sources overlap recorder storage")
                for index, folder in enumerate(root.iterdir()):
                    if index >= MAX_DISCOVERY_ENTRIES:
                        raise CaptureFormatError("VS Code usage discovery exceeds its entry limit")
                    try:
                        UUID(folder.name)
                    except ValueError:
                        continue
                    if folder.is_symlink() or not folder.is_dir():
                        continue
                    path = folder / "session.db"
                    if not path.exists() and not path.is_symlink():
                        continue
                    if len(sources) >= MAX_DATABASES:
                        raise CaptureFormatError("VS Code usage exceeds the 1000-source limit")
                    try:
                        if self._collect(path):
                            sources.add(path)
                    except (OSError, ValueError, sqlite3.Error) as exc:
                        message = (
                            str(exc)
                            if isinstance(exc, CaptureFormatError)
                            else f"Unable to collect numeric usage ({type(exc).__name__})"
                        )
                        if self._failures.get(path) != message:
                            logger.warning("VS Code numeric usage: %s", message)
                        self._failures[path] = message
                        sources.add(path)
                        errors.append(message)
            except (OSError, ValueError, sqlite3.Error) as exc:
                message = (
                    str(exc)
                    if isinstance(exc, CaptureFormatError)
                    else f"Unable to collect numeric usage ({type(exc).__name__})"
                )
                errors.append(message)
                logger.warning("VS Code numeric usage: %s", message)
        self._signatures = {
            path: signature for path, signature in self._signatures.items() if path in sources
        }
        self._failures = {
            path: message for path, message in self._failures.items() if path in sources
        }
        for vanished in set(self._databases) - sources:
            self._databases.pop(vanished)[1].close()
        self.databases = len(sources)
        self.errors = sorted(set(errors))[:20]
        self.status = "degraded" if errors else "watching" if sources else "searching"
        self.last_scan = now().isoformat()

    def disclosure(self) -> dict[str, JsonValue]:
        return {
            "enabled": True,
            "status": self.status,
            "databases": self.databases,
            "imported_events": self.imported_events,
            "errors": [error for error in self.errors],
            "last_scan": self.last_scan,
            "scope": (
                "Numeric turn usage and IDs only; "
                "no transcript, file, terminal or credential tables"
            ),
            "recent_seconds": RECENT_SECONDS,
            "poll_seconds": IDLE_POLL_SECONDS,
        }
