from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import re
import shlex
import sqlite3
import stat
import tempfile
from collections import Counter, OrderedDict
from collections.abc import Iterator
from contextlib import closing, contextmanager, nullcontext
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from importlib import import_module
from importlib.resources import files
from pathlib import Path
from threading import RLock, local
from typing import BinaryIO, cast
from uuid import UUID, uuid4, uuid5

from pydantic import JsonValue

from sitrails.http_observations import http_origin
from sitrails.models import (
    Actor,
    AlertIgnore,
    AlertQuery,
    AlertRule,
    AlertRuleBundle,
    Event,
    EventQuery,
    Evidence,
    Relationship,
    Source,
    Status,
    TrailImport,
    TrailQuery,
    UserPreferences,
    now,
)
from sitrails.notifications import NOTIFY_AT_SEVERITY, AlertNotifier
from sitrails.recorded_urls import MAX_URLS, UrlIndexLimit, recorded_urls
from sitrails.redaction import (
    parse_json,
    pattern_signature,
    retain_unredacted,
    sanitize,
    validate_ignore_pattern,
)
from sitrails.threat_sequences import (
    MAX_HISTORY,
    WINDOW,
    detect_sequences,
    sequence_copy_path,
    sequence_download_path,
    sequence_persistence_source,
    sequence_script_path,
    sequence_secret_to_egress,
    sequence_upload_path,
)
from sitrails.threats import (
    BUILTIN_RULES,
    DEFAULT_ALERT_IGNORES,
    DEFAULT_TEXT_PATTERNS,
    EXPERIMENTAL_SECRET_SIGNAL_CATEGORIES,
    KNOWN_SECRET_SIGNAL_CATEGORIES,
    RULE_VERSION,
    Finding,
    argument_text,
    candidate_ignore_status,
    complete_payload_text,
    condition_fields,
    configured_finding,
    definition_hash,
    detect,
    detect_context_secrets,
    detect_custom,
    distinctive_token_scan,
    distinctive_tokens,
    ignored_rules,
    is_pi_reported_error,
    is_pi_reported_reasoning,
    is_pi_tool_progress,
    new_destination_finding,
    new_destination_observations,
    rule_version,
    tool_arguments,
    tool_definition_drift_finding,
    tool_definition_entries,
    tool_output_text,
    unreviewed_shadow_finding,
)
from sitrails.timewindow import time_bound, time_window

SCHEMA_VERSION = 7
logger = logging.getLogger("sitrails")
TRAIL_TYPE = """CASE
 WHEN EXISTS(SELECT 1 FROM events k WHERE k.trail_id=t.trail_id AND k.kind='eva.memory.snapshot')
 THEN 'memory'
 WHEN EXISTS(SELECT 1 FROM events k WHERE k.trail_id=t.trail_id AND k.kind='capture.gap')
 THEN 'issues' ELSE 'activity' END"""

DIGEST = re.compile(r"^[0-9a-f]{64}$")
EXPERIMENTAL_CAPTURE_ATTRIBUTE = "sitrails_experimental_secret_detection_enabled"
SECRET_CONTEXT_SCAN_VERSION = "7"
BEHAVIOR_SEQUENCE_SCAN_VERSION = "6"
ALERT_RESET_BOUNDARY = "sitrails:internal:alert-reset-boundary"
NOVELTY_HISTORY_LIMIT = 1000
SHADOW_USER_MESSAGE_LIMIT = 32
KNOWN_SECRET_RECEIPTS = frozenset(KNOWN_SECRET_SIGNAL_CATEGORIES)
EXPERIMENTAL_SECRET_RECEIPTS = frozenset(EXPERIMENTAL_SECRET_SIGNAL_CATEGORIES)
AUXILIARY_SECRET_RECEIPTS = frozenset({
    "authorization", "unverified_authorization", "secret_assignment",
    "sensitive_field", "reasoning_omitted", "expired_aws_signed_url",
})
MAX_TEMP_SOURCE_REVISIONS = 20000
MAX_TEMP_GLOBAL_METRIC_REVISIONS = 1_000_000
MAX_TEMP_GLOBAL_METRIC_ROTATIONS_PER_PASS = 10_000
MAX_EXPIRED_METRICS_PER_PASS = 10000
_temporary_import_context = local()


def _temporary_revision(event: Event, payload: JsonValue) -> str:
    clean = sanitize(payload, omit_reasoning=False, identify=True)
    return hashlib.sha256(canonical({
        "event_id": str(event.event_id), "payload": clean.value,
        "redactions": dict(clean.counts),
        "identifiers": cast(JsonValue, clean.identifiers),
    })).hexdigest()


@dataclass(frozen=True)
class MetricCheckpointDelta:
    source: str
    legacy: tuple[str, ...]
    additions: tuple[tuple[str, str], ...]
    cutoff: str | None
    protect_before: str


def _experimental_secret_detection_enabled(db: sqlite3.Connection) -> bool:
    return _detection_preferences(db).experimental_secret_detection_enabled


def _detection_preferences(db: sqlite3.Connection) -> UserPreferences:
    row = db.execute("SELECT value FROM preferences WHERE key='user-settings'").fetchone()
    value = parse_json(row["value"]) if row else {}
    return UserPreferences.model_validate(value)


def _alert_reset_boundary(db: sqlite3.Connection) -> tuple[int, int] | None:
    row = db.execute(
        "SELECT checkpoint FROM source_cursors WHERE source=?", (ALERT_RESET_BOUNDARY,),
    ).fetchone()
    if row is None:
        return None
    value = parse_json(row["checkpoint"])
    if not isinstance(value, dict):
        raise ValueError("Invalid alert reset scan boundary")
    start, end = value.get("last_seq"), value.get("pending_seq")
    if (not isinstance(start, int) or isinstance(start, bool)
            or not isinstance(end, int) or isinstance(end, bool)
            or start < 0 or start > end):
        raise ValueError("Invalid alert reset scan boundary")
    return start, end


def _secret_receipt_class(raw: str | None) -> int:
    """Return 1 for experimental evidence, 2 for known or ambiguous evidence."""
    if not isinstance(raw, str):
        return 2
    try:
        counts = json.loads(raw)
    except (ValueError, RecursionError):
        return 2
    if not isinstance(counts, dict):
        return 2
    result = 0
    for key, value in counts.items():
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return 2
        if not value:
            continue
        if key in KNOWN_SECRET_RECEIPTS:
            return 2
        if key in EXPERIMENTAL_SECRET_RECEIPTS:
            result = 1
        elif key not in AUXILIARY_SECRET_RECEIPTS and not key.startswith("literal_ignore."):
            return 2
    authorization = counts.get("authorization", 0)
    verified = counts.get("verified_authorization", 0)
    unverified = counts.get("unverified_authorization", 0)
    if isinstance(authorization, int) and isinstance(verified, int) \
            and isinstance(unverified, int) and authorization > verified + unverified:
        return 2
    fields = counts.get("sensitive_field", 0)
    credential_fields = counts.get("credential_field", 0)
    if (isinstance(fields, int) and isinstance(credential_fields, int)
            and fields > credential_fields):
        return 2
    return result


def _capture_secret_receipts(event: Event, default_enabled: bool) -> dict[str, int]:
    enabled = event.attributes.get(EXPERIMENTAL_CAPTURE_ATTRIBUTE, default_enabled)
    if enabled is not False:
        return event.redactions
    excluded = {*EXPERIMENTAL_SECRET_SIGNAL_CATEGORIES, "authorization",
                "unverified_authorization"}
    return {
        key: value for key, value in event.redactions.items()
        if key not in excluded
        and not (key.startswith("literal_ignore.") and key.rsplit(".", 1)[-1] in excluded)
    }


SUMMARY = """
SELECT t.*, coalesce(t.title,t.agent || ' Trail ' || substr(t.trail_id,1,8)) display_name,
 {TRAIL_TYPE} trail_type,
 max(0,(julianday(coalesce(t.ended_at,t.last_activity))-julianday(t.started_at))*86400000)
 activity_duration_ms,
 (SELECT count(*) FROM events e WHERE e.trail_id=t.trail_id) event_count,
 (SELECT count(*) FROM events e
  WHERE e.trail_id=t.trail_id
    AND e.kind IN ('tool.declared','tool.reported','tool.completed')) tool_count,
 (SELECT group_concat(DISTINCT json_extract(e.envelope,'$.source.type'))
  FROM events e WHERE e.trail_id=t.trail_id) source_types
FROM trails t
""".replace("{TRAIL_TYPE}", TRAIL_TYPE)
DETAIL_KINDS = (
    "'capture.payload','capture.coverage','assistant.turn_start','assistant.turn_end',"
    "'session.start','session.resume','session.idle','session.shutdown',"
    "'usage.response','usage.reported','usage.checkpoint','usage.session','usage.turn','usage.credit'"
)
EVENT_LANE = """CASE
 WHEN kind IN ('user.message','eva.turn.user','model.request') THEN 'input'
 WHEN kind LIKE 'tool.%' THEN 'tool'
 WHEN kind LIKE 'eva.memory.%' OR kind LIKE 'memory.%' OR kind LIKE 'artifact.%'
 OR kind LIKE 'file.%' THEN 'memory'
 WHEN kind LIKE 'model.%' OR kind LIKE 'assistant.%' OR kind='eva.turn.assistant' THEN 'model'
 ELSE 'other' END"""
EVENT_ROWS = "WITH keyed AS (SELECT e.*, {LANE} lane FROM events e WHERE trail_id=?)\n".replace(
    "{LANE}", EVENT_LANE
)
METRIC_EVENT_GROUPS = (
    "WITH keyed AS (SELECT e.*, 'other' lane, 'sequence:0' display_turn "
    "FROM events e WHERE trail_id=?)\n"
)
EVENT_GROUPS = """
WITH base AS (
 SELECT e.*, {LANE} lane,
 sum(CASE WHEN kind IN ('user.message','eva.turn.user','model.request') THEN 1 ELSE 0 END)
 OVER(ORDER BY timestamp,seq) input_group
 FROM events e WHERE trail_id=?
), grouped AS (
 SELECT base.*,
 CASE
 WHEN coalesce(json_extract(envelope,'$.attributes.request_id'),'')!=''
 THEN 'request:' || json_extract(envelope,'$.attributes.request_id')
 WHEN json_extract(envelope,'$.source.type')='eva_sqlite'
 AND coalesce(json_extract(envelope,'$.attributes.turn_id'),'')!=''
 THEN 'turn:' || json_extract(envelope,'$.attributes.turn_id')
 WHEN json_extract(envelope,'$.source.type')='openai_proxy' AND kind='model.request'
 THEN 'request:' || event_id
 WHEN json_extract(envelope,'$.source.type')='openai_proxy' AND kind LIKE 'model.%'
 THEN coalesce((SELECT 'request:' || target_event_id FROM relationships
 WHERE source_event_id=base.event_id AND json_extract(envelope,'$.kind')='caused_by' LIMIT 1),
 'sequence:' || input_group)
 WHEN json_extract(envelope,'$.source.type')='openai_proxy' AND kind='tool.declared'
 THEN coalesce((SELECT 'request:' || cause.target_event_id FROM relationships declaration
 JOIN relationships cause ON cause.source_event_id=declaration.target_event_id
 WHERE declaration.source_event_id=base.event_id
 AND json_extract(declaration.envelope,'$.kind')='references'
 AND json_extract(cause.envelope,'$.kind')='caused_by' LIMIT 1), 'sequence:' || input_group)
 ELSE 'sequence:' || input_group END turn_key
 FROM base
), keyed AS (
 SELECT grouped.*,
 CASE WHEN json_extract(grouped.envelope,'$.attributes.enriches_event_id') IS NULL
 THEN turn_key ELSE coalesce((SELECT parent.turn_key FROM grouped parent
 WHERE parent.event_id=json_extract(grouped.envelope,'$.attributes.enriches_event_id')),
 turn_key) END display_turn
 FROM grouped
)
""".replace("{LANE}", EVENT_LANE)


def _grouped_event_rows(db: sqlite3.Connection, trail_id: UUID) -> str:
    general = db.execute(
        "SELECT 1 FROM events WHERE trail_id=? AND (kind!='metric.reported' "
        "OR coalesce(json_extract(envelope,'$.attributes.request_id'),'')!='' "
        "OR json_extract(envelope,'$.attributes.enriches_event_id') IS NOT NULL "
        "OR (json_extract(envelope,'$.source.type')='eva_sqlite' "
        "AND coalesce(json_extract(envelope,'$.attributes.turn_id'),'')!='')) LIMIT 1",
        (str(trail_id),),
    ).fetchone()
    return EVENT_GROUPS if general else METRIC_EVENT_GROUPS


def canonical(value: JsonValue) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")
    ).encode()


def _windows_private_path(path: Path) -> None:
    from ctypes import wintypes

    ctypes = import_module("ctypes")
    security = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    convert = security.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
                        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)]
    convert.restype = wintypes.BOOL
    apply = security.SetFileSecurityW
    apply.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    apply.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    descriptor = ctypes.c_void_p()
    policy = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    if not convert(policy, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not apply(str(path.absolute()), 0x80000004, descriptor):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.LocalFree(descriptor)


def is_linked_path(path: Path) -> bool:
    if path.is_symlink():
        return True
    if os.name != "nt":
        return False
    try:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except FileNotFoundError:
        return False
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def private_dir(path: Path) -> None:
    if is_linked_path(path):
        raise OSError("Symlinked or reparse-point data directories are not permitted")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "nt":
        _windows_private_path(path)
    else:
        path.chmod(0o700)


def secure_file(path: Path) -> int:
    if is_linked_path(path):
        raise OSError("Symlinked or reparse-point storage files are not permitted")
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if os.name == "nt":
        try:
            _windows_private_path(path)
        except OSError:
            os.close(descriptor)
            raise
    return descriptor


class FileLockContentionError(BlockingIOError):
    pass


def acquire_file_lock(path: Path) -> BinaryIO:
    fd = secure_file(path)
    handle = os.fdopen(fd, "r+b")
    try:
        if os.name == "nt":
            msvcrt = import_module("msvcrt")

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            fcntl = import_module("fcntl")

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        handle.close()
        if exc.errno in {errno.EACCES, errno.EAGAIN}:
            raise FileLockContentionError(exc.errno, exc.strerror, str(path)) from exc
        raise
    return handle


def _acquire_recorder_lock(home: Path) -> BinaryIO:
    try:
        return acquire_file_lock(home / "recorder.lock")
    except FileLockContentionError:
        raise OSError("Another recorder is using this data directory") from None


class ObjectStore:
    def __init__(self, path: Path):
        private_dir(path)
        self.path = path

    def put(self, sanitized_value: JsonValue) -> str:
        data = canonical(sanitized_value)
        digest = hashlib.sha256(data).hexdigest()
        path = self.path / digest
        if path.is_symlink():
            raise OSError("Symlinked objects are not permitted")
        try:
            self.get(digest)
        except FileNotFoundError:
            pass
        else:
            return digest
        fd, name = tempfile.mkstemp(dir=self.path, prefix=".write-")
        temporary = Path(name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                self.get(digest)
        finally:
            temporary.unlink()
        return digest

    def get(self, digest: str) -> JsonValue:
        if not DIGEST.fullmatch(digest):
            raise ValueError("Invalid object digest")
        path = self.path / digest
        if path.is_symlink():
            raise OSError("Symlinked objects are not permitted")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            data = handle.read()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Object integrity check failed")
        return parse_json(data)

    def size(self, digest: str) -> int:
        if not DIGEST.fullmatch(digest):
            raise ValueError("Invalid object digest")
        path = self.path / digest
        if path.is_symlink():
            raise OSError("Symlinked objects are not permitted")
        return path.stat().st_size

    def remove(self, digest: str) -> bool:
        if not DIGEST.fullmatch(digest):
            return False
        path = self.path / digest
        if path.is_file() and not path.is_symlink():
            path.unlink()
            return True
        return False


class Store:
    alert_notifier: AlertNotifier | None = None

    def __init__(self, home: Path, *, alert_notifier: AlertNotifier | None = None):
        if home.resolve() in {Path(home.resolve().anchor), Path.home().resolve()}:
            raise ValueError("Recorder storage requires a dedicated directory")
        private_dir(home)
        self.home = home
        self.alert_notifier = alert_notifier
        self.db = home / "sitrails.db"
        fd = secure_file(self.db)
        os.close(fd)
        self.db.chmod(0o600)
        for suffix in ("-wal", "-shm"):
            if Path(str(self.db) + suffix).is_symlink():
                raise OSError("Symlinked SQLite sidecars are not permitted")
        self.objects = ObjectStore(home / "objects")
        self._lock: BinaryIO | None = None
        self.migrate()
        self._seed_alert_ignores()
        self._upgrade_alert_patterns()
        self._merge_default_alert_patterns()
        epoch = self.preferences("capture-epoch")
        self.capture_after = datetime.fromisoformat(epoch) if isinstance(epoch, str) else None
        preferences = self.preferences()
        configured = UserPreferences.model_validate(preferences if preferences is not None else {})
        self.temporary_limit_bytes = configured.temporary_retention_mib * 1024 * 1024
        self.audit_trails_enabled = (
            not isinstance(preferences, dict)
            or preferences.get("audit_trails_enabled") is not False
        )
        self.redaction_enabled = (
            not isinstance(preferences, dict) or preferences.get("redaction_enabled") is not False
        )
        resumed = self.preferences("audit-resume-after")
        self.audit_resume_after = (
            datetime.fromisoformat(resumed) if isinstance(resumed, str) else None
        )
        self._recent_inputs: OrderedDict[UUID, Event] = OrderedDict()
        self._session_secrets: OrderedDict[str, str] = OrderedDict()
        self._session_secrets_lock = RLock()
        self._temporary: TemporaryStore | None = None
        self._temporary_closed = False
        self._temporary_policy_lock = RLock()
        self._temporary_policy_dirty = True
        if not self.audit_trails_enabled:
            self._temporary = TemporaryStore(
                max_bytes=self.temporary_limit_bytes, checkpoint_db=self.db,
            )
            self._temporary.redaction_enabled = self.redaction_enabled
            self._temporary.capture_after = self.capture_after

    def _remember_secret(self, identity: str, value: str) -> None:
        if len(value.encode()) > 4096:
            return
        with self._session_secrets_lock:
            self._session_secrets[identity] = value
            self._session_secrets.move_to_end(identity)
            while len(self._session_secrets) > 256:
                self._session_secrets.popitem(last=False)

    def reveal_secret(self, event_id: UUID, identity: UUID) -> str:
        with self._temporary_policy_lock:
            if self._temporary is not None:
                with self._temporary.connection() as db:
                    temporary = db.execute(
                        "SELECT 1 FROM events WHERE event_id=?", (str(event_id),)
                    ).fetchone()
                with self.connection() as db:
                    saved = db.execute(
                        "SELECT 1 FROM events WHERE event_id=?", (str(event_id),)
                    ).fetchone()
                if temporary is not None and saved is None:
                    return self._temporary.reveal_secret(event_id, identity)
        identifiers = self.event_payload(event_id)["context_identifiers"]
        if not isinstance(identifiers, list) or not any(
            isinstance(item, dict) and item.get("reveal_id") == str(identity)
            for item in identifiers
        ):
            raise LookupError("Secret is not available for this event")
        with self._session_secrets_lock:
            value = self._session_secrets.get(str(identity))
        if value is None and self._temporary is not None:
            with self._temporary._session_secrets_lock:
                value = self._temporary._session_secrets.get(str(identity))
        if value is None:
            raise LookupError("Original value is no longer available in this recorder session")
        return value

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db, timeout=5, uri=True)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    @contextmanager
    def review_connection(self) -> Iterator[sqlite3.Connection]:
        with self._temporary_policy_lock:
            with self._review_connection_locked() as connection:
                yield connection

    @contextmanager
    def _review_connection_locked(self) -> Iterator[sqlite3.Connection]:
        temporary = self._temporary
        with temporary._budget_lock if temporary is not None else nullcontext():
            with self.connection() as connection:
                if temporary is None:
                    yield connection
                    return
                connection.execute("PRAGMA temp_store=MEMORY")
                connection.execute(
                    "ATTACH DATABASE ? AS temporary_evidence", (temporary._uri,),
                )
                choose_temporary_title = (
                    "p.title IS NULL OR (t.title IS NOT NULL AND "
                    "((p.title_kind='memory' AND t.title_kind='user_input') OR "
                    "(p.title_kind=t.title_kind AND t.title_timestamp<p.title_timestamp)))"
                )
                title_columns = ",".join(
                    f"CASE WHEN {choose_temporary_title} THEN t.{name} ELSE p.{name} END AS {name}"
                    for name in ("title", "title_event_id", "title_timestamp", "title_kind")
                )
                connection.executescript(
                    "CREATE TEMP VIEW trails (trail_id,started_at,last_activity,ended_at,status,"
                    "active_count,request_count,model,agent,error_count,cancelled_count,tokens,"
                    "capture_mode,title,title_event_id,title_timestamp,title_kind) AS "
                    "SELECT t.trail_id,min(t.started_at,coalesce(p.started_at,t.started_at)),"
                    "max(t.last_activity,coalesce(p.last_activity,t.last_activity)),"
                    "CASE WHEN t.status='active' OR p.status='active' "
                    "OR t.active_count+coalesce(p.active_count,0)>0 THEN NULL "
                    "ELSE max(coalesce(t.ended_at,''),coalesce(p.ended_at,'')) END,"
                    "CASE WHEN t.status='active' OR p.status='active' "
                    "OR t.active_count+coalesce(p.active_count,0)>0 THEN 'active' "
                    "WHEN t.status='error' OR p.status='error' THEN 'error' "
                    "WHEN t.status='cancelled' OR p.status='cancelled' THEN 'cancelled' "
                    "ELSE 'ok' END,"
                    "t.active_count+coalesce(p.active_count,0),"
                    "CASE WHEN p.trail_id IS NOT NULL AND t.capture_mode='session' "
                    "AND EXISTS(SELECT 1 FROM temporary_evidence.events e "
                    "WHERE e.trail_id=t.trail_id AND "
                    "json_extract(e.envelope,'$.source.name')='Copilot VS Code session') "
                    "THEN (SELECT count(DISTINCT coalesce("
                    "json_extract(e.envelope,'$.attributes.request_id'),e.event_id)) "
                    "FROM events e WHERE e.trail_id=t.trail_id AND e.kind='user.message') "
                    "WHEN p.trail_id IS NOT NULL AND t.capture_mode='session' "
                    "AND EXISTS(SELECT 1 FROM temporary_evidence.events e "
                    "WHERE e.trail_id=t.trail_id AND "
                    "json_extract(e.envelope,'$.source.name')='EVA SQLite') "
                    "THEN (SELECT count(DISTINCT coalesce("
                    "json_extract(e.envelope,'$.attributes.source_row_id'),e.event_id)) "
                    "FROM events e WHERE e.trail_id=t.trail_id AND e.kind='eva.turn.user') "
                    "WHEN p.trail_id IS NOT NULL AND t.capture_mode='session' "
                    "AND EXISTS(SELECT 1 FROM temporary_evidence.events e "
                    "WHERE e.trail_id=t.trail_id AND "
                    "json_extract(e.envelope,'$.source.type')='copilot_otel') "
                    "THEN (SELECT count(DISTINCT json_extract(e.envelope,'$.span_id')) "
                    "FROM events e WHERE e.trail_id=t.trail_id AND "
                    "json_extract(e.envelope,'$.source.type')='copilot_otel' AND "
                    "json_extract(e.envelope,'$.attributes.operation')='chat') "
                    "ELSE t.request_count+coalesce(p.request_count,0) END,"
                    "CASE WHEN p.last_activity>t.last_activity THEN p.model ELSE t.model END,"
                    "CASE WHEN p.last_activity>t.last_activity THEN p.agent ELSE t.agent END,"
                    "t.error_count+coalesce(p.error_count,0),"
                    "t.cancelled_count+coalesce(p.cancelled_count,0),"
                    "CASE WHEN p.trail_id IS NOT NULL AND t.capture_mode='session' "
                    "AND EXISTS(SELECT 1 FROM temporary_evidence.events e "
                    "WHERE e.trail_id=t.trail_id AND "
                    "json_extract(e.envelope,'$.source.name')='Copilot VS Code session') "
                    "THEN (SELECT sum(coalesce(input_tokens,0)+coalesce(output_tokens,0)) "
                    "FROM (SELECT json_extract(e.envelope,'$.attributes.usage.input_tokens') "
                    "input_tokens,json_extract(e.envelope,'$.attributes.usage.output_tokens') "
                    "output_tokens,row_number() OVER (PARTITION BY coalesce("
                    "json_extract(e.envelope,'$.attributes.request_id'),e.event_id) "
                    "ORDER BY e.timestamp DESC,e.seq DESC) rank FROM events e "
                    "WHERE e.trail_id=t.trail_id AND e.kind='assistant.message') "
                    "WHERE rank=1 AND (input_tokens IS NOT NULL OR output_tokens IS NOT NULL)) "
                    "WHEN p.trail_id IS NOT NULL AND t.capture_mode='session' "
                    "AND EXISTS(SELECT 1 FROM temporary_evidence.events e "
                    "WHERE e.trail_id=t.trail_id AND "
                    "json_extract(e.envelope,'$.source.type')='copilot_otel') "
                    "THEN (SELECT sum(coalesce(json_extract(e.envelope,"
                    "'$.attributes.usage.input_tokens'),0)+coalesce(json_extract(e.envelope,"
                    "'$.attributes.usage.output_tokens'),0)) FROM events e "
                    "WHERE e.trail_id=t.trail_id AND e.kind='usage.reported' "
                    "AND json_extract(e.envelope,'$.source.type')='copilot_otel') "
                    "WHEN t.tokens IS NULL AND p.tokens IS NULL THEN NULL "
                    "ELSE coalesce(t.tokens,0)+coalesce(p.tokens,0) END,"
                    "t.capture_mode," + title_columns + " "
                    "FROM temporary_evidence.trails t LEFT JOIN main.trails p "
                    "ON p.trail_id=t.trail_id UNION ALL "
                    "SELECT * FROM main.trails WHERE trail_id NOT IN "
                    "(SELECT trail_id FROM temporary_evidence.trails);"
                    # Interleave by the saved high-water mark observed at capture.
                    # Account for deleted/hidden rows so change markers advance on eviction.
                    "CREATE TEMP VIEW events AS "
                    "SELECT row_number() OVER (ORDER BY saved_seq,origin,original_seq)"
                    "+coalesce((SELECT seq FROM main.sqlite_sequence WHERE name='events'),0)"
                    "+coalesce((SELECT seq FROM temporary_evidence.sqlite_sequence "
                    "WHERE name='events'),0)-(SELECT count(*) FROM main.events)"
                    "-(SELECT count(*) FROM temporary_evidence.events e WHERE NOT EXISTS "
                    "(SELECT 1 FROM main.events p WHERE p.event_id=e.event_id)) AS seq,"
                    "event_id,trail_id,timestamp,kind,status,envelope,search_text FROM ("
                    "SELECT CASE WHEN o.saved_seq<e.seq THEN o.saved_seq ELSE e.seq END "
                    "AS saved_seq,CASE WHEN o.saved_seq<e.seq THEN 1 ELSE 0 END AS origin,"
                    "CASE WHEN o.saved_seq<e.seq THEN q.seq ELSE e.seq END AS original_seq,"
                    "e.event_id,e.trail_id,e.timestamp,e.kind,e.status,e.envelope,e.search_text "
                    "FROM main.events e LEFT JOIN temporary_evidence.event_order o "
                    "ON o.event_id=e.event_id LEFT JOIN temporary_evidence.events q "
                    "ON q.event_id=e.event_id UNION ALL "
                    "SELECT o.saved_seq,1,e.seq,e.event_id,e.trail_id,e.timestamp,e.kind,"
                    "e.status,e.envelope,e.search_text FROM temporary_evidence.events e "
                    "JOIN temporary_evidence.event_order o ON o.event_id=e.event_id "
                    "WHERE NOT EXISTS (SELECT 1 FROM main.events p WHERE p.event_id=e.event_id));"
                    "CREATE TEMP VIEW relationships AS "
                    "SELECT * FROM temporary_evidence.relationships UNION ALL "
                    "SELECT relationship_id,source_event_id,target_event_id,envelope "
                    "FROM temporary_evidence.external_relationships WHERE relationship_id "
                    "NOT IN (SELECT relationship_id FROM temporary_evidence.relationships) "
                    "UNION ALL "
                    "SELECT * FROM main.relationships WHERE relationship_id NOT IN "
                    "(SELECT relationship_id FROM temporary_evidence.relationships) "
                    "AND relationship_id NOT IN "
                    "(SELECT relationship_id FROM temporary_evidence.external_relationships);"
                    "CREATE TEMP VIEW threat_alerts AS "
                    "SELECT * FROM main.threat_alerts UNION ALL "
                    "SELECT * FROM temporary_evidence.threat_alerts WHERE alert_id NOT IN "
                    "(SELECT alert_id FROM main.threat_alerts);"
                    "CREATE TEMP VIEW url_index_events AS "
                    "SELECT * FROM main.url_index_events UNION ALL "
                    "SELECT i.* FROM temporary_evidence.url_index_events i "
                    "WHERE NOT EXISTS (SELECT 1 FROM main.events e WHERE e.event_id=i.event_id);"
                    "CREATE TEMP VIEW url_observations AS "
                    "SELECT * FROM main.url_observations UNION ALL "
                    "SELECT u.* FROM temporary_evidence.url_observations u "
                    "WHERE NOT EXISTS (SELECT 1 FROM main.events e WHERE e.event_id=u.event_id);"
                    "CREATE TEMP VIEW threat_suppressions AS "
                    "SELECT * FROM main.threat_suppressions UNION "
                    "SELECT * FROM temporary_evidence.threat_suppressions;"
                )
                yield connection

    def object_get(self, digest: str) -> JsonValue:
        try:
            return self.objects.get(digest)
        except FileNotFoundError:
            with self._temporary_policy_lock:
                if self._temporary is None:
                    raise
                return self._temporary.objects.get(digest)

    def migrate(self) -> None:
        with self.connection() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise ValueError("Database schema is newer than this Sitrails version")
            db.execute("PRAGMA journal_mode=WAL")
            for target in range(version + 1, SCHEMA_VERSION + 1):
                sql = files("sitrails").joinpath(f"migrations/{target:03}.sql").read_text()
                if target == 3:
                    db.executescript("BEGIN IMMEDIATE;\n" + sql)
                    self._backfill_titles(db)
                    db.execute("PRAGMA user_version=3")
                    db.commit()
                else:
                    db.executescript(
                        "BEGIN IMMEDIATE;\n" + sql + f"\nPRAGMA user_version={target};\nCOMMIT;"
                    )
            auxiliary = files("sitrails").joinpath("migrations/resume.sql").read_text()
            db.executescript("BEGIN IMMEDIATE;\n" + auxiliary + "\nCOMMIT;")
            columns = {row[1] for row in db.execute("PRAGMA table_info(native_requests)")}
            if "summary" not in columns:
                db.execute(
                    "ALTER TABLE native_requests ADD COLUMN summary TEXT NOT NULL DEFAULT '{}'"
                )

    def _backfill_titles(self, db: sqlite3.Connection) -> None:
        rows = db.execute(
            "SELECT e.envelope FROM events e WHERE "
            "e.kind IN ('user.message','eva.turn.user','eva.memory.snapshot') OR "
            "(e.kind='model.request' AND json_extract(e.envelope,'$.source.type')='openai_proxy') "
            "OR (e.kind='capture.payload' AND EXISTS(SELECT 1 FROM events original "
            "WHERE original.event_id=json_extract(e.envelope,'$.attributes.enriches_event_id') "
            "AND original.kind IN ('user.message','eva.turn.user','model.request'))) "
            "ORDER BY e.timestamp,e.seq"
        )
        for row in rows:
            event = Event.model_validate_json(row[0])
            if event.payload_ref is None:
                continue
            try:
                payload = self.objects.get(event.payload_ref)
            except (OSError, ValueError) as exc:
                logger.warning("Trail naming payload unavailable (%s)", type(exc).__name__)
                continue
            self._update_title(db, event, payload)

    def _update_title(
        self,
        db: sqlite3.Connection,
        event: Event,
        payload: JsonValue,
    ) -> None:
        origin = event
        if event.kind == "capture.payload":
            ref = event.attributes.get("enriches_event_id")
            if not isinstance(ref, str):
                return
            row = db.execute("SELECT envelope FROM events WHERE event_id=?", (ref,)).fetchone()
            if row is None:
                return
            origin = Event.model_validate_json(row[0])
        candidate = input_title(origin, payload)
        if candidate is None:
            return
        title, kind = candidate
        stamp = origin.timestamp.isoformat()
        db.execute(
            "UPDATE trails SET title=?,title_event_id=?,title_timestamp=?,title_kind=? "
            "WHERE trail_id=? AND (title IS NULL OR "
            "(title_kind='memory' AND ?='user_input') OR "
            "(title_kind=? AND title_timestamp>?))",
            (title, str(event.event_id), stamp, kind, str(event.trail_id), kind, kind, stamp),
        )

    def acquire(self) -> None:
        self._lock = _acquire_recorder_lock(self.home)

    def release(self) -> None:
        with self._session_secrets_lock:
            self._session_secrets.clear()
        if self._lock:
            self._lock.close()
            self._lock = None

    def retention_days(self) -> int:
        preferences = self.preferences()
        days = preferences.get("retention_days", 0) if isinstance(preferences, dict) else 0
        return days if type(days) is int and days in {0, 1, 3, 7, 14, 30, 90} else 0

    def _expire_external_relationships(self, db: sqlite3.Connection) -> None:
        return None

    def expire_evidence(self, anchor: datetime | None = None) -> dict[str, int]:
        with self._temporary_policy_lock:
            return self._expire_evidence_locked(anchor)

    def _expire_evidence_locked(self, anchor: datetime | None) -> dict[str, int]:
        days = self.retention_days()
        counts = {"trails": 0, "events": 0, "objects": 0}
        temporary_counts = dict(counts)
        if self._temporary is not None:
            self._sync_temporary_policy()
            temporary_counts = self._temporary.expire_evidence(anchor)
        if not days:
            return temporary_counts
        cutoff = ((anchor or now()).astimezone(UTC) - timedelta(days=days)).isoformat()
        temporary = self._temporary
        with temporary._budget_lock if temporary is not None else nullcontext(), \
                self.connection() as db:
            if temporary is not None:
                db.execute("ATTACH DATABASE ? AS retention_temporary", (temporary._uri,))
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TEMP TABLE expired_trails AS SELECT trail_id FROM trails "
                "WHERE last_activity<? AND active_count=0 AND status!='active'", (cutoff,),
            )
            counts["trails"] = db.execute("SELECT count(*) FROM expired_trails").fetchone()[0]
            db.execute(
                "CREATE TEMP TABLE expired_events AS SELECT event_id,envelope FROM events "
                "WHERE trail_id IN (SELECT trail_id FROM expired_trails)"
            )
            if not isinstance(self, TemporaryStore):
                db.execute(
                    "INSERT INTO expired_events SELECT event_id,envelope FROM events "
                    "WHERE timestamp<? AND kind='metric.reported' "
                    "AND json_extract(envelope,'$.source.type')='copilot_otel' "
                    "AND trail_id NOT IN (SELECT trail_id FROM expired_trails) "
                    "ORDER BY timestamp,seq LIMIT ?",
                    (cutoff, MAX_EXPIRED_METRICS_PER_PASS),
                )
            counts["events"] = db.execute("SELECT count(*) FROM expired_events").fetchone()[0]
            if not counts["events"] and not counts["trails"]:
                return temporary_counts
            objects = db.execute(
                "SELECT DISTINCT json_extract(envelope,'$.payload_ref') digest "
                "FROM expired_events WHERE json_extract(envelope,'$.payload_ref') IS NOT NULL"
            ).fetchall()
            reveal_ids = [
                row[0] for row in db.execute(
                    "SELECT json_extract(identifier.value,'$.reveal_id') FROM expired_events e,"
                    "json_each(e.envelope,'$.attributes.context_identifiers') identifier"
                ) if isinstance(row[0], str)
            ]
            db.execute(
                "UPDATE trails SET title_event_id=NULL,title=NULL,title_timestamp=NULL,"
                "title_kind=NULL WHERE title_event_id IN (SELECT event_id FROM expired_events)"
            )
            db.execute(
                "DELETE FROM relationships WHERE source_event_id IN "
                "(SELECT event_id FROM expired_events) OR target_event_id IN "
                "(SELECT event_id FROM expired_events)"
            )
            self._expire_external_relationships(db)
            if temporary is not None:
                db.execute(
                    "DELETE FROM retention_temporary.external_relationships "
                    "WHERE (source_event_id IN (SELECT event_id FROM expired_events) "
                    "AND NOT EXISTS (SELECT 1 FROM retention_temporary.events "
                    "WHERE event_id=external_relationships.source_event_id)) "
                    "OR (target_event_id IN (SELECT event_id FROM expired_events) "
                    "AND NOT EXISTS (SELECT 1 FROM retention_temporary.events "
                    "WHERE event_id=external_relationships.target_event_id))"
                )
            db.execute(
                "DELETE FROM sdk_records WHERE trail_id IN (SELECT trail_id FROM expired_trails)"
            )
            db.execute(
                "UPDATE sdk_records SET event_id=NULL "
                "WHERE event_id IN (SELECT event_id FROM expired_events)"
            )
            db.execute("DELETE FROM events WHERE event_id IN (SELECT event_id FROM expired_events)")
            db.execute(
                "DELETE FROM tool_definition_state WHERE trail_id IN "
                "(SELECT trail_id FROM expired_trails)"
            )
            db.execute("DELETE FROM trails WHERE trail_id IN (SELECT trail_id FROM expired_trails)")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            for row in objects:
                digest = row["digest"]
                if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
                    continue
                if db.execute(
                    "SELECT 1 FROM events WHERE json_extract(envelope,'$.payload_ref')=? LIMIT 1",
                    (digest,),
                ).fetchone() is None:
                    if self.objects.remove(digest):
                        counts["objects"] += 1
        with self._session_secrets_lock:
            for identity in reveal_ids:
                self._session_secrets.pop(identity, None)
        return {key: counts[key] + temporary_counts[key] for key in counts}

    def purge_status(self, operation_id: str) -> dict[str, JsonValue] | None:
        if str(UUID(operation_id)) != operation_id:
            raise ValueError("Invalid purge operation ID")
        value = self.preferences(f"purge-operation:{operation_id}")
        if value is not None and not isinstance(value, dict):
            raise ValueError("Invalid purge operation state")
        return value

    def pending_purge(self) -> str | None:
        value = self.preferences("purge-pending")
        if value is not None and not isinstance(value, str):
            raise ValueError("Invalid pending purge state")
        return value

    def latest_purge(self) -> dict[str, JsonValue] | None:
        value = self.preferences("purge-latest")
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("Invalid latest purge state")
        return self.purge_status(value)

    def queue_purge(self, operation_id: str) -> dict[str, JsonValue]:
        if str(UUID(operation_id)) != operation_id:
            raise ValueError("Invalid purge operation ID")
        key = f"purge-operation:{operation_id}"
        with self.connection() as db:
            db.execute("PRAGMA busy_timeout=250")
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT value FROM preferences WHERE key=?", (key,)).fetchone()
            if existing:
                value = parse_json(existing[0])
                if not isinstance(value, dict):
                    raise ValueError("Invalid purge operation state")
                return value
            pending = db.execute(
                "SELECT value FROM preferences WHERE key='purge-pending'"
            ).fetchone()
            if pending:
                raise ValueError("Another purge is already pending")
            record: dict[str, JsonValue] = {
                "operation_id": operation_id, "status": "accepted", "phase": "stopping",
                "created_at": now().isoformat(),
            }
            db.execute("INSERT INTO preferences VALUES (?,?)", (key, canonical(record).decode()))
            db.execute(
                "INSERT INTO preferences VALUES ('purge-pending',?)",
                (canonical(operation_id).decode(),),
            )
            db.execute(
                "INSERT INTO preferences VALUES ('purge-latest',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (canonical(operation_id).decode(),),
            )
            return record

    def purge_evidence(self, operation_id: str | None = None) -> dict[str, int | str]:
        if self._lock is not None:
            raise OSError("Stop the recorder before purging evidence")
        self.acquire()
        try:
            operation = self.purge_status(operation_id) if operation_id else None
            if operation_id and operation is None:
                raise ValueError("Unknown purge operation")
            if operation and operation.get("status") in (
                "completed", "completed_with_warning", "failed_before_deletion",
            ):
                return {
                    key: value for key, value in operation.items()
                    if key in (
                        "operation_id", "status", "phase", "events", "trails", "relationships",
                        "objects", "object_bytes", "message", "failure_category",
                    )
                    and isinstance(value, (int, str))
                }
            if operation_id is None and self.pending_purge() is not None:
                raise ValueError("A previously accepted purge must be resumed first")
            objects = []
            removed_bytes = 0
            with os.scandir(self.objects.path) as entries:
                for entry in entries:
                    if not (DIGEST.fullmatch(entry.name) or entry.name.startswith(".write-")):
                        raise OSError("Unexpected object-store entry; purge cannot proceed")
                    info = entry.stat(follow_symlinks=False)
                    if not stat.S_ISREG(info.st_mode):
                        raise OSError("Unexpected object-store entry; purge cannot proceed")
                    objects.append(self.objects.path / entry.name)
                    removed_bytes += info.st_size
            epoch = now()
            if operation and operation.get("status") == "incomplete":
                epoch_value = operation.get("epoch")
                if not isinstance(epoch_value, str):
                    raise ValueError("Invalid purge operation boundary")
                epoch = datetime.fromisoformat(epoch_value)
                counts = {key: int(cast(int, operation[key])) for key in (
                    "events", "trails", "relationships",
                )}
                removed_bytes = int(cast(int, operation["object_bytes"]))
                object_count = int(cast(int, operation["objects"]))
            else:
                object_count = len(objects)
                with self.connection() as db:
                    counts = {
                        table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                        for table in ("events", "trails", "relationships")
                    }
                    baseline_rows = db.execute(
                        "SELECT json_extract(envelope,'$.attributes.receipt_key') receipt_key,"
                        "json_extract(envelope,'$.attributes.numeric_digest') numeric_digest "
                        "FROM events WHERE seq IN (SELECT max(seq) FROM events "
                        "WHERE kind IN ('usage.turn','usage.credit') "
                        "GROUP BY json_extract(envelope,'$.attributes.receipt_key'))"
                    ).fetchall()
                    for row in baseline_rows:
                        if isinstance(row["receipt_key"], str) and isinstance(
                            row["numeric_digest"], str
                        ) and DIGEST.fullmatch(row["numeric_digest"]):
                            db.execute(
                                "INSERT INTO receipt_baselines VALUES (?,?) "
                                "ON CONFLICT(receipt_key) DO UPDATE "
                                "SET numeric_digest=excluded.numeric_digest",
                                (row["receipt_key"], row["numeric_digest"]),
                            )
                    db.execute("UPDATE trails SET title_event_id=NULL")
                    for table in (
                        "relationships", "sdk_records", "native_requests", "source_cursors",
                        "metric_checkpoint_revisions", "events", "trails",
                    ):
                        db.execute(f"DELETE FROM {table}")
                    db.execute("DELETE FROM sqlite_sequence WHERE name='events'")
                    db.execute("DELETE FROM preferences WHERE key LIKE 's3-forwarding:%'")
                    db.execute(
                        "UPDATE threat_scan SET last_seq=0,checked=0,tool_events=0,"
                        "evaluated=0,unavailable=0"
                    )
                    db.execute(
                        "INSERT INTO preferences VALUES ('capture-epoch',?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (canonical(epoch.isoformat()).decode(),),
                    )
                    if operation is not None:
                        operation.update({
                            "status": "incomplete", "phase": "payload_cleanup",
                            "updated_at": now().isoformat(), "epoch": epoch.isoformat(), **counts,
                            "objects": object_count, "object_bytes": removed_bytes,
                        })
                        db.execute(
                            "UPDATE preferences SET value=? WHERE key=?",
                            (canonical(operation).decode(), f"purge-operation:{operation_id}"),
                        )
            for path in objects:
                path.unlink()
            self.capture_after = epoch
            if operation is not None:
                operation.update({"phase": "compacting", "updated_at": now().isoformat()})
                with self.connection() as db:
                    db.execute(
                        "UPDATE preferences SET value=? WHERE key=?",
                        (canonical(operation).decode(), f"purge-operation:{operation_id}"),
                    )
            summary: dict[str, int | str] = {
                **counts, "objects": object_count, "object_bytes": removed_bytes,
            }
            try:
                with self.connection() as db:
                    result = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                    if result[0]:
                        raise sqlite3.OperationalError("SQLite checkpoint is busy")
                    db.execute("VACUUM")
                    result = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                    if result[0]:
                        raise sqlite3.OperationalError("SQLite space reclamation is busy")
            except sqlite3.Error:
                summary["status"] = "completed_with_warning"
            if operation is not None:
                summary.setdefault("status", "completed")
                assert operation_id is not None
                summary["operation_id"] = operation_id
                summary["phase"] = "completed"
                operation.update(summary)
                operation["completed_at"] = now().isoformat()
                with self.connection() as db:
                    db.execute(
                        "UPDATE preferences SET value=? WHERE key=?",
                        (canonical(operation).decode(), f"purge-operation:{operation_id}"),
                    )
                    db.execute("DELETE FROM preferences WHERE key='purge-pending'")
            return summary
        except (OSError, ValueError, sqlite3.Error):
            if operation_id is not None:
                try:
                    with self.connection() as db:
                        db.execute("BEGIN IMMEDIATE")
                        key = f"purge-operation:{operation_id}"
                        row = db.execute(
                            "SELECT value FROM preferences WHERE key=?", (key,),
                        ).fetchone()
                        record = parse_json(row[0]) if row else None
                        if isinstance(record, dict) and record.get("status") == "accepted":
                            record.update({
                                "status": "failed_before_deletion",
                                "phase": "failed_before_deletion",
                                "failure_category": "pre_deletion_error",
                                "message": "No local evidence was deleted.",
                                "completed_at": now().isoformat(),
                            })
                            db.execute(
                                "UPDATE preferences SET value=? WHERE key=?",
                                (canonical(record).decode(), key),
                            )
                            pending = db.execute(
                                "SELECT value FROM preferences WHERE key='purge-pending'",
                            ).fetchone()
                            if pending and parse_json(pending[0]) == operation_id:
                                db.execute("DELETE FROM preferences WHERE key='purge-pending'")
                except (OSError, ValueError, sqlite3.Error):
                    logger.error("Unable to persist pre-deletion purge failure")
            raise
        finally:
            self.release()

    @staticmethod
    def _alert_rules(db: sqlite3.Connection) -> list[AlertRule]:
        row = db.execute("SELECT value FROM preferences WHERE key='alert-rules'").fetchone()
        return AlertRuleBundle.model_validate_json(row[0]).rules if row else []

    @staticmethod
    def _alert_ignores(db: sqlite3.Connection) -> list[AlertIgnore]:
        row = db.execute("SELECT value FROM preferences WHERE key='alert-rules'").fetchone()
        return AlertRuleBundle.model_validate_json(row[0]).ignores if row else []

    def _seed_alert_ignores(self) -> None:
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(
                "SELECT 1 FROM preferences WHERE key='default-alert-ignores-v1'"
            ).fetchone():
                return
            rules = self._alert_rules(db)
            ignores = self._alert_ignores(db)
            identifiers = {item.id for item in ignores}
            for entry in DEFAULT_ALERT_IGNORES:
                if entry.id in identifiers or len(ignores) >= 100:
                    continue
                candidate = AlertRuleBundle(rules=rules, ignores=[*ignores, entry])
                if len(canonical(candidate.model_dump(mode="json"))) <= 131072:
                    ignores.append(entry)
            encoded = AlertRuleBundle(rules=rules, ignores=ignores).model_dump_json()
            db.execute(
                "INSERT INTO preferences VALUES ('alert-rules',?) ON CONFLICT(key) "
                "DO UPDATE SET value=excluded.value", (encoded,),
            )
            db.execute("INSERT INTO preferences VALUES ('default-alert-ignores-v1','1')")

    def _upgrade_alert_patterns(self) -> None:
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(
                "SELECT 1 FROM preferences WHERE key='editable-alert-patterns-v1'"
            ).fetchone():
                return
            entries = self._alert_ignores(db)
            for index, entry in enumerate(entries):
                if (entry.pattern is None and len(entry.conditions) == 1
                        and entry.conditions[0].field == "secret_pattern"
                        and len(entry.conditions[0].values) == 1):
                    pattern = DEFAULT_TEXT_PATTERNS[entry.conditions[0].values[0]]
                    entries[index] = entry.model_copy(update={"conditions": [], "pattern": pattern})
            encoded = AlertRuleBundle(
                rules=self._alert_rules(db), ignores=entries,
            ).model_dump_json()
            db.execute("UPDATE preferences SET value=? WHERE key='alert-rules'", (encoded,))
            db.execute("INSERT INTO preferences VALUES ('editable-alert-patterns-v1','1')")

    def _merge_default_alert_patterns(self) -> None:
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(
                "SELECT 1 FROM preferences WHERE key='combined-alert-patterns-v1'"
            ).fetchone():
                return
            entries = {entry.id: entry for entry in self._alert_ignores(db)}
            for default in DEFAULT_ALERT_IGNORES:
                context = entries.get(default.id + "-context")
                output = entries.get(default.id + "-output")
                if default.id in entries or context is None or output is None:
                    continue
                if context.enabled != output.enabled:
                    continue
                if any(
                    entry.pattern != default.pattern or entry.conditions
                    or entry.name != f"{default.name} ({direction})"
                    or entry.rule_id != f"secret-in-{direction}"
                    for entry, direction in ((context, "context"), (output, "output"))
                ):
                    continue
                del entries[context.id]
                del entries[output.id]
                entries[default.id] = default.model_copy(update={"enabled": context.enabled})
            encoded = AlertRuleBundle(
                rules=self._alert_rules(db), ignores=list(entries.values()),
            ).model_dump_json()
            db.execute("UPDATE preferences SET value=? WHERE key='alert-rules'", (encoded,))
            db.execute("INSERT INTO preferences VALUES ('combined-alert-patterns-v1','1')")

    def alert_rules(self) -> dict[str, JsonValue]:
        with self.connection() as db:
            custom = self._alert_rules(db)
            ignores = self._alert_ignores(db)
        overrides = {rule.id: rule for rule in custom if rule.detector == "builtin"}
        rules: list[JsonValue] = [
            {**rule, "detector": "builtin", "conditions": [],
             **({**overrides[str(rule["id"])].model_dump(mode="json"),
                 "version": rule_version(overrides[str(rule["id"])])}
                if str(rule["id"]) in overrides else {})}
            for rule in BUILTIN_RULES
        ]
        rules.extend({**rule.model_dump(mode="json"), "builtin": False,
                      "version": rule_version(rule)} for rule in custom
                     if rule.detector != "builtin")
        return {"schema_version": 1, "rules": rules,
                "ignores": [item.model_dump(mode="json") for item in ignores]}

    def save_alert_rules(
        self, bundle: AlertRuleBundle, replace_id: str | None = None,
        replace_ignores: bool = False, replace_library: bool = False,
    ) -> None:
        document = bundle.model_dump(mode="json")
        for index, entry in enumerate(bundle.ignores):
            if entry.pattern is not None:
                validate_ignore_pattern(entry.pattern)
                ignores_document = document["ignores"]
                assert isinstance(ignores_document, list)
                ignore_document = ignores_document[index]
                assert isinstance(ignore_document, dict)
                ignore_document["pattern"] = None
        if sanitize(document).value != document:
            raise ValueError("Rules must not contain recognized secrets")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = {rule.id: rule for rule in self._alert_rules(db)}
            ignores = {item.id: item for item in self._alert_ignores(db)}
            if replace_library:
                existing = {}
                ignores = {}
            if replace_id is not None:
                if replace_id not in existing and replace_id not in {
                    str(rule["id"]) for rule in BUILTIN_RULES
                }:
                    raise KeyError("Custom rule not found")
                if len(bundle.rules) != 1 or bundle.rules[0].id != replace_id:
                    raise ValueError("An edited rule must retain its ID")
            elif any(rule.id in existing for rule in bundle.rules):
                raise ValueError("A rule ID already exists; edit it instead of importing it")
            defaults = {
                str(rule["id"]): {key: value for key, value in rule.items()
                                  if key not in {"builtin", "version"}}
                for rule in BUILTIN_RULES
            }
            for rule in bundle.rules:
                definition = rule.model_dump(mode="json", exclude={"detector", "conditions"})
                if not rule.conditions and definition == defaults.get(rule.id):
                    existing.pop(rule.id, None)
                else:
                    existing[rule.id] = rule
            if replace_ignores:
                if bundle.rules:
                    raise ValueError("Ignore-list updates must not change detection rules")
                ignores = {item.id: item for item in bundle.ignores}
            else:
                if any(item.id in ignores for item in bundle.ignores):
                    raise ValueError("An ignore ID already exists; edit the ignore list instead")
                ignores.update({item.id: item for item in bundle.ignores})
            targets = {str(rule["id"]) for rule in BUILTIN_RULES} | existing.keys() | {
                "secret-in-both",
            }
            if any(item.rule_id not in targets for item in ignores.values()):
                raise ValueError("Ignore entries must target an existing detection rule")
            saved = AlertRuleBundle(
                rules=list(existing.values()), ignores=list(ignores.values()),
            ).model_dump(mode="json")
            encoded = canonical(saved).decode()
            if len(encoded.encode()) > 131072:
                raise ValueError("The custom rule library exceeds 128 KiB")
            db.execute(
                "INSERT INTO preferences VALUES ('alert-rules',?) ON CONFLICT(key) "
                "DO UPDATE SET value=excluded.value", (encoded,),
            )
            db.execute(
                "UPDATE threat_scan SET last_seq=0,checked=0,tool_events=0,"
                "evaluated=0,unavailable=0"
            )
        with self._temporary_policy_lock:
            self._temporary_policy_dirty = True

    def delete_alert_rule(self, rule_id: str) -> None:
        if not rule_id.startswith("custom-"):
            raise KeyError("Custom rule not found")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = self._alert_rules(db)
            remaining = [rule for rule in existing if rule.id != rule_id]
            if len(existing) == len(remaining):
                raise KeyError("Custom rule not found")
            ignores = [item for item in self._alert_ignores(db) if item.rule_id != rule_id]
            encoded = AlertRuleBundle(rules=remaining, ignores=ignores).model_dump_json()
            db.execute("UPDATE preferences SET value=? WHERE key='alert-rules'", (encoded,))
        with self._temporary_policy_lock:
            self._temporary_policy_dirty = True

    def alert_ignore_draft(self, alert_id: UUID) -> dict[str, JsonValue]:
        with self._temporary_policy_lock:
            if self._temporary is not None:
                with self._temporary.connection() as db:
                    temporary = db.execute(
                        "SELECT 1 FROM threat_alerts WHERE alert_id=?", (str(alert_id),)
                    ).fetchone()
                if temporary is not None:
                    self._sync_temporary_policy()
                    return self._temporary.alert_ignore_draft(alert_id)
        with self.connection() as db:
            alert = db.execute(
                "SELECT event_id,rule_id,title FROM threat_alerts WHERE alert_id=?",
                (str(alert_id),),
            ).fetchone()
            if alert is None:
                raise KeyError("Alert not found")
            rule = next((rule for rule in self._alert_rules(db)
                         if rule.id == alert["rule_id"]), None)
            if rule is None and alert["rule_id"].startswith("custom-"):
                raise ValueError(
                    "This alert's custom rule no longer exists; an ignore cannot be added"
                )
            event = Event.model_validate(self.event(UUID(alert["event_id"])))
            entry: dict[str, JsonValue] = {
                "name": ("Ignore " + alert["title"])[:120], "rule_id": alert["rule_id"],
                "enabled": True, "conditions": [],
            }
            if alert["rule_id"] in {"secret-in-context", "secret-in-output"}:
                descriptor = self.event_payload(event.event_id)
                identifiers = descriptor.get("context_identifiers")
                candidates: list[JsonValue] = [
                    item for item in identifiers
                    if isinstance(item, dict) and item.get("reveal_available") is True
                    and item.get("ignore_status") != "ignored"
                ] if isinstance(identifiers, list) else []
                if not candidates:
                    raise ValueError(
                        "Original flagged value is unavailable in this recorder session. "
                        "Add an ignore entry manually using the original value."
                    )
                usable_candidates: list[JsonValue] = []
                for candidate in candidates:
                    assert isinstance(candidate, dict)
                    try:
                        original = self.reveal_secret(
                            event.event_id, UUID(str(candidate["reveal_id"])),
                        )
                    except (ValueError, LookupError):
                        raise ValueError("Original flagged value is no longer available") from None
                    if 3 <= len(original) <= 200 and original.strip():
                        candidate["ignore_text"] = original
                        usable_candidates.append(candidate)
                if not usable_candidates:
                    raise ValueError(
                        "Flagged values must contain 3-200 nonblank characters. "
                        "Add an ignore entry manually."
                    )
                entry["pattern"] = {"text": "", "mode": "literal", "case_sensitive": True}
                return {"entry": entry, "candidates": usable_candidates}
            fields = condition_fields(
                event, self._threat_payload(db, event), _detection_preferences(db),
            )
            if fields is None:
                raise ValueError("Recorded tool arguments are unavailable for this alert")
            selected = list(dict.fromkeys(condition.field for condition in rule.conditions)) \
                if rule and rule.conditions else [
                    "path" if alert["rule_id"] == "sensitive-file-access" and fields["path"]
                    else "command"
                ]
            if any(not fields.get(field) or len(fields[field]) > 200 for field in selected):
                raise ValueError(
                    "Flagged arguments are unavailable or exceed 200 characters. "
                    "Add a narrower ignore entry manually."
                )
            entry["conditions"] = [
                {"field": field, "operator": "contains_all", "values": [fields[field]]}
                for field in selected
            ]
            return {"entry": entry, "candidates": []}

    def scan_threats(self, limit: int = 200) -> bool:
        with self._temporary_policy_lock:
            return self._scan_threats_locked(limit)

    def _scan_threats_locked(self, limit: int) -> bool:
        temporary_backlog = False
        if self._temporary is not None:
            self._sync_temporary_policy()
            temporary_backlog = self._temporary.scan_threats(limit)
        if not self.audit_trails_enabled:
            return temporary_backlog
        with self.connection() as db:
            state = db.execute(
                "SELECT EXISTS(SELECT 1 FROM events WHERE seq>threat_scan.last_seq),"
                "(SELECT value FROM preferences WHERE key='behavior-sequence-scan-version'),"
                "(SELECT value FROM preferences WHERE key='secret-context-scan-version') "
                "FROM threat_scan WHERE id=1"
            ).fetchone()
            if (
                not state[0] and state[1] == BEHAVIOR_SEQUENCE_SCAN_VERSION
                and state[2] == SECRET_CONTEXT_SCAN_VERSION
            ):
                return temporary_backlog
            db.execute("BEGIN IMMEDIATE")
            sequence_version = db.execute(
                "SELECT value FROM preferences WHERE key='behavior-sequence-scan-version'"
            ).fetchone()
            if (sequence_version is None
                    or sequence_version["value"] != BEHAVIOR_SEQUENCE_SCAN_VERSION):
                db.execute(
                    "UPDATE threat_scan SET last_seq=0,checked=0,tool_events=0,"
                    "evaluated=0,unavailable=0"
                )
                db.execute("DELETE FROM tool_definition_state")
                db.execute(
                    "INSERT INTO preferences VALUES ('behavior-sequence-scan-version',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (BEHAVIOR_SEQUENCE_SCAN_VERSION,),
                )
            context_version = db.execute(
                "SELECT value FROM preferences WHERE key='secret-context-scan-version'"
            ).fetchone()
            if context_version is None or context_version["value"] != SECRET_CONTEXT_SCAN_VERSION:
                db.execute(
                    "UPDATE threat_scan SET last_seq=0,checked=0,tool_events=0,"
                    "evaluated=0,unavailable=0"
                )
                db.execute(
                    "INSERT INTO preferences VALUES ('secret-context-scan-version',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (SECRET_CONTEXT_SCAN_VERSION,),
                )
            custom_rules = self._alert_rules(db)
            ignores = self._alert_ignores(db)
            experimental_enabled = _experimental_secret_detection_enabled(db)
            detection_preferences = _detection_preferences(db)
            reset_boundary = _alert_reset_boundary(db)
            cursor = db.execute("SELECT * FROM threat_scan WHERE id=1").fetchone()
            rows = db.execute(
                "SELECT seq,envelope FROM events WHERE seq>? ORDER BY seq LIMIT ?",
                (cursor["last_seq"], limit),
            ).fetchall()
            tool_count = evaluated = unavailable = 0
            new_alerts: Counter[str] = Counter()
            for row in rows:
                event = Event.model_validate_json(row["envelope"])
                target = event
                target_seq = row["seq"]
                if event.kind == "capture.payload":
                    original = db.execute(
                        "SELECT seq,envelope FROM events WHERE event_id=?",
                        (str(event.attributes.get("enriches_event_id", "")),),
                    ).fetchone()
                    if original is not None:
                        target = Event.model_validate_json(original["envelope"])
                        target_seq = original["seq"]
                context_target = target
                if event.kind == "capture.payload" and "context_identifiers" in event.attributes:
                    context_target = target.model_copy(update={"attributes": {
                        **target.attributes,
                        "context_identifiers": event.attributes["context_identifiers"],
                    }})
                redactions: Counter[str] = Counter()
                old_receipts = (
                    event.event_id != context_target.event_id and reset_boundary is not None
                    and target_seq <= reset_boundary[0] < row["seq"] <= reset_boundary[1]
                )
                if not old_receipts:
                    redactions.update(_capture_secret_receipts(
                        context_target, experimental_enabled,
                    ))
                if event.event_id != context_target.event_id:
                    redactions.update(_capture_secret_receipts(event, experimental_enabled))
                findings = []
                matches = []
                payload: JsonValue = None
                if target.kind in {
                    "tool.declared", "tool.started", "tool.reported", "tool.completed"
                }:
                    tool_count += 1
                    try:
                        payload = self.objects.get(event.payload_ref) if event.payload_ref else None
                        if event.attributes.get("local_redaction") == "disabled":
                            payload = sanitize(payload).value
                    except (OSError, ValueError):
                        unavailable += 1
                    else:
                        arguments = tool_arguments(target, payload, detection_preferences)
                        if arguments is None:
                            unavailable += 1
                        else:
                            evaluated += 1
                            findings += detect(target, payload, detection_preferences)
                            findings += detect_custom(
                                target, payload, custom_rules, detection_preferences,
                            )
                            findings += self._new_destination_findings(
                                db, target, payload, detection_preferences,
                            )
                            findings += self._shadow_findings(
                                db, target, payload, detection_preferences, row["seq"],
                            )
                            matches = self._sequence_findings(
                                db, target, payload, recovered=event.kind == "capture.payload",
                            )
                elif target.kind == "model.request":
                    try:
                        request_payload = (
                            self.objects.get(event.payload_ref) if event.payload_ref else None
                        )
                        if request_payload is not None and event.attributes.get(
                            "local_redaction"
                        ) == "disabled":
                            request_payload = sanitize(request_payload).value
                    except (OSError, ValueError):
                        pass
                    else:
                        findings += self._tool_definition_findings(db, target, request_payload)
                findings += detect_context_secrets(
                    context_target, dict(redactions), ignores, payload, experimental_enabled=True,
                )
                matches.extend((target, finding) for finding in findings)
                for matched_target, finding in matches:
                    matched_payload = payload if matched_target.event_id == target.event_id else (
                        self._threat_payload(db, matched_target)
                    )
                    configured = configured_finding(
                        finding, matched_target, matched_payload, custom_rules,
                        detection_preferences,
                    )
                    if configured is None:
                        continue
                    finding = configured
                    if finding.rule_id in ignored_rules(
                        matched_target, matched_payload, ignores, detection_preferences,
                    ):
                        continue
                    version = finding.rule_version
                    alert_id = str(uuid5(matched_target.event_id, f"{finding.rule_id}:{version}"))
                    inserted = db.execute(
                        "INSERT OR IGNORE INTO threat_alerts "
                        "(alert_id,event_id,trail_id,rule_id,rule_version,category,severity,"
                        "confidence,title,explanation,timestamp,source) VALUES "
                        "(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (alert_id, str(matched_target.event_id), str(matched_target.trail_id),
                         finding.rule_id,
                         version, finding.category, finding.severity, finding.confidence,
                         finding.title, finding.explanation, matched_target.timestamp.isoformat(),
                         matched_target.source.type),
                    )
                    if inserted.rowcount:
                        new_alerts[finding.severity] += 1
                    if finding.rule_id in {"secret-in-context", "secret-in-output"}:
                        confidence_guard = (
                            " AND (CASE confidence WHEN 'high' THEN 3 WHEN 'medium' THEN 2 "
                            "ELSE 1 END <= ? OR (severity='high' AND confidence='medium'))"
                        )
                        parameters: list[str | int] = [
                            finding.severity, finding.confidence, finding.explanation, alert_id,
                            {"low": 1, "medium": 2, "high": 3}[finding.confidence],
                        ]
                        db.execute(
                            "UPDATE threat_alerts SET severity=?,confidence=?,explanation=? "
                            "WHERE alert_id=?" + confidence_guard, parameters,
                        )
            if rows:
                db.execute(
                    "UPDATE threat_scan SET last_seq=?,checked=checked+?,"
                    "tool_events=tool_events+?,evaluated=evaluated+?,unavailable=unavailable+? "
                    "WHERE id=1",
                    (rows[-1]["seq"], len(rows), tool_count, evaluated, unavailable),
                )
            high_severity = new_alerts.get(NOTIFY_AT_SEVERITY, 0)
            if (
                self.alert_notifier is not None
                and high_severity
                and detection_preferences.alert_notifications_enabled
            ):
                try:
                    self.alert_notifier(
                        "Sitrails",
                        f"{high_severity} new high-severity "
                        f"{'alert' if high_severity == 1 else 'alerts'}",
                    )
                except Exception:
                    logger.debug("Alert notification delivery failed", exc_info=True)
            return temporary_backlog or len(rows) == limit

    def _new_destination_findings(
        self, db: sqlite3.Connection, event: Event, payload: JsonValue,
        preferences: UserPreferences,
    ) -> list[Finding]:
        origins = list(dict.fromkeys(
            item.origin for item in new_destination_observations(event, payload, preferences)
        ))
        findings = []
        for origin in origins:
            if self._origin_history_status(db, origin, event) == "novel":
                findings.append(new_destination_finding(origin))
        return findings

    def _origin_history_status(
        self, db: sqlite3.Connection, origin: str, event: Event,
    ) -> str:
        scheme, _, destination = origin.partition("://")
        host, _, port = destination.rpartition(":")
        default = "443" if scheme == "https" else "80"
        prefix = f"{scheme}://{host}" if port == default else destination
        stamp = event.timestamp.isoformat()
        identity = str(event.event_id)
        rows = db.execute(
            "SELECT u.url FROM url_observations u "
            "JOIN url_index_events i ON i.event_id=u.event_id "
            "WHERE (i.timestamp<? OR (i.timestamp=? AND i.event_id<>?)) AND u.url LIKE ? "
            "ORDER BY u.url LIMIT ?",
            (stamp, stamp, identity, prefix + "%", NOVELTY_HISTORY_LIMIT + 1),
        ).fetchall()
        if len(rows) > NOVELTY_HISTORY_LIMIT:
            logger.debug(
                "Novelty history for %s exceeded %d rows; abstaining", origin,
                NOVELTY_HISTORY_LIMIT,
            )
            return "truncated"
        if not rows:
            prior = db.execute(
                "SELECT 1 FROM url_index_events "
                "WHERE timestamp<? OR (timestamp=? AND event_id<>?) LIMIT 1",
                (stamp, stamp, identity),
            ).fetchone()
            return "novel" if prior is not None else "empty"
        for row in rows:
            if http_origin(row["url"]) == origin:
                return "seen"
        return "novel"

    def _shadow_findings(
        self, db: sqlite3.Connection, event: Event, payload: JsonValue,
        preferences: UserPreferences, before_seq: int,
    ) -> list[Finding]:
        """Correlate a tool action with evidence in the preceding Trail window.

        Inspect at most MAX_HISTORY preceding events. Matching same-source tool
        output and user messages across the Trail may yield one low-confidence
        finding. Missing or unsupported user evidence abstains.
        """
        arguments = tool_arguments(event, payload, preferences)
        if arguments is None:
            return []
        action_tokens = distinctive_tokens(argument_text(arguments))
        if not action_tokens:
            return []
        history_rows = db.execute(
            "SELECT envelope FROM events WHERE trail_id=? AND seq<? "
            "ORDER BY seq DESC LIMIT ?",
            (str(event.trail_id), before_seq, MAX_HISTORY),
        ).fetchall()
        shared: set[str] = set()
        matched: Event | None = None
        user_events: list[Event] = []
        for row in history_rows:
            candidate = Event.model_validate_json(row["envelope"])
            if candidate.kind == "user.message":
                user_events.append(candidate)
            if (
                candidate.kind != "tool.completed"
                or candidate.source.type != event.source.type
                or candidate.source.instance != event.source.instance
                or not timedelta(0) < event.timestamp - candidate.timestamp <= WINDOW
            ):
                continue
            candidate_payload = self._threat_payload(db, candidate)
            if candidate_payload is None:
                continue
            overlap = action_tokens & distinctive_tokens(tool_output_text(candidate_payload))
            if not overlap:
                continue
            if matched is None or (
                candidate.timestamp, str(candidate.event_id)
            ) > (matched.timestamp, str(matched.event_id)):
                matched = candidate
                shared = set(overlap)
        if not shared or matched is None:
            return []
        if len(user_events) > SHADOW_USER_MESSAGE_LIMIT:
            logger.debug(
                "Shadow user-message history for %s exceeded %d rows; abstaining",
                event.trail_id, SHADOW_USER_MESSAGE_LIMIT,
            )
            return []
        reviewed: set[str] = set()
        for user_event in user_events:
            user_payload = self._threat_payload(db, user_event)
            if user_payload is None:
                return []
            user_text = complete_payload_text(user_payload)
            if user_text is None:
                logger.debug(
                    "Shadow user-message text for %s exceeded scan bounds; abstaining",
                    event.trail_id,
                )
                return []
            user_tokens, complete_tokens = distinctive_token_scan(user_text)
            if not complete_tokens:
                logger.debug(
                    "Shadow user-message tokens for %s exceeded scan bounds; abstaining",
                    event.trail_id,
                )
                return []
            reviewed |= user_tokens
        shadow = sorted(shared - reviewed)
        if not shadow:
            return []
        return [unreviewed_shadow_finding(
            str(matched.event_id), matched.timestamp.isoformat(), len(shadow),
        )]

    def _tool_definition_findings(
        self, db: sqlite3.Connection, event: Event, payload: JsonValue,
    ) -> list[Finding]:
        """Compare recorded tool definitions per Trail and source against stored state.

        The first observed definition establishes a baseline; each later difference
        yields one finding and re-baselines to the new definition. Payloads without
        a usable tools array abstain.
        """
        entries = tool_definition_entries(payload)
        if entries is None:
            return []
        findings: list[Finding] = []
        seen: set[str] = set()
        identity = (str(event.trail_id), event.source.type, event.source.instance)
        stamp = event.timestamp.isoformat()
        event_id = str(event.event_id)
        source = f"{event.source.type}/{event.source.instance}"
        for name, canonical in entries:
            if name in seen:
                continue
            seen.add(name)
            digest = definition_hash(canonical)
            row = db.execute(
                "SELECT definition_hash, first_event_id, first_seen "
                "FROM tool_definition_state WHERE trail_id=? AND source_type=? "
                "AND source_instance=? AND tool_name=?",
                (*identity, name),
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO tool_definition_state "
                    "(trail_id, source_type, source_instance, tool_name, definition_hash, "
                    "first_event_id, first_seen, last_event_id, last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (*identity, name, digest, event_id, stamp, event_id, stamp),
                )
            elif row["definition_hash"] == digest:
                db.execute(
                    "UPDATE tool_definition_state SET last_event_id=?, last_seen=? "
                    "WHERE trail_id=? AND source_type=? AND source_instance=? AND tool_name=?",
                    (event_id, stamp, *identity, name),
                )
            else:
                findings.append(tool_definition_drift_finding(
                    name, source, str(row["first_event_id"]), str(row["first_seen"]),
                    str(row["definition_hash"]), digest,
                ))
                db.execute(
                    "UPDATE tool_definition_state SET definition_hash=?, first_event_id=?, "
                    "first_seen=?, last_event_id=?, last_seen=? WHERE trail_id=? "
                    "AND source_type=? AND source_instance=? AND tool_name=?",
                    (digest, event_id, stamp, event_id, stamp, *identity, name),
                )
        return findings

    def _threat_payload(self, db: sqlite3.Connection, event: Event) -> JsonValue:
        reference = event.payload_ref
        unredacted = event.attributes.get("local_redaction") == "disabled"
        if reference is None:
            recovered = db.execute(
                "SELECT envelope FROM events WHERE kind='capture.payload' AND "
                "json_extract(envelope,'$.attributes.enriches_event_id')=? "
                "ORDER BY seq DESC LIMIT 1", (str(event.event_id),),
            ).fetchone()
            if recovered is not None:
                recovered_event = Event.model_validate_json(recovered["envelope"])
                reference = recovered_event.payload_ref
                unredacted = recovered_event.attributes.get("local_redaction") == "disabled"
        try:
            payload = self.objects.get(reference) if reference else None
            return sanitize(payload).value if unredacted else payload
        except (OSError, ValueError):
            return None

    def _sequence_findings(
        self, db: sqlite3.Connection, event: Event, payload: JsonValue, *, recovered: bool,
    ) -> list[tuple[Event, Finding]]:
        detection_preferences = _detection_preferences(db)
        secret_egress = sequence_secret_to_egress(event, payload, detection_preferences)
        candidates = [(event, payload)] if (
            sequence_script_path(event, payload) or sequence_upload_path(event, payload)
            or sequence_persistence_source(event, payload) or secret_egress
        ) else []
        scoped = (
            "SELECT envelope FROM events WHERE trail_id=? "
            "AND kind IN ('tool.declared','tool.started','tool.reported','tool.completed') "
            "AND json_extract(envelope,'$.source.type')=? "
            "AND json_extract(envelope,'$.source.instance')=? "
        )
        broad = (
            "SELECT envelope FROM events WHERE trail_id=? "
            "AND json_extract(envelope,'$.source.type')=? "
            "AND json_extract(envelope,'$.source.instance')=? "
        )
        identity = (str(event.trail_id), event.source.type, event.source.instance)
        if recovered and (
            sequence_download_path(event, payload) or sequence_copy_path(event, payload)
        ):
            following = db.execute(
                scoped + "AND timestamp>? AND timestamp<=? ORDER BY timestamp,seq LIMIT ?",
                (*identity, event.timestamp.isoformat(),
                 (event.timestamp + WINDOW).isoformat(), MAX_HISTORY),
            ).fetchall()
            for row in following:
                candidate = Event.model_validate_json(row["envelope"])
                candidate_payload = self._threat_payload(db, candidate)
                if (sequence_script_path(candidate, candidate_payload)
                    or sequence_upload_path(candidate, candidate_payload)
                    or sequence_persistence_source(candidate, candidate_payload)):
                    candidates.append((candidate, candidate_payload))
        matches: list[tuple[Event, Finding]] = []
        for candidate, candidate_payload in candidates:
            history_scope = (
                broad if sequence_secret_to_egress(candidate, candidate_payload,
                                                   detection_preferences) else scoped
            )
            previous = db.execute(
                history_scope + "AND timestamp>=? AND timestamp<? "
                "ORDER BY timestamp DESC,seq DESC LIMIT ?",
                (*identity, (candidate.timestamp - WINDOW).isoformat(),
                 candidate.timestamp.isoformat(), MAX_HISTORY),
            ).fetchall()
            history = []
            for row in reversed(previous):
                antecedent = Event.model_validate_json(row["envelope"])
                history.append((antecedent, self._threat_payload(db, antecedent)))
            matches.extend((candidate, finding) for finding in detect_sequences(
                candidate, candidate_payload, history, detection_preferences,
            ))
        return matches

    def threat_alerts(self, options: AlertQuery) -> dict[str, JsonValue]:
        with self._temporary_policy_lock:
            return self._threat_alerts_locked(options)

    def _threat_alerts_locked(self, options: AlertQuery) -> dict[str, JsonValue]:
        if self._temporary is None:
            return self._stored_threat_alerts(options)
        stored = self._stored_threat_alerts(options, combined=True)
        temporary = self._temporary._stored_threat_alerts(
            options.model_copy(update={"limit": 1, "offset": 0, "include_sources": False}),
        )
        stored_coverage = stored["coverage"]
        temporary_coverage = temporary["coverage"]
        assert isinstance(stored_coverage, dict) and isinstance(temporary_coverage, dict)
        for field in ("checked", "tool_events", "evaluated", "unavailable"):
            stored_coverage[field] = (
                int(str(stored_coverage[field])) + int(str(temporary_coverage[field]))
            )
        saved_pending = int(str(stored_coverage["pending"]))
        stored_coverage["pending"] = (
            (saved_pending if self.audit_trails_enabled else 0)
            + int(str(temporary_coverage["pending"]))
        )
        stored_coverage["saved_pending_paused"] = 0 if self.audit_trails_enabled else saved_pending
        return stored

    def _stored_threat_alerts(
        self, options: AlertQuery, *, combined: bool = False,
    ) -> dict[str, JsonValue]:
        lower, upper = time_window(options.after, options.before)
        conditions = []
        values: list[str | int] = []
        for field in ("severity", "category", "status", "source"):
            value = getattr(options, field)
            if value:
                conditions.append(f"{field}=?")
                values.append(value)
        if options.min_confidence:
            conditions.append(
                "CASE confidence WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END >= ?"
            )
            values.append({"low": 1, "medium": 2, "high": 3}[options.min_confidence])
        for operator, bound in ((">=", lower), ("<", upper)):
            if bound is not None:
                conditions.append(f"timestamp{operator}?")
                values.append(bound)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        with (self.review_connection() if combined else self.connection()) as db:
            db.execute("BEGIN")
            experimental_enabled = _experimental_secret_detection_enabled(db)
            visibility = ""
            if not experimental_enabled:
                db.create_function(
                    "secret_receipt_class", 1, lru_cache(maxsize=256)(_secret_receipt_class),
                    deterministic=True,
                )
                # Removing TEXT affinity lets SQLite search the enrichment expression index.
                enrichment = (
                    "SELECT 1 FROM events e "
                    + ("" if combined else "INDEXED BY events_enrichment ")
                    +
                    "WHERE e.kind='capture.payload' "
                    "AND json_extract(e.envelope,'$.attributes.enriches_event_id')=+a.event_id "
                    "AND e.trail_id=a.trail_id AND "
                    "secret_receipt_class(json_extract(e.envelope,'$.redactions'))={}"
                )
                visibility = (
                    "(CASE WHEN a.rule_id NOT IN ('secret-in-context','secret-in-output') THEN 1 "
                    "ELSE CASE (CASE WHEN o.event_id IS NULL THEN 0 ELSE "
                    "secret_receipt_class(json_extract(o.envelope,'$.redactions')) END) "
                    f"WHEN 2 THEN 1 WHEN 1 THEN EXISTS({enrichment.format(2)}) "
                    f"ELSE EXISTS({enrichment.format(2)}) "
                    f"OR NOT EXISTS({enrichment.format(1)}) END END)"
                )
            query = (
                "WITH alerts AS (SELECT a.alert_id,a.event_id,a.trail_id,a.rule_id,a.rule_version,"
                "a.category,a.severity,a.confidence,a.title,a.explanation,a.timestamp,a.source,"
                "CASE WHEN EXISTS(SELECT 1 FROM threat_suppressions s WHERE "
                "s.trail_id=a.trail_id AND s.rule_id=a.rule_id) THEN 'suppressed' "
                "ELSE a.status END status FROM threat_alerts a) "
            )
            filtered = "(SELECT * FROM alerts" + where + (" LIMIT -1" if visibility else "") + ") a"
            original_join = " LEFT JOIN events o ON o.event_id=a.event_id" if visibility else ""
            visible_where = " WHERE " + visibility if visibility else ""
            total = db.execute(
                query + "SELECT count(*) FROM " + filtered + original_join + visible_where, values,
            ).fetchone()[0]
            rows = db.execute(
                query + "SELECT a.* FROM " + filtered + original_join + visible_where
                + " ORDER BY a.timestamp DESC,a.alert_id LIMIT ? OFFSET ?",
                [*values, options.limit, options.offset],
            ).fetchall()
            coverage = dict(db.execute("SELECT * FROM main.threat_scan WHERE id=1").fetchone())
            coverage.pop("id")
            coverage["pending"] = db.execute(
                "SELECT count(*) FROM main.events WHERE seq>?", (coverage["last_seq"],)
            ).fetchone()[0]
            sources: list[str] = []
            if options.include_sources and visibility:
                # Materialize source candidates so SQLite can index the global facet probes.
                sources_query = (
                    "WITH source_alerts AS (SELECT source,event_id,trail_id,rule_id,severity "
                    "FROM threat_alerts LIMIT -1 OFFSET 0) "
                    "SELECT source FROM (SELECT DISTINCT source FROM source_alerts "
                    "LIMIT -1 OFFSET 0) s "
                    "WHERE EXISTS (SELECT 1 FROM source_alerts a " + original_join + " "
                    "WHERE a.source=s.source AND a.severity='high' AND " + visibility + ") "
                    "OR EXISTS (SELECT 1 FROM source_alerts a " + original_join + " "
                    "WHERE a.source=s.source AND a.severity!='high' AND "
                    + visibility + ") ORDER BY source LIMIT 200"
                )
            elif options.include_sources:
                sources_query = (
                    "SELECT DISTINCT source FROM threat_alerts ORDER BY source LIMIT 200"
                )
            if options.include_sources:
                sources = [row[0] for row in db.execute(sources_query)]
        items: list[JsonValue] = [dict(row) for row in rows]
        return {
            "items": items, "total": total, "coverage": coverage, "sources": sources,
            "redaction_enabled": self.redaction_enabled,
            "rule_version": RULE_VERSION,
            "notice": "Recorded evidence only; no blocking or independent filesystem/network "
            "observation. Secret findings use recognized-format redaction counts, "
            "not secret values. Tool observation counts do not measure secret coverage. "
            "No alerts does not establish safety. Missing context/redaction counts or redacted, "
            "missing, unsupported or oversized arguments can hide activity. "
            "Saved-file sequences require retained evidence from the same Trail and source "
            "within ten minutes, limited to 64 preceding tool observations. Prior threat-only "
            "recording and temporary Trail eviction can discard prerequisites; recovered downloads "
            "recheck at most 64 "
            "following tool observations. "
            "Counts include enrichment observations.",
        }

    def review_alert(self, alert_id: UUID, action: str) -> None:
        with self._temporary_policy_lock:
            if self._temporary is not None:
                with self.connection() as db:
                    saved = db.execute(
                        "SELECT 1 FROM threat_alerts WHERE alert_id=?", (str(alert_id),)
                    ).fetchone()
                if saved is None:
                    self._temporary.review_alert(alert_id, action)
                    return
        with self.connection() as db:
            row = db.execute(
                "SELECT trail_id,rule_id FROM threat_alerts WHERE alert_id=?", (str(alert_id),)
            ).fetchone()
            if row is None:
                raise KeyError("Alert not found")
            if action == "suppress":
                db.execute("INSERT OR IGNORE INTO threat_suppressions VALUES (?,?)", tuple(row))
            elif action == "unsuppress":
                db.execute(
                    "DELETE FROM threat_suppressions WHERE trail_id=? AND rule_id=?", tuple(row)
                )
            elif action in {"open", "acknowledged", "resolved"}:
                db.execute(
                    "UPDATE threat_alerts SET status=? WHERE alert_id=?", (action, str(alert_id))
                )
            else:
                raise ValueError("Unknown alert action")

    def reset_threat_alerts(self) -> dict[str, int]:
        if self._lock is not None:
            raise OSError("Stop the recorder before resetting alerts")
        self.acquire()
        try:
            return self._reset_threat_alerts_locked()
        finally:
            self.release()

    @classmethod
    def reset_threat_alerts_offline(cls, home: Path) -> dict[str, int]:
        if home.resolve() in {Path(home.resolve().anchor), Path.home().resolve()}:
            raise ValueError("Recorder storage requires a dedicated directory")
        if home.is_symlink():
            raise OSError("Symlinked data directories are not permitted")
        database = home / "sitrails.db"
        if database.is_symlink():
            raise OSError("Symlinked storage files are not permitted")
        if not database.is_file():
            raise ValueError("No recorder database found; no alerts were reset")
        handle = _acquire_recorder_lock(home)
        try:
            if database.is_symlink():
                raise OSError("Symlinked storage files are not permitted")
            for suffix in ("-wal", "-shm"):
                if Path(str(database) + suffix).is_symlink():
                    raise OSError("Symlinked SQLite sidecars are not permitted")
            fd = os.open(database, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
            try:
                opened = os.fstat(fd)
                if not stat.S_ISREG(opened.st_mode):
                    raise OSError("Recorder database is not a regular file")
                db = sqlite3.connect(database.absolute().as_uri() + "?mode=rw", uri=True, timeout=5)
                db.row_factory = sqlite3.Row
                try:
                    current = database.stat(follow_symlinks=False)
                    if not stat.S_ISREG(current.st_mode) or not os.path.samestat(opened, current):
                        raise OSError("Recorder database changed while opening")
                    db.execute("PRAGMA foreign_keys=ON")
                    db.execute("PRAGMA busy_timeout=5000")
                    with db:
                        return cls._reset_threat_alerts_in_connection(db)
                finally:
                    db.close()
            finally:
                os.close(fd)
        finally:
            handle.close()

    def _reset_threat_alerts_locked(self) -> dict[str, int]:
        with self.connection() as db:
            return self._reset_threat_alerts_in_connection(db)

    @staticmethod
    def _reset_threat_alerts_in_connection(db: sqlite3.Connection) -> dict[str, int]:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
            raise ValueError("Recorder schema is unsupported or requires migration")
        required = {
            "events": {"seq"}, "threat_alerts": {"alert_id"},
            "threat_suppressions": {"trail_id", "rule_id"},
            "threat_scan": {"id", "last_seq"}, "preferences": {"key", "value"},
            "source_cursors": {"source", "checkpoint"},
        }
        for table, columns in required.items():
            available = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
            if not columns.issubset(available):
                raise ValueError("Recorder schema is incomplete or requires migration")
        scan = db.execute("SELECT last_seq FROM threat_scan WHERE id=1").fetchone()
        if scan is None:
            raise ValueError("Recorder schema has no threat scan state")
        version = db.execute(
            "SELECT value FROM preferences WHERE key='secret-context-scan-version'"
        ).fetchone()
        if scan["last_seq"] and (
            version is None or version["value"] != SECRET_CONTEXT_SCAN_VERSION
        ):
            raise ValueError("Complete the threat scan upgrade before resetting alerts")
        last_event = db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()[0]
        alerts = db.execute("DELETE FROM threat_alerts").rowcount
        suppressions = db.execute("DELETE FROM threat_suppressions").rowcount
        if 0 < scan["last_seq"] < last_event:
            db.execute(
                "INSERT INTO source_cursors VALUES (?,?) "
                "ON CONFLICT(source) DO UPDATE SET checkpoint=excluded.checkpoint",
                (ALERT_RESET_BOUNDARY, canonical({
                    "last_seq": scan["last_seq"], "pending_seq": last_event,
                }).decode()),
            )
        else:
            db.execute("DELETE FROM source_cursors WHERE source=?", (ALERT_RESET_BOUNDARY,))
        return {"alerts": alerts, "suppressions": suppressions}

    def receipt_baseline(self, key: str) -> str | None:
        with self.connection() as db:
            row = db.execute(
                "SELECT numeric_digest FROM receipt_baselines WHERE receipt_key=?", (key,)
            ).fetchone()
        return row[0] if row is not None else None

    def baseline_receipt(self, key: str, digest: str) -> None:
        with self.connection() as db:
            db.execute("INSERT OR IGNORE INTO receipt_baselines VALUES (?,?)", (key, digest))

    def recover(self) -> None:
        with self.connection() as db:
            active = db.execute("SELECT trail_id FROM trails WHERE active_count>0").fetchall()
            for row in active:
                event = Event(
                    trail_id=UUID(row["trail_id"]),
                    source=Source(type="recorder", name="Sitrails", instance="local"),
                    actor=Actor(type="system", name="Sitrails"),
                    kind="capture.interrupted",
                    subject="Recorder restarted with unfinished requests",
                    status="error",
                )
                clean = self._prepare(event, None)
                self._insert(db, clean)
            db.execute(
                "UPDATE trails SET active_count=0,status='error',error_count=error_count+1,"
                "ended_at=?,last_activity=? WHERE active_count>0",
                (now().isoformat(), now().isoformat()),
            )

    def _sanitize_event(
        self, event: Event, payload: JsonValue, *, retain_secrets: bool = False,
        local: bool = False,
    ) -> tuple[Event, JsonValue]:
        preserve_reasoning = (
            event.source.type == "copilot_session"
            and event.kind in {"assistant.message", "assistant.reasoning"}
            and event.attributes.get("reasoning_visibility") == "provider_reported_user_visible"
        ) or (
            event.source.type == "copilot_otel"
            and event.kind == "assistant.reasoning"
            and event.attributes.get("reasoning_visibility") == "provider_reported_opt_in"
        ) or (
            event.source.type == "pi_live"
            and event.kind == "assistant.reasoning"
            and event.attributes.get("reasoning_visibility") == "provider_reported_pi_opt_in"
        )
        target = self._evidence_target(event)
        rule_id = "secret-in-output" if target.kind in {
            "model.response", "assistant.message", "eva.turn.assistant", "tool.completed",
        } or is_pi_reported_reasoning(target) or is_pi_reported_error(target) or (
            is_pi_tool_progress(target)
        ) else "secret-in-context"
        with self.connection() as db:
            patterns = [entry.pattern for entry in self._alert_ignores(db)
                        if entry.applies_to(rule_id) and entry.pattern is not None]
        envelope = sanitize(
            event.model_dump(mode="json", exclude={"redactions"}),
            omit_reasoning=not preserve_reasoning,
            ignore_patterns=patterns,
        )
        clean = Event.model_validate(envelope.value)
        counts = Counter({
            str(sanitize(key).value): count for key, count in event.redactions.items()
        })
        counts.update(envelope.counts)
        body_value: JsonValue = None
        if payload is not None:
            body = sanitize(
                payload, omit_reasoning=not preserve_reasoning,
                identify=clean.kind in {
                    "model.request", "user.message", "eva.turn.user", "capture.payload",
                    "model.response", "assistant.message", "eva.turn.assistant", "tool.completed",
                    "session.context",
                } or is_pi_reported_reasoning(clean) or is_pi_reported_error(clean)
                or is_pi_tool_progress(clean),
                on_secret=self._remember_secret if retain_secrets else None,
                ignore_patterns=patterns,
                include_originals=local and not self.redaction_enabled,
            )
            counts.update(body.counts)
            body_value = body.value
            if body.identifiers:
                attributes = dict(clean.attributes)
                attributes["context_identifiers"] = [dict(item) for item in body.identifiers]
                clean = clean.model_copy(update={"attributes": attributes})
        if local and not self.redaction_enabled:
            retained = Event.model_validate(retain_unredacted(
                event.model_dump(mode="json"), omit_reasoning=not preserve_reasoning,
            ))
            attributes = dict(retained.attributes)
            if "context_identifiers" in clean.attributes:
                attributes["context_identifiers"] = clean.attributes["context_identifiers"]
            attributes["local_redaction"] = "disabled"
            clean = retained.model_copy(update={"attributes": attributes})
            body_value = retain_unredacted(payload, omit_reasoning=not preserve_reasoning)
        clean = clean.model_copy(update={"payload_ref": None, "redactions": dict(counts)})
        return clean, body_value

    def _prepare(
        self, event: Event, payload: JsonValue, *, capture_time_retention: bool = False,
    ) -> Event:
        clean, body = self._sanitize_event(event, payload, retain_secrets=True, local=True)
        if clean.kind in {
            "model.request", "user.message", "eva.turn.user", "capture.payload",
            "model.response", "assistant.message", "eva.turn.assistant", "tool.completed",
            "session.context",
        } or is_pi_reported_reasoning(clean) or is_pi_reported_error(clean) or (
            is_pi_tool_progress(clean)
        ):
            with self.connection() as db:
                experimental_enabled = _experimental_secret_detection_enabled(db)
            clean = clean.model_copy(update={"attributes": {
                **clean.attributes, EXPERIMENTAL_CAPTURE_ATTRIBUTE: experimental_enabled,
            }})
        if payload is not None and (
            not self.audit_trails_enabled
            or not capture_time_retention and self.audit_resume_after is not None
            and event.timestamp < self.audit_resume_after
        ):
            target = self._evidence_target(clean)
            with self.connection() as db:
                detection_preferences = _detection_preferences(db)
            arguments = tool_arguments(target, body, detection_preferences)
            body = {"arguments": {
                key: value for key, value in arguments.items()
                if key in {
                    "command", "cmd", "filePath", "file_path", "path", "url", "method", "body",
                }
            }} if arguments is not None else {
                "capture": "threat_only", "redactions": dict(clean.redactions),
                "notice": "Routine context is not retained; see the masked secret identifiers.",
            }
        reference = self.objects.put(body) if payload is not None else None
        return clean.model_copy(update={"payload_ref": reference})

    def _evidence_target(self, event: Event) -> Event:
        if event.kind != "capture.payload":
            return event
        try:
            identity = UUID(str(event.attributes.get("enriches_event_id", "")))
            try:
                target = Event.model_validate(self.event(identity))
            except LookupError:
                target = self._recent_inputs.get(identity, event)
            return target if target.trail_id == event.trail_id else event
        except ValueError:
            return event

    def _should_record(self, event: Event, payload: JsonValue) -> bool:
        if self.audit_trails_enabled and (
            self.audit_resume_after is None or event.timestamp >= self.audit_resume_after
        ):
            return True
        clean, body = self._sanitize_event(event, payload)
        target = self._evidence_target(clean)
        with self.connection() as db:
            ignores = self._alert_ignores(db)
            rules = self._alert_rules(db)
            experimental_enabled = _experimental_secret_detection_enabled(db)
            detection_preferences = _detection_preferences(db)
            excluded = ignored_rules(target, body, ignores, detection_preferences)
            findings = (
                detect_context_secrets(
                    target, clean.redactions, ignores, body,
                    experimental_enabled=experimental_enabled,
                )
                + detect(target, body, detection_preferences)
                + detect_custom(target, body, rules, detection_preferences)
                + self._new_destination_findings(db, target, body, detection_preferences)
            )
        if any(finding.rule_id not in excluded
               and configured_finding(
                   finding, target, body, rules, detection_preferences,
               ) is not None
               for finding in findings):
            return True
        if clean.kind in {
            "model.request", "user.message", "eva.turn.user", "tool.declared",
            "tool.started", "tool.reported", "tool.completed", "model.response",
            "assistant.message", "eva.turn.assistant", "session.context",
        } or is_pi_reported_reasoning(clean) or is_pi_reported_error(clean):
            self._recent_inputs[clean.event_id] = clean.model_copy(update={
                "redactions": {}, "attributes": {
                    key: value for key, value in clean.attributes.items()
                    if key in {"tool", "agent", "model"}
                },
            })
            self._recent_inputs.move_to_end(clean.event_id)
            if len(self._recent_inputs) > 1024:
                self._recent_inputs.popitem(last=False)
        return False

    def _insert(self, db: sqlite3.Connection, event: Event) -> None:
        document = event.model_dump_json()
        search = document
        payload: JsonValue = None
        if event.payload_ref:
            payload = self.objects.get(event.payload_ref)
            search += canonical(payload).decode()[:65536]
        db.execute(
            "INSERT INTO events(event_id,trail_id,timestamp,kind,status,envelope,search_text) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                str(event.event_id),
                str(event.trail_id),
                event.timestamp.isoformat(),
                event.kind,
                event.status,
                document,
                search,
            ),
        )
        try:
            urls = recorded_urls(event.model_dump(mode="json"))
            if event.payload_ref:
                urls.update(recorded_urls(payload))
            if len(urls) > MAX_URLS:
                raise UrlIndexLimit("URL index exceeds the per-event candidate limit")
        except UrlIndexLimit as exc:
            logger.warning("URL indexing incomplete for an event: %s", exc)
            db.execute(
                "INSERT INTO url_index_events VALUES (?,?,?,1)",
                (str(event.event_id), event.timestamp.isoformat(), event.source.type),
            )
        else:
            db.execute(
                "INSERT INTO url_index_events VALUES (?,?,?,0)",
                (str(event.event_id), event.timestamp.isoformat(), event.source.type),
            )
            db.executemany(
                "INSERT INTO url_observations(event_id,url) VALUES (?,?)",
                [(str(event.event_id), url) for url in urls],
            )
        self._update_title(db, event, payload)

    def _trail(self, db: sqlite3.Connection, event: Event) -> None:
        db.execute(
            "INSERT OR IGNORE INTO trails(trail_id,started_at,last_activity,status,model,agent) "
            "VALUES (?,?,?,'ok',?,?)",
            (
                str(event.trail_id),
                event.timestamp.isoformat(),
                event.timestamp.isoformat(),
                str(event.attributes.get("model", "unknown")),
                str(event.attributes.get("agent", "Unidentified client")),
            ),
        )

    def _relationships(self, db: sqlite3.Connection, relations: list[Relationship]) -> None:
        for relationship in relations:
            if (not self.audit_trails_enabled or self.audit_resume_after is not None) and any(
                db.execute("SELECT 1 FROM events WHERE event_id=?", (str(identity),)).fetchone()
                is None for identity in (relationship.source_event_id, relationship.target_event_id)
            ):
                continue
            document = relationship.model_dump(mode="json")
            clean = Relationship.model_validate(
                sanitize(document).value if self.redaction_enabled else retain_unredacted(document)
            )
            db.execute(
                "INSERT INTO relationships VALUES (?,?,?,?)",
                (
                    str(clean.relationship_id),
                    str(clean.source_event_id),
                    str(clean.target_event_id),
                    clean.model_dump_json(),
                ),
            )

    def append(
        self,
        event: Event,
        payload: JsonValue = None,
        relations: list[Relationship] | None = None,
    ) -> Event:
        if not self.audit_trails_enabled:
            with self._temporary_policy_lock:
                temporary = self._temporary_for_capture()
                self._sync_temporary_policy()
                return temporary.append(event, payload, relations)
        if not self._should_record(event, payload):
            return self._sanitize_event(event, payload)[0]
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            clean = self._prepare(event, payload)
            self._trail(db, clean)
            if clean.kind == "capture.payload":
                target = self._evidence_target(clean)
                if target.event_id != clean.event_id and not db.execute(
                    "SELECT 1 FROM events WHERE event_id=?", (str(target.event_id),)
                ).fetchone():
                    self._insert(db, target)
            self._insert(db, clean)
            self._relationships(db, relations or [])
            db.execute(
                "UPDATE trails SET last_activity=? WHERE trail_id=?",
                (clean.timestamp.isoformat(), str(clean.trail_id)),
            )
        return clean

    def forwarding_batch(self, after: int, limit: int = 100) -> list[tuple[int, Event]]:
        if after < 0 or not 1 <= limit <= 100:
            raise ValueError("Invalid forwarding batch bounds")
        with self.connection() as db:
            rows = db.execute(
                "SELECT seq,envelope FROM events WHERE seq>? ORDER BY seq LIMIT ?",
                (after, limit),
            ).fetchall()
        return [(row["seq"], Event.model_validate_json(row["envelope"])) for row in rows]

    def source_checkpoint(
        self, source: str, *, db: sqlite3.Connection | None = None,
    ) -> dict[str, JsonValue] | None:
        if db is None:
            with self.connection() as connection:
                return self.source_checkpoint(source, db=connection)
        row = db.execute(
            "SELECT checkpoint FROM source_cursors WHERE source=?", (source,)
        ).fetchone()
        if row is None:
            return None
        value = parse_json(row[0])
        if not isinstance(value, dict):
            raise ValueError("Invalid source checkpoint")
        return value

    @staticmethod
    def _checkpoint(
        db: sqlite3.Connection, checkpoint: tuple[str, dict[str, JsonValue]]
    ) -> None:
        source, value = checkpoint
        db.execute(
            "INSERT INTO source_cursors VALUES (?,?) ON CONFLICT(source) "
            "DO UPDATE SET checkpoint=excluded.checkpoint",
            (source, canonical(value).decode()),
        )

    @staticmethod
    def _sdk_links(
        db: sqlite3.Connection, trail: UUID, links: dict[str, UUID | None],
        generation: str | None,
    ) -> None:
        if not db.execute("SELECT 1 FROM trails WHERE trail_id=?", (str(trail),)).fetchone():
            return
        for original_id, event_id in links.items():
            db.execute(
                "INSERT INTO sdk_records VALUES (?,?,?,?) "
                "ON CONFLICT(trail_id,record_id) DO UPDATE SET generation=excluded.generation",
                (
                    str(trail), str(uuid5(trail, original_id)),
                    str(event_id) if event_id else None, generation,
                ),
            )

    def sdk_seen(self, trail: UUID, original_id: str, generation: UUID) -> bool:
        if self._temporary is not None and self._temporary.sdk_seen(trail, original_id, generation):
            return True
        with self.connection() as db:
            return db.execute(
                "SELECT 1 FROM sdk_records WHERE trail_id=? AND record_id=? AND generation=?",
                (str(trail), str(uuid5(trail, original_id)), str(generation)),
            ).fetchone() is not None

    def sdk_event(self, trail: UUID, original_id: str) -> Event | None:
        if self._temporary is not None:
            event = self._temporary.sdk_event(trail, original_id)
            if event is not None:
                return event
        with self.connection() as db:
            row = db.execute(
                "SELECT e.envelope FROM sdk_records r JOIN events e ON e.event_id=r.event_id "
                "WHERE r.trail_id=? AND r.record_id=?",
                (str(trail), str(uuid5(trail, original_id))),
            ).fetchone()
            if row is None:
                row = db.execute(
                    "SELECT envelope FROM events WHERE event_id=?",
                    (str(uuid5(trail, f"sdk:{original_id}")),),
                ).fetchone()
        return Event.model_validate_json(row[0]) if row is not None else None

    def sdk_tool(self, trail: UUID, call: str) -> Event | None:
        if self._temporary is not None:
            event = self._temporary.sdk_tool(trail, call)
            if event is not None:
                return event
        with self.connection() as db:
            row = db.execute(
                "SELECT envelope FROM events WHERE trail_id=? "
                "AND json_extract(envelope,'$.attributes.tool_call_id')=? "
                "AND kind IN ('tool.started','assistant.reasoning') ORDER BY seq DESC LIMIT 1",
                (str(trail), call),
            ).fetchone()
        return Event.model_validate_json(row[0]) if row is not None else None

    def sdk_live_batch(
        self, batch: TrailImport, turns: set[str], request: str | None, max_bytes: int
    ) -> TrailImport:
        with self.connection() as db:
            rows = db.execute(
                "SELECT seq,envelope FROM events WHERE trail_id=? ORDER BY seq DESC LIMIT 256",
                (str(batch.trail_id),),
            ).fetchall()
            context = []
            if turns:
                context = db.execute(
                    "SELECT seq,envelope FROM events WHERE trail_id=? "
                    "AND kind='assistant.turn_start' "
                    "AND json_extract(envelope,'$.attributes.turn_id') IN ("
                    + ",".join("?" for _ in turns) + ") ORDER BY seq DESC LIMIT 128",
                    (str(batch.trail_id), *turns),
                ).fetchall()
            request_ids = {request} if request else set()
            for row in context:
                original = Event.model_validate_json(row["envelope"])
                key = original.attributes.get("sdk_request_id")
                if isinstance(key, str):
                    request_ids.add(key)
            for key in request_ids:
                request_event = self.sdk_event(batch.trail_id, key)
                if request_event is not None:
                    context.extend(db.execute(
                        "SELECT seq,envelope FROM events WHERE event_id=?",
                        (str(request_event.event_id),),
                    ).fetchall())
        combined = {row["seq"]: row for row in [*rows, *context]}
        events: list[tuple[Event, JsonValue]] = []
        size = 0
        truncated = bool(rows and context and min(row["seq"] for row in context) < rows[-1]["seq"])
        for seq in sorted(combined):
            event = Event.model_validate_json(combined[seq]["envelope"])
            ref = event.payload_ref
            if ref is None:
                with self.connection() as db:
                    enrichment = db.execute(
                        "SELECT json_extract(envelope,'$.payload_ref') FROM events "
                        "WHERE kind='capture.payload' "
                        "AND json_extract(envelope,'$.attributes.enriches_event_id')=? "
                        "ORDER BY seq DESC LIMIT 1", (str(event.event_id),),
                    ).fetchone()
                if enrichment is not None:
                    ref = enrichment[0]
            payload: JsonValue = None
            if ref:
                if self.objects.size(ref) > max_bytes - size:
                    truncated = True
                else:
                    payload = self.objects.get(ref)
            count = len(canonical(payload))
            if size + count > max_bytes:
                payload = None
                truncated = True
            else:
                size += count
            events.append((event, payload))
        return TrailImport(
            batch.trail_id, events, [], batch.status, batch.request_count, batch.model,
            batch.started_at, batch.last_activity, truncated=truncated,
        )

    def import_session(
        self,
        batch: TrailImport,
        *,
        checkpoint: tuple[str, dict[str, JsonValue]] | None = None,
        sdk_links: dict[str, UUID | None] | None = None,
        incremental: bool = False,
        session_counts: tuple[int, int] | None = None,
        capture_time_retention: bool = False,
        temporary_metric_stream: bool = False,
        temporary_metric_protect_after: datetime | None = None,
    ) -> int:
        if not self.audit_trails_enabled:
            with self._temporary_policy_lock:
                temporary = self._temporary_for_capture()
                self._sync_temporary_policy()
                if temporary_metric_stream:
                    return self._import_temporary_metrics(
                        batch, temporary, temporary_metric_protect_after,
                    )
                if checkpoint is None and batch.events:
                    return self._import_temporary_revisions(
                        batch, temporary, incremental, session_counts,
                    )
                return temporary.import_session(
                    batch, checkpoint=checkpoint, sdk_links=sdk_links,
                    incremental=incremental, session_counts=session_counts,
                )
        if len(batch.events) > 10000:
            raise ValueError("Session import exceeds the 10000-event limit")
        if any(event.trail_id != batch.trail_id for event, _ in batch.events):
            raise ValueError("Imported events must belong to their session Trail")
        days = self.retention_days()
        if days and batch.status != "active" and batch.last_activity < now() - timedelta(days=days):
            with self.connection() as db:
                retained_trail = db.execute(
                    "SELECT 1 FROM trails WHERE trail_id=? AND "
                    "(status='active' OR last_activity>=?)",
                    (str(batch.trail_id), (now() - timedelta(days=days)).isoformat()),
                ).fetchone()
                if retained_trail is None:
                    if checkpoint is not None:
                        self._checkpoint(db, checkpoint)
                    return 0
        if days and not isinstance(self, TemporaryStore):
            cutoff = now() - timedelta(days=days)
            omitted_ids = {
                event.event_id for event, _ in batch.events
                if event.kind == "metric.reported" and event.source.type == "copilot_otel"
                and event.timestamp < cutoff
            }
            if omitted_ids:
                if sdk_links is not None:
                    sdk_links = {
                        key: value if value not in omitted_ids else None
                        for key, value in sdk_links.items()
                    }
                batch = replace(
                    batch,
                    events=[(event, payload) for event, payload in batch.events
                            if event.event_id not in omitted_ids],
                    relationships=[
                        edge for edge in batch.relationships
                        if edge.source_event_id not in omitted_ids
                        and edge.target_event_id not in omitted_ids
                    ],
                )
        if not self.audit_trails_enabled or (
            self.audit_resume_after is not None and not capture_time_retention
        ):
            retained = [
                (event, payload) for event, payload in batch.events
                if self._should_record(event, payload)
            ]
            retained_ids = {event.event_id for event, _ in retained}
            omitted_ids = {event.event_id for event, _ in batch.events} - retained_ids
            if sdk_links is not None:
                sdk_links = {
                    key: value if value not in omitted_ids else None
                    for key, value in sdk_links.items()
                }
            parents = []
            for event, _ in retained:
                parent = self._evidence_target(event)
                if parent.event_id != event.event_id and parent.event_id not in retained_ids:
                    parents.append((parent, None))
                    retained_ids.add(parent.event_id)
            batch = replace(batch, events=[*parents, *retained])
            if not self.audit_trails_enabled:
                session_counts = None
                batch = replace(
                    batch, request_count=sum(
                        event.kind in {"model.request", "user.message", "eva.turn.user"}
                        for event, _ in retained
                    ), tokens=None,
                    started_at=min(
                        (event.timestamp for event, _ in retained), default=batch.started_at,
                    ),
                    last_activity=max(
                        (event.timestamp for event, _ in retained), default=batch.last_activity,
                    ),
                )
        generation_value = checkpoint[1].get("generation") if checkpoint is not None else None
        generation = generation_value if isinstance(generation_value, str) else None
        if self.capture_after is not None:
            retained = [
                (event, payload) for event, payload in batch.events
                if event.timestamp >= self.capture_after
            ]
            retained_ids = {event.event_id for event, _ in retained}
            omitted_ids = {event.event_id for event, _ in batch.events} - retained_ids
            if sdk_links is not None:
                sdk_links = {
                    key: value if value not in omitted_ids else None
                    for key, value in sdk_links.items()
                }
            batch = replace(
                batch,
                events=retained,
                relationships=[
                    edge for edge in batch.relationships
                    if edge.source_event_id not in omitted_ids
                    and edge.target_event_id not in omitted_ids
                ],
                started_at=max(batch.started_at, self.capture_after),
            )
        if not batch.events:
            if checkpoint is not None or sdk_links:
                with self.connection() as db:
                    if sdk_links:
                        self._sdk_links(db, batch.trail_id, sdk_links, generation)
                    if checkpoint is not None:
                        self._checkpoint(db, checkpoint)
            return 0
        if any(event.trail_id != batch.trail_id for event, _ in batch.events):
            raise ValueError("Imported events must belong to their session Trail")
        inserted = 0
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            ids = [str(event.event_id) for event, _ in batch.events]
            existing: list[sqlite3.Row] = []
            for offset in range(0, len(ids), 500):
                part = ids[offset : offset + 500]
                existing.extend(
                    db.execute(
                        "SELECT event_id,envelope FROM events WHERE event_id IN ("
                        + ",".join("?" for _ in part) + ")",
                        part,
                    ).fetchall()
                )
            known = {row[0] for row in existing}
            envelopes = {row[0]: Event.model_validate_json(row[1]) for row in existing}
            clean = [
                self._prepare(event, payload, capture_time_retention=capture_time_retention)
                for event, payload in batch.events
                if str(event.event_id) not in known
            ]
            enrichments: list[Relationship] = []
            for event, payload in batch.events:
                original = envelopes.get(str(event.event_id))
                if original is None or original.payload_ref is not None or payload is None:
                    continue
                prepared = self._prepare(
                    event, payload, capture_time_retention=capture_time_retention,
                )
                enrichment_id = uuid5(event.event_id, f"payload:{prepared.payload_ref}")
                if str(enrichment_id) in known or db.execute(
                    "SELECT 1 FROM events WHERE event_id=?", (str(enrichment_id),),
                ).fetchone() is not None:
                    continue
                enrichment = prepared.model_copy(
                    update={
                        "event_id": enrichment_id,
                        "kind": "capture.payload",
                        "subject": f"Payload recovered: {event.subject}"[:1000],
                        "attributes": {
                            **prepared.attributes,
                            "enriches_event_id": str(event.event_id),
                        },
                    }
                )
                clean.append(enrichment)
                enrichments.append(
                    Relationship(
                        relationship_id=uuid5(enrichment_id, "derived_from"),
                        source_event_id=enrichment_id,
                        target_event_id=event.event_id,
                        kind="derived_from",
                        evidence=Evidence(
                            type="correlated",
                            confidence=1,
                            rationale=(
                                "Payload recovered from the same persisted source "
                                "event identity; original evidence preserved"
                            ),
                        ),
                    )
                )
            first = clean[0] if clean else envelopes[str(batch.events[0][0].event_id)]
            self._trail(db, first)
            row = db.execute(
                "SELECT capture_mode FROM trails WHERE trail_id=?", (str(batch.trail_id),)
            ).fetchone()
            if row["capture_mode"] != "session" and db.execute(
                "SELECT 1 FROM events WHERE trail_id=? LIMIT 1", (str(batch.trail_id),)
            ).fetchone():
                raise ValueError("Cannot import a session into a proxy Trail")
            for event in clean:
                if str(event.event_id) in known:
                    continue
                self._insert(db, event)
                known.add(str(event.event_id))
                inserted += 1
            for edge in [*batch.relationships, *enrichments]:
                if (not self.audit_trails_enabled or self.audit_resume_after is not None) and any(
                    str(identity) not in known and not db.execute(
                        "SELECT 1 FROM events WHERE event_id=?", (str(identity),)
                    ).fetchone() for identity in (edge.source_event_id, edge.target_event_id)
                ):
                    continue
                for endpoint in (edge.source_event_id, edge.target_event_id):
                    if (
                        str(endpoint) not in known
                        and not db.execute(
                            "SELECT 1 FROM events WHERE event_id=?", (str(endpoint),)
                        ).fetchone()
                    ):
                        raise ValueError("Imported relationship references an absent session event")
                exists = db.execute(
                    "SELECT 1 FROM relationships WHERE relationship_id=?",
                    (str(edge.relationship_id),),
                ).fetchone()
                if not exists:
                    self._relationships(db, [edge])
            model = sanitize(batch.model).value
            stats_events = (
                [event for event in clean
                 if event.kind != "capture.payload" and not is_pi_reported_error(event)]
                if incremental else [
                    event for event, _ in batch.events if not is_pi_reported_error(event)
                ]
            )
            if incremental:
                db.execute(
                    "UPDATE trails SET request_count=request_count+?,error_count=error_count+?,"
                    "cancelled_count=cancelled_count+? WHERE trail_id=?",
                    (
                        sum(event.kind == "user.message" for event in stats_events),
                        sum(event.status == "error" for event in stats_events),
                        sum(event.status == "cancelled" for event in stats_events),
                        str(batch.trail_id),
                    ),
                )
            request_expression = "request_count" if incremental else "?"
            error_expression = "error_count" if incremental else "?"
            cancelled_expression = "cancelled_count" if incremental else "?"
            stats_args = [] if incremental else [batch.request_count]
            error_args = [] if incremental else list(session_counts) if session_counts else [
                sum(event.status == "error" for event in stats_events),
                sum(event.status == "cancelled" for event in stats_events),
            ]
            db.execute(
                "UPDATE trails SET capture_mode='session',started_at=min(started_at,?),"
                f"last_activity=?,ended_at=?,status=?,request_count={request_expression},"
                f"model=?,agent=?,tokens=?,error_count={error_expression},"
                f"cancelled_count={cancelled_expression} WHERE trail_id=? AND last_activity<=?",
                (
                    batch.started_at.isoformat(),
                    batch.last_activity.isoformat(),
                    None if batch.status == "active" else batch.last_activity.isoformat(),
                    batch.status,
                    *stats_args,
                    model,
                    first.attributes.get("agent", "Unidentified client"),
                    batch.tokens,
                    *error_args,
                    str(batch.trail_id),
                    batch.last_activity.isoformat(),
                ),
            )
            if sdk_links is not None:
                self._sdk_links(db, batch.trail_id, sdk_links, generation)
            if checkpoint is not None:
                self._checkpoint(db, checkpoint)
        return inserted

    def _import_temporary_revisions(
        self, batch: TrailImport, temporary: TemporaryStore,
        incremental: bool, session_counts: tuple[int, int] | None,
    ) -> int:
        source = "temporary-source-revisions:" + hashlib.sha256(
            str(batch.trail_id).encode(),
        ).hexdigest()
        with temporary._budget_lock:
            saved = self.source_checkpoint(source) or {}
            revisions = saved.get("event_ids", [])
            relationship_revisions = saved.get("relationship_ids", [])
            if not isinstance(revisions, list) or not all(
                isinstance(item, str) and DIGEST.fullmatch(item) for item in revisions
            ) or not isinstance(relationship_revisions, list) or not all(
                isinstance(item, str) and DIGEST.fullmatch(item) for item in relationship_revisions
            ):
                raise ValueError("Invalid temporary source revision checkpoint")
            seen = {str(item) for item in revisions}
            seen_relationships = {str(item) for item in relationship_revisions}
            keyed = []
            for event, payload in batch.events:
                keyed.append((event, payload, _temporary_revision(event, payload)))
            keyed_relationships = [
                (edge, hashlib.sha256(canonical(
                    sanitize(edge.model_dump(mode="json"), omit_reasoning=False).value,
                )).hexdigest()) for edge in batch.relationships
            ]
            incoming = {str(event.event_id) for event, _, _ in keyed}
            endpoints = incoming | {
                str(endpoint) for edge in batch.relationships
                for endpoint in (edge.source_event_id, edge.target_event_id)
            }
            identities = sorted(endpoints)
            existing: set[str] = set()
            with temporary.connection() as db:
                for offset in range(0, len(identities), 500):
                    part = identities[offset:offset + 500]
                    existing.update(row[0] for row in db.execute(
                        "SELECT event_id FROM events WHERE event_id IN ("
                        + ",".join("?" for _ in part) + ")", part,
                    ))
            retained = [
                (event, payload) for event, payload, revision in keyed
                if revision not in seen or str(event.event_id) in existing
            ]
            updated = seen | {revision for _, _, revision in keyed}
            updated_relationships = seen_relationships | {
                revision for _, revision in keyed_relationships
            }
            if len(updated) + len(updated_relationships) > MAX_TEMP_SOURCE_REVISIONS:
                from sitrails.capture import CaptureFormatError

                raise CaptureFormatError("Temporary source revision checkpoint exceeds its limit")
            available = existing | {str(event.event_id) for event, _ in retained}
            saved_endpoints: set[str] = set()
            missing = sorted(endpoints - available)
            saved_relationships: set[str] = set()
            relation_ids = [str(edge.relationship_id) for edge, _ in keyed_relationships]
            with self.connection() as db:
                for offset in range(0, len(missing), 500):
                    part = missing[offset:offset + 500]
                    saved_endpoints.update(row[0] for row in db.execute(
                        "SELECT event_id FROM events WHERE event_id IN ("
                        + ",".join("?" for _ in part) + ")", part,
                    ))
                for offset in range(0, len(relation_ids), 500):
                    part = relation_ids[offset:offset + 500]
                    saved_relationships.update(row[0] for row in db.execute(
                        "SELECT relationship_id FROM relationships WHERE relationship_id IN ("
                        + ",".join("?" for _ in part) + ")", part,
                    ))
            external = [
                edge for edge, revision in keyed_relationships
                if str(edge.source_event_id) in available | saved_endpoints
                and str(edge.target_event_id) in available | saved_endpoints
                and (str(edge.source_event_id) not in available
                     or str(edge.target_event_id) not in available)
                and revision not in seen_relationships
                and str(edge.relationship_id) not in saved_relationships
            ]
            checkpoint_value: dict[str, JsonValue] = {
                "event_ids": cast(JsonValue, sorted(updated)),
                "relationship_ids": cast(JsonValue, sorted(updated_relationships)),
            }
            if not retained:
                if external:
                    temporary.import_external_relationships(
                        batch, external, (source, checkpoint_value),
                    )
                return 0
            filtered = replace(
                batch, events=retained,
                relationships=[
                    edge for edge in batch.relationships
                    if str(edge.source_event_id) in available
                    and str(edge.target_event_id) in available
                ],
                started_at=min(event.timestamp for event, _ in retained),
            )
            inserted = temporary.import_session(
                filtered, checkpoint=(source, checkpoint_value),
                incremental=incremental, session_counts=session_counts,
                external_relationships=external,
            )
            if batch.events[0][0].source.name == "Copilot VS Code session":
                with temporary.connection() as db:
                    count = db.execute(
                        "SELECT count(DISTINCT coalesce("
                        "json_extract(envelope,'$.attributes.request_id'),event_id)) FROM events "
                        "WHERE trail_id=? AND kind='user.message'", (str(batch.trail_id),),
                    ).fetchone()[0]
                    db.execute(
                        "UPDATE trails SET request_count=? WHERE trail_id=?",
                        (count, str(batch.trail_id)),
                    )
            return inserted

    def _import_temporary_metrics(
        self, batch: TrailImport, temporary: TemporaryStore,
        protect_after: datetime | None,
    ) -> int:
        from sitrails.capture import CaptureFormatError

        if not batch.events or batch.relationships or any(
            event.trail_id != batch.trail_id or event.kind != "metric.reported"
            or event.source.type != "copilot_otel" or payload is not None
            for event, payload in batch.events
        ):
            raise CaptureFormatError("Invalid temporary metric stream")
        if protect_after is None:
            protect_after = min(event.timestamp for event, _ in batch.events)
        if protect_after.utcoffset() is None or any(
            event.timestamp < protect_after for event, _ in batch.events
        ):
            raise CaptureFormatError("Invalid temporary metric batch protection")
        protect_before = protect_after.astimezone(UTC).isoformat(timespec="microseconds")
        suffix = hashlib.sha256(str(batch.trail_id).encode()).hexdigest()
        source = "temporary-metric-revisions:" + suffix
        with temporary._budget_lock:
            saved = self.source_checkpoint(source)
            missing_state = saved is None
            if saved is not None and (
                set(saved) != {"cutoff", "legacy_digest"}
                or not (
                    saved["legacy_digest"] is None
                    or isinstance(saved["legacy_digest"], str)
                    and DIGEST.fullmatch(saved["legacy_digest"])
                )
            ):
                raise CaptureFormatError("Invalid temporary metric checkpoint")
            saved = saved or {"cutoff": None, "legacy_digest": None}
            cutoff_value = saved.get("cutoff")
            if cutoff_value is not None and not isinstance(cutoff_value, str):
                raise CaptureFormatError("Invalid temporary metric checkpoint")
            try:
                cutoff = (
                    datetime.fromisoformat(cutoff_value) if cutoff_value is not None else None
                )
                if cutoff is not None and cutoff.utcoffset() is None:
                    raise ValueError
            except (ValueError, OverflowError) as exc:
                raise CaptureFormatError("Invalid temporary metric checkpoint") from exc
            cutoff_text = (
                cutoff.astimezone(UTC).isoformat(timespec="microseconds")
                if cutoff is not None else None
            )
            legacy_seen: set[str] = set()
            legacy_source = "temporary-source-revisions:" + suffix
            with self.connection() as db:
                row = db.execute(
                    "SELECT checkpoint FROM source_cursors WHERE source=?", (legacy_source,),
                ).fetchone()
            legacy_raw = row["checkpoint"] if row is not None else None
            legacy_digest = (
                hashlib.sha256(legacy_raw.encode()).hexdigest() if legacy_raw is not None else None
            )
            if saved["legacy_digest"] is not None and legacy_raw is None:
                raise CaptureFormatError("Legacy temporary metric checkpoint is missing")
            if legacy_digest != saved["legacy_digest"]:
                legacy = parse_json(legacy_raw) if legacy_raw is not None else {}
                if not isinstance(legacy, dict):
                    raise CaptureFormatError("Invalid legacy temporary metric checkpoint")
                legacy_events = legacy.get("event_ids", [])
                legacy_edges = legacy.get("relationship_ids", [])
                if not isinstance(legacy_events, list) or not all(
                    isinstance(item, str) and DIGEST.fullmatch(item) for item in legacy_events
                ) or len(legacy_events) > MAX_TEMP_SOURCE_REVISIONS or (
                    not isinstance(legacy_edges, list) or legacy_edges
                ):
                    raise CaptureFormatError("Invalid legacy temporary metric checkpoint")
                legacy_seen = {item for item in legacy_events if isinstance(item, str)}
            keyed = {
                _temporary_revision(event, payload): (event, payload)
                for event, payload in batch.events
            }
            found: dict[str, str | None] = {}
            with self.connection() as db:
                if missing_state and db.execute(
                    "SELECT 1 FROM metric_checkpoint_revisions WHERE source=? LIMIT 1", (source,),
                ).fetchone() is not None:
                    raise CaptureFormatError("Temporary metric checkpoint state is missing")
                identities = list(keyed)
                for offset in range(0, len(identities), 500):
                    part = identities[offset:offset + 500]
                    rows = db.execute(
                        "SELECT revision,timestamp FROM metric_checkpoint_revisions "
                        "WHERE source=? AND revision IN ("
                        + ",".join("?" for _ in part) + ")", (source, *part),
                    )
                    found.update((row["revision"], row["timestamp"]) for row in rows)
                count = db.execute(
                    "SELECT count(*) FROM metric_checkpoint_revisions "
                    "WHERE source=? AND timestamp IS NOT NULL", (source,),
                ).fetchone()[0]
                legacy_overlap: set[str] = set()
                if legacy_seen:
                    legacy_ids = sorted(legacy_seen)
                    for offset in range(0, len(legacy_ids), 500):
                        part = legacy_ids[offset:offset + 500]
                        legacy_overlap.update(row[0] for row in db.execute(
                            "SELECT revision FROM metric_checkpoint_revisions "
                            "WHERE source=? AND timestamp IS NOT NULL AND revision IN ("
                            + ",".join("?" for _ in part) + ")", (source, *part),
                        ))
                    count -= len(legacy_overlap)
                incoming = [
                    (event, payload, revision) for revision, (event, payload) in keyed.items()
                    if revision not in legacy_seen
                    and not (revision in found and found[revision] is None)
                ]
                future_limit = now() + timedelta(minutes=5)
                if any(event.timestamp > future_limit for event, _, _ in incoming):
                    raise CaptureFormatError("Temporary metric timestamp is too far in the future")
                if cutoff is not None and any(
                    event.timestamp <= cutoff for event, _, _ in incoming
                ):
                    raise CaptureFormatError("Temporary metric is older than its replay checkpoint")
                retained = [
                    (event, payload, revision) for event, payload, revision in incoming
                    if revision not in found
                ]
                additions = [
                    (revision, event.timestamp.astimezone(UTC).isoformat(timespec="microseconds"))
                    for event, _, revision in retained
                ]
                excess = count + len(additions) - MAX_TEMP_SOURCE_REVISIONS
                if excess > 0:
                    limit = min(excess, MAX_TEMP_GLOBAL_METRIC_ROTATIONS_PER_PASS)
                    oldest = [
                        row["timestamp"] for row in db.execute(
                            "SELECT revision,timestamp FROM metric_checkpoint_revisions "
                            "WHERE source=? AND timestamp IS NOT NULL AND timestamp<? "
                            "ORDER BY timestamp,revision LIMIT ?",
                            (source, protect_before, limit + len(legacy_overlap)),
                        ) if row["revision"] not in legacy_overlap
                    ][:limit]
                    if oldest:
                        cutoff_text = oldest[-1]
            if not retained:
                return 0
            checkpoint_value: dict[str, JsonValue] = {
                "cutoff": cutoff_text, "legacy_digest": legacy_digest,
            }
            filtered = replace(
                batch, events=[(event, payload) for event, payload, _ in retained],
                started_at=min(event.timestamp for event, _, _ in retained),
            )
            delta = MetricCheckpointDelta(
                source, tuple(sorted(legacy_seen)), tuple(additions), cutoff_text,
                protect_before,
            )
            return temporary.import_session(
                filtered, checkpoint=(source, checkpoint_value), metric_delta=delta,
            )

    def filter_temporary_native_preview(self, batch: TrailImport) -> TrailImport:
        if self.audit_trails_enabled or self._temporary is None:
            return batch
        return self.filter_recorded_preview(batch)

    def filter_recorded_preview(self, batch: TrailImport) -> TrailImport:
        identities = [str(event.event_id) for event, _ in batch.events]
        visible: set[str] = set()
        with self.review_connection() as db:
            for offset in range(0, len(identities), 500):
                part = identities[offset:offset + 500]
                visible.update(row[0] for row in db.execute(
                    "SELECT event_id FROM events WHERE event_id IN ("
                    + ",".join("?" for _ in part) + ")", part,
                ))
        return replace(
            batch,
            events=[(event, payload) for event, payload in batch.events
                    if str(event.event_id) in visible],
            relationships=[edge for edge in batch.relationships
                           if str(edge.source_event_id) in visible
                           and str(edge.target_event_id) in visible],
        )

    def refresh_otel_trace_stats(self, trail_id: UUID) -> None:
        if not self.audit_trails_enabled:
            temporary = self._temporary_for_capture()
            with temporary._budget_lock:
                temporary.refresh_otel_trace_stats(trail_id)
                temporary._enforce_limit()
            return
        with self.connection() as db:
            request_count = db.execute(
                "SELECT count(DISTINCT json_extract(envelope,'$.span_id')) FROM events "
                "WHERE trail_id=? AND json_extract(envelope,'$.source.type')='copilot_otel' "
                "AND json_extract(envelope,'$.attributes.operation')='chat'",
                (str(trail_id),),
            ).fetchone()[0]
            tokens = db.execute(
                "SELECT sum(coalesce(json_extract(envelope,"
                "'$.attributes.usage.input_tokens'),0)+coalesce(json_extract(envelope,"
                "'$.attributes.usage.output_tokens'),0)) FROM events "
                "WHERE trail_id=? AND kind='usage.reported' "
                "AND json_extract(envelope,'$.source.type')='copilot_otel'",
                (str(trail_id),),
            ).fetchone()[0]
            model = db.execute(
                "SELECT json_extract(envelope,'$.attributes.model') FROM events "
                "WHERE trail_id=? AND json_extract(envelope,'$.source.type')='copilot_otel' "
                "AND json_extract(envelope,'$.attributes.model')!='unknown' "
                "ORDER BY seq DESC LIMIT 1",
                (str(trail_id),),
            ).fetchone()
            db.execute(
                "UPDATE trails SET request_count=?,tokens=?,model=coalesce(?,model) "
                "WHERE trail_id=?",
                (request_count, tokens, model[0] if model else None, str(trail_id)),
            )

    def link_otel_trace_relationships(self, trail_id: UUID) -> None:
        if not self.audit_trails_enabled:
            temporary = self._temporary_for_capture()
            with temporary._budget_lock:
                temporary.link_otel_trace_relationships(trail_id)
                temporary._enforce_limit()
            return
        with self.connection() as db:
            rows = db.execute(
                "SELECT envelope FROM events WHERE trail_id=? "
                "AND json_extract(envelope,'$.source.type')='copilot_otel' "
                "AND json_extract(envelope,'$.trace_id')=? ORDER BY seq",
                (str(trail_id), trail_id.hex),
            ).fetchall()
            by_span: dict[str, list[Event]] = {}
            for row in rows:
                event = Event.model_validate_json(row[0])
                if event.span_id is not None:
                    by_span.setdefault(event.span_id, []).append(event)

            def primary(span_id: str) -> Event | None:
                events = by_span.get(span_id, [])
                return next(
                    (
                        event
                        for kind in ("assistant.message", "tool.completed", "model.request")
                        for event in events
                        if event.kind == kind
                    ),
                    events[0] if events else None,
                )

            relationships: dict[str, Relationship] = {}
            for events in by_span.values():
                request = next((event for event in events if event.kind == "model.request"), None)
                response = next(
                    (event for event in events if event.kind == "assistant.message"), None
                )
                if request is not None and response is not None:
                    edge = Relationship(
                        relationship_id=uuid5(
                            trail_id, f"{response.event_id}:caused_by:{request.event_id}"
                        ),
                        source_event_id=response.event_id,
                        target_event_id=request.event_id,
                        kind="caused_by",
                        evidence=Evidence(type="reported"),
                    )
                    relationships[str(edge.relationship_id)] = edge
            for events in by_span.values():
                for child in events:
                    if child.parent_span_id is None:
                        continue
                    parent = primary(child.parent_span_id)
                    target = primary(child.span_id or "")
                    if parent is None or target is None or parent.event_id == target.event_id:
                        continue
                    edge = Relationship(
                        relationship_id=uuid5(
                            trail_id, f"{parent.event_id}:parent_of:{target.event_id}"
                        ),
                        source_event_id=parent.event_id,
                        target_event_id=target.event_id,
                        kind="parent_of",
                        evidence=Evidence(type="reported"),
                    )
                    relationships[str(edge.relationship_id)] = edge
            pending = [
                edge
                for edge in relationships.values()
                if not db.execute(
                    "SELECT 1 FROM relationships WHERE relationship_id=?",
                    (str(edge.relationship_id),),
                ).fetchone()
            ]
            self._relationships(db, pending)

    def event_payload(self, event_id: UUID) -> dict[str, JsonValue]:
        with self._temporary_policy_lock:
            if self._temporary is not None:
                with self._temporary.connection() as db:
                    temporary = db.execute(
                        "SELECT 1 FROM events WHERE event_id=?", (str(event_id),)
                    ).fetchone()
                with self.connection() as db:
                    saved = db.execute(
                        "SELECT 1 FROM events WHERE event_id=?", (str(event_id),)
                    ).fetchone()
                if temporary is not None and saved is None:
                    self._sync_temporary_policy()
                    return self._temporary.event_payload(event_id)
        with self.review_connection() as db:
            row = db.execute(
                "SELECT envelope FROM events WHERE event_id=?", (str(event_id),)
            ).fetchone()
            if row is None:
                raise LookupError("Event not found")
            original = Event.model_validate_json(row[0])
            selected = original
            selected_temporary_copy = False
            if original.payload_ref is None:
                richer = db.execute(
                    "SELECT envelope FROM events WHERE kind='capture.payload' "
                    "AND json_extract(envelope,'$.attributes.enriches_event_id')=? "
                    "ORDER BY seq DESC LIMIT 1",
                    (str(event_id),),
                ).fetchone()
                if (
                    richer is None
                    and original.source.type == "copilot_session"
                    and (isinstance(original.attributes.get("request_id"), str))
                ):
                    richer = db.execute(
                        "SELECT envelope FROM events WHERE trail_id=? AND kind=? AND "
                        "json_extract(envelope,'$.payload_ref') IS NOT NULL AND "
                        "json_extract(envelope,'$.attributes.request_id')=? AND "
                        "coalesce(json_extract(envelope,'$.attributes.tool_call_id'),'')=? "
                        "ORDER BY seq DESC LIMIT 1",
                        (
                            str(original.trail_id),
                            original.kind,
                            original.attributes["request_id"],
                            original.attributes.get("tool_call_id", ""),
                        ),
                    ).fetchone()
                if richer:
                    selected = Event.model_validate_json(richer[0])
                elif self._temporary is not None:
                    copy = db.execute(
                        "SELECT envelope FROM temporary_evidence.events WHERE event_id=? "
                        "AND json_extract(envelope,'$.payload_ref') IS NOT NULL",
                        (str(event_id),),
                    ).fetchone()
                    if copy:
                        selected = Event.model_validate_json(copy[0])
                        selected_temporary_copy = True
            target = self._evidence_target(original)
            owner = self
            if self._temporary is not None and (selected_temporary_copy or not db.execute(
                "SELECT 1 FROM main.events WHERE event_id=?", (str(selected.event_id),)
            ).fetchone()):
                owner = self._temporary
            rule_id = "secret-in-output" if target.kind in {
                "model.response", "assistant.message", "eva.turn.assistant", "tool.completed",
            } else "secret-in-context"
            active = {pattern_signature(entry.pattern) for entry in self._alert_ignores(db)
                      if entry.enabled and entry.applies_to(rule_id) and entry.pattern is not None}
        identifiers = selected.attributes.get("context_identifiers", [])
        if isinstance(identifiers, list):
            with owner._session_secrets_lock:
                identifiers = [
                    {**item, "reveal_available": item.get("reveal_id") in owner._session_secrets}
                    if isinstance(item, dict) and isinstance(item.get("reveal_id"), str)
                    else item
                    for item in identifiers
                ]
            identifiers = [
                {**item, "ignore_status": candidate_ignore_status(
                    item.get("ignore_coverage"), active,
                )}
                if isinstance(item, dict) else item
                for item in identifiers
            ]
            if self.redaction_enabled:
                identifiers = [
                    {key: value for key, value in item.items()
                     if key not in {"secret_value", "secret_context"}}
                    if isinstance(item, dict) else item for item in identifiers
                ]
            else:
                regenerated: list[dict[str, str]] = []
                if (selected.attributes.get("local_redaction") == "disabled"
                        and selected.payload_ref and any(
                            isinstance(item, dict) and ("secret_value" not in item
                                                        or "secret_context" not in item)
                            for item in identifiers
                        )):
                    try:
                        payload = self.object_get(selected.payload_ref)
                        regenerated = sanitize(
                            payload, omit_reasoning=False, identify=True, include_originals=True,
                        ).identifiers
                    except (OSError, ValueError, RecursionError):
                        pass
                for item in identifiers:
                    if not isinstance(item, dict):
                        continue
                    with owner._session_secrets_lock:
                        cached = owner._session_secrets.get(str(item.get("reveal_id", "")))
                    if "secret_value" not in item and cached is not None:
                        item["secret_value"] = cached
                    identity = ("provider", "location", "fingerprint") if item.get(
                        "fingerprint",
                    ) else ("provider", "location", "mask", "context")
                    matches = [candidate for candidate in regenerated
                               if all(candidate.get(key) == item.get(key) for key in identity)
                               and (cached is None or candidate.get("secret_value") == cached)]
                    if len(matches) == 1:
                        for key in ("secret_value", "secret_context"):
                            if key in matches[0]:
                                item.setdefault(key, matches[0][key])
        return {
            "event_id": str(event_id),
            "evidence_event_id": str(selected.event_id),
            "payload_ref": selected.payload_ref,
            "redaction_enabled": selected.attributes.get("local_redaction") != "disabled",
            "local_redaction_enabled": self.redaction_enabled,
            "redactions": {key: count for key, count in selected.redactions.items()},
            "context_identifiers": identifiers,
            "recovered": selected.event_id != original.event_id or selected_temporary_copy,
        }

    def event(self, event_id: UUID) -> JsonValue:
        with self.review_connection() as db:
            row = db.execute(
                "SELECT envelope FROM events WHERE event_id=?", (str(event_id),)
            ).fetchone()
        if row is None:
            raise LookupError("Event not found")
        return parse_json(row[0])

    def begin(self, event: Event, payload: JsonValue) -> None:
        if not self.audit_trails_enabled:
            with self._temporary_policy_lock:
                temporary = self._temporary_for_capture()
                self._sync_temporary_policy()
                temporary.begin(event, payload)
            return
        if not self._should_record(event, payload):
            return
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            clean = self._prepare(event, payload)
            self._trail(db, clean)
            self._insert(db, clean)
            db.execute(
                "UPDATE trails SET active_count=active_count+1,request_count=request_count+1,"
                "status='active',ended_at=NULL,last_activity=? WHERE trail_id=?",
                (clean.timestamp.isoformat(), str(clean.trail_id)),
            )

    def finish(
        self,
        events: list[tuple[Event, JsonValue]],
        relations: list[Relationship],
        status: Status,
        tokens: int | None = None,
    ) -> None:
        if not self.audit_trails_enabled:
            with self._temporary_policy_lock:
                temporary = self._temporary_for_capture()
                temporary.finish(events, relations, status, tokens)
            return
        if not self.audit_trails_enabled:
            self._finish_threat_request(events, relations, status)
            return
        if not events:
            raise ValueError("Finishing a request requires a terminal event")
        trail = str(events[0][0].trail_id)
        if any(str(event.trail_id) != trail for event, _ in events):
            raise ValueError("Terminal events must belong to the same Trail")
        stamp = events[0][0].timestamp.isoformat()
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT active_count FROM trails WHERE trail_id=?", (trail,)
            ).fetchone()
            if row is None or row["active_count"] < 1:
                raise ValueError("Cannot finish a request that is not active")
            clean = [self._prepare(event, payload) for event, payload in events]
            for event in clean:
                self._insert(db, event)
            self._relationships(db, relations)
            db.execute(
                "UPDATE trails SET active_count=active_count-1,last_activity=?,"
                "error_count=error_count+?,cancelled_count=cancelled_count+?,"
                "tokens=CASE WHEN ? IS NULL THEN tokens ELSE coalesce(tokens,0)+? END "
                "WHERE trail_id=?",
                (stamp, int(status == "error"), int(status == "cancelled"), tokens, tokens, trail),
            )
            db.execute(
                "UPDATE trails SET status=CASE WHEN active_count>0 THEN 'active' "
                "WHEN error_count>0 THEN 'error' "
                "WHEN cancelled_count>0 THEN 'cancelled' ELSE 'ok' END,"
                "ended_at=CASE WHEN active_count=0 THEN ? ELSE NULL END WHERE trail_id=?",
                (stamp, trail),
            )

    def _finish_threat_request(
        self, events: list[tuple[Event, JsonValue]], relations: list[Relationship], status: Status,
    ) -> None:
        if not events:
            raise ValueError("Finishing a request requires a terminal event")
        trail = events[0][0].trail_id
        if any(event.trail_id != trail for event, _ in events):
            raise ValueError("Terminal events must belong to the same Trail")
        stamp = events[0][0].timestamp.isoformat()
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            retained = [
                self._prepare(event, payload) for event, payload in events
                if self._should_record(event, payload)
            ]
            recorded_request = any(
                db.execute(
                    "SELECT 1 FROM events WHERE event_id=? AND kind='model.request'",
                    (str(edge.target_event_id),),
                ).fetchone() is not None for edge in relations if edge.kind == "caused_by"
            )
            if not retained and not recorded_request:
                return
            for event in retained:
                self._trail(db, event)
                self._insert(db, event)
            self._relationships(db, relations)
            db.execute(
                "UPDATE trails SET active_count=max(0,active_count-?),last_activity=?,"
                "error_count=error_count+?,cancelled_count=cancelled_count+? WHERE trail_id=?",
                (int(recorded_request), stamp, int(status == "error"),
                 int(status == "cancelled"), str(trail)),
            )
            db.execute(
                "UPDATE trails SET status=CASE WHEN active_count>0 THEN 'active' "
                "WHEN error_count>0 THEN 'error' "
                "WHEN cancelled_count>0 THEN 'cancelled' ELSE 'ok' END,"
                "ended_at=CASE WHEN active_count=0 THEN ? ELSE NULL END WHERE trail_id=?",
                (stamp, str(trail)),
            )

    def trails(
        self,
        query: str = "",
        limit: int = 50,
        offset: int = 0,
        options: TrailQuery | None = None,
    ) -> dict[str, JsonValue]:
        options = options or TrailQuery()
        clauses, params = search_query(query)
        for field, value in (
            ("source.type", options.source),
            ("attributes.model", options.model),
            ("attributes.agent", options.agent),
        ):
            if value:
                clauses.append(
                    "EXISTS(SELECT 1 FROM events e WHERE e.trail_id=t.trail_id AND "
                    f"json_extract(e.envelope,'$.{field}')=?)"
                )
                params.append(value)
        if options.status:
            clauses.append("t.status=?")
            params.append(options.status)
        if options.trail_type:
            clauses.append(f"({TRAIL_TYPE})=?")
            params.append(options.trail_type)
        start, end = time_window(options.after, options.before)
        bounds: list[str] = []
        if start:
            bounds.append("w.timestamp>=?")
            params.append(start)
        if end:
            bounds.append("w.timestamp<?")
            params.append(end)
        if bounds:
            clauses.append(
                "EXISTS(SELECT 1 FROM events w WHERE w.trail_id=t.trail_id AND "
                + " AND ".join(bounds)
                + ")"
            )
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        order_by = {
            "recent": "t.last_activity",
            "started": "t.started_at",
            "name": "display_name COLLATE NOCASE",
            "events": "event_count",
            "duration": "activity_duration_ms",
        }[options.sort]
        with self.review_connection() as db:
            total = db.execute("SELECT count(*) FROM trails t" + where, params).fetchone()[0]
            rows = db.execute(
                SUMMARY + where + f" ORDER BY {order_by} {options.order.upper()},t.trail_id "
                "LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            items = self._label_trail_retention(db, rows)
        return {"items": items, "total": total}

    def _label_trail_retention(
        self, db: sqlite3.Connection, rows: list[sqlite3.Row],
    ) -> list[dict[str, JsonValue]]:
        items: list[dict[str, JsonValue]] = [dict(row) for row in rows]
        if not items:
            return items
        if self._temporary is None:
            mode = "temporary" if isinstance(self, TemporaryStore) else "saved"
            for item in items:
                item["retention"] = mode
            return items
        identities = [str(item["trail_id"]) for item in items]
        placeholders = ",".join("?" for _ in identities)
        saved = {row[0] for row in db.execute(
            f"SELECT trail_id FROM main.trails WHERE trail_id IN ({placeholders})", identities,
        )}
        temporary = {row[0] for row in db.execute(
            "SELECT trail_id FROM temporary_evidence.trails "
            f"WHERE trail_id IN ({placeholders})", identities,
        )}
        for item in items:
            identity = str(item["trail_id"])
            item["retention"] = (
                "mixed" if identity in saved and identity in temporary
                else "temporary" if identity in temporary else "saved"
            )
        return items

    def facets(self) -> dict[str, JsonValue]:
        result: dict[str, JsonValue] = {}
        truncated = False
        with self.review_connection() as db:
            for name, path in (
                ("sources", "source.type"),
                ("models", "attributes.model"),
                ("agents", "attributes.agent"),
            ):
                rows = db.execute(
                    f"SELECT DISTINCT json_extract(envelope,'$.{path}') value FROM events "
                    f"WHERE typeof(json_extract(envelope,'$.{path}'))='text' AND "
                    f"json_extract(envelope,'$.{path}')!='' ORDER BY value COLLATE NOCASE LIMIT 201"
                ).fetchall()
                result[name] = [row[0] for row in rows[:200]]
                truncated |= len(rows) > 200
        result["truncated"] = truncated
        return result

    def trail(self, trail_id: UUID) -> dict[str, JsonValue] | None:
        with self.review_connection() as db:
            row = db.execute(SUMMARY + " WHERE t.trail_id=?", (str(trail_id),)).fetchone()
            return self._label_trail_retention(db, [row])[0] if row else None

    def latest_recording_event(self, trail_id: UUID) -> UUID | None:
        """Latest event in the store that receives new captures, so new edges can reference it."""
        if not self.audit_trails_enabled:
            with self._temporary_policy_lock:
                return self._temporary_for_capture().latest_recording_event(trail_id)
        with self.connection() as db:
            row = db.execute(
                "SELECT event_id FROM events WHERE trail_id=? ORDER BY seq DESC LIMIT 1",
                (str(trail_id),),
            ).fetchone()
        return UUID(row[0]) if row else None

    def recording_trail(self, trail_id: UUID) -> dict[str, JsonValue] | None:
        if not self.audit_trails_enabled:
            with self._temporary_policy_lock:
                return self._temporary_for_capture().trail(trail_id)
        with self.connection() as db:
            row = db.execute(SUMMARY + " WHERE t.trail_id=?", (str(trail_id),)).fetchone()
        return dict(row) if row else None

    def active_session_count(self) -> int:
        with self.review_connection() as db:
            row = db.execute(
                "SELECT count(*) FROM trails WHERE capture_mode='session' AND status='active'"
            ).fetchone()
        return int(row[0])

    def preferences(self, key: str = "user-settings") -> JsonValue:
        with self.connection() as db:
            row = db.execute("SELECT value FROM preferences WHERE key=?", (key,)).fetchone()
        return parse_json(row[0]) if row else None

    def save_preferences(self, value: JsonValue, key: str = "user-settings") -> None:
        with self._temporary_policy_lock:
            self._save_preferences(value, key)

    def _save_preferences(self, value: JsonValue, key: str) -> None:
        configured = (
            UserPreferences.model_validate(value)
            if key == "user-settings" and isinstance(value, dict) else None
        )
        resume = (
            key == "user-settings" and isinstance(value, dict)
            and value.get("audit_trails_enabled") is not False and not self.audit_trails_enabled
        )
        resume_after = now() if resume else None
        with self.connection() as db:
            if configured is not None:
                previous = _detection_preferences(db)
                if any(getattr(previous, field) != getattr(configured, field) for field in (
                    "outbound_policy_enabled", "approved_request_origins", "workspace_roots",
                    "http_tool_mappings",
                )):
                    db.execute(
                        "UPDATE threat_scan SET last_seq=0,checked=0,tool_events=0,"
                        "evaluated=0,unavailable=0"
                    )
            db.execute(
                "INSERT INTO preferences(key,value) VALUES (?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, canonical(value).decode()),
            )
            if resume_after is not None:
                db.execute(
                    "INSERT INTO preferences VALUES ('audit-resume-after',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (canonical(resume_after.isoformat()).decode(),),
                )
        if resume_after is not None:
            self.audit_resume_after = resume_after
        if configured is not None and isinstance(value, dict):
            self.temporary_limit_bytes = configured.temporary_retention_mib * 1024 * 1024
            self.audit_trails_enabled = value.get("audit_trails_enabled") is not False
            self.redaction_enabled = value.get("redaction_enabled") is not False
            if not self.audit_trails_enabled and self._temporary is None:
                self._temporary = TemporaryStore(
                    max_bytes=self.temporary_limit_bytes, checkpoint_db=self.db,
                )
                self._temporary.capture_after = self.capture_after
            if self._temporary is not None:
                self._temporary.redaction_enabled = self.redaction_enabled
                self._temporary.set_limit(self.temporary_limit_bytes)
        if key in {"user-settings", "alert-rules"}:
            with self._temporary_policy_lock:
                self._temporary_policy_dirty = True

    def metric_checkpoint_status(self) -> dict[str, JsonValue]:
        with self.connection() as db:
            row = db.execute(
                "SELECT revision_count FROM metric_checkpoint_usage WHERE singleton=1"
            ).fetchone()
        if row is None:
            raise sqlite3.DatabaseError("Temporary metric checkpoint usage is missing")
        count = int(row[0])
        return {
            "count": count,
            "limit": MAX_TEMP_GLOBAL_METRIC_REVISIONS,
            "overflow": max(0, count - MAX_TEMP_GLOBAL_METRIC_REVISIONS),
        }

    def temporary_retention_status(self) -> dict[str, JsonValue]:
        with self._temporary_policy_lock:
            temporary = self._temporary
            if temporary is None:
                return {
                    "enabled": False, "limit_bytes": self.temporary_limit_bytes,
                    "usage_bytes": 0, "evicted_trails": 0, "trail_count": 0,
                }
            with temporary._budget_lock:
                with temporary.connection() as db:
                    trail_count = db.execute("SELECT count(*) FROM trails").fetchone()[0]
                return {
                    "enabled": not self.audit_trails_enabled, "limit_bytes": temporary.max_bytes,
                    "usage_bytes": temporary.usage_bytes,
                    "evicted_trails": temporary.evicted_trails, "trail_count": trail_count,
                }

    def close_temporary(self) -> None:
        with self._temporary_policy_lock:
            temporary = self._temporary
            self._temporary = None
            self._temporary_closed = True
            if temporary is not None:
                temporary.close()

    def _temporary_for_capture(self) -> TemporaryStore:
        with self._temporary_policy_lock:
            if self._temporary_closed:
                raise OSError("temporary storage is closed")
            if self._temporary is None:
                self._temporary = TemporaryStore(
                    max_bytes=self.temporary_limit_bytes, checkpoint_db=self.db,
                )
                self._temporary.redaction_enabled = self.redaction_enabled
                self._temporary.capture_after = self.capture_after
                self._temporary_policy_dirty = True
            return self._temporary

    def _sync_temporary_policy(self) -> None:
        with self._temporary_policy_lock:
            if self._temporary is None or not self._temporary_policy_dirty:
                return
            rules = self.preferences("alert-rules")
            if rules is not None and rules != self._temporary.preferences("alert-rules"):
                self._temporary.save_preferences(rules, "alert-rules")
                with self._temporary.connection() as db:
                    db.execute(
                        "UPDATE threat_scan SET last_seq=0,checked=0,tool_events=0,"
                        "evaluated=0,unavailable=0"
                    )
            preferences = self.preferences()
            if isinstance(preferences, dict):
                desired = {**preferences, "audit_trails_enabled": True}
                if desired != self._temporary.preferences():
                    self._temporary.save_preferences(desired)
            self._temporary_policy_dirty = False

    def events(
        self,
        trail_id: UUID,
        limit: int = 100,
        offset: int = 0,
        options: EventQuery | None = None,
    ) -> dict[str, JsonValue]:
        options = options or EventQuery()
        clauses, params = event_conditions(options)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        order = "timestamp,seq" if options.order == "time" else "seq"
        with self.review_connection() as db:
            db.execute("BEGIN")
            event_rows = _grouped_event_rows(db, trail_id) if options.turn else EVENT_ROWS
            total = db.execute(
                event_rows + "SELECT count(*) FROM keyed" + where, [str(trail_id), *params]
            ).fetchone()[0]
            located: int | None = None
            if options.locate is not None:
                if options.at:
                    raise ValueError("Choose an event ID or time jump, not both")
                found = db.execute(
                    event_rows
                    + "SELECT timestamp,seq FROM keyed"
                    + where
                    + (" AND " if where else " WHERE ")
                    + "event_id=?",
                    [str(trail_id), *params, str(options.locate)],
                ).fetchone()
                if found:
                    condition = (
                        "(timestamp<? OR (timestamp=? AND seq<?))"
                        if options.order == "time"
                        else "seq<?"
                    )
                    values = (
                        [found[0], found[0], found[1]] if options.order == "time" else [found[1]]
                    )
                    located = db.execute(
                        event_rows
                        + "SELECT count(*) FROM keyed"
                        + where
                        + (" AND " if where else " WHERE ")
                        + condition,
                        [str(trail_id), *params, *values],
                    ).fetchone()[0]
                    offset = (located // limit) * limit
            if options.at:
                target = time_bound(options.at)
                assert target is not None
                rank_where = where + (" AND " if where else " WHERE ") + "timestamp<?"
                rank = db.execute(
                    event_rows + "SELECT count(*) FROM keyed" + rank_where,
                    [str(trail_id), *params, target.isoformat()],
                ).fetchone()[0]
                offset = (min(rank, max(0, total - 1)) // limit) * limit
            rows = db.execute(
                event_rows
                + "SELECT envelope FROM keyed"
                + where
                + f" ORDER BY {order} LIMIT ? OFFSET ?",
                [str(trail_id), *params, limit, offset],
            )
            items = [parse_json(row[0]) for row in rows]
        return {
            "items": items,
            "total": total,
            "offset": offset,
            "limit": limit,
            "located_index": located,
        }

    def turns(
        self,
        trail_id: UUID,
        options: EventQuery | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, JsonValue]:
        options = options or EventQuery(order="time", include_details=False)
        clauses, params = event_conditions(options.model_copy(update={"turn": "", "at": ""}))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.review_connection() as db:
            db.execute("BEGIN")
            event_rows = _grouped_event_rows(db, trail_id)
            rows = db.execute(
                event_rows + "SELECT display_turn turn_key,min(timestamp) started_at,"
                "max(timestamp) ended_at,count(*) event_count,"
                "sum(lane='input') input_count,sum(lane='model') model_count,"
                "sum(lane='tool') tool_count,sum(lane='memory') memory_count,"
                "count(*) OVER() total_groups "
                "FROM keyed" + where + " GROUP BY display_turn ORDER BY started_at,turn_key "
                "LIMIT ? OFFSET ?",
                [str(trail_id), *params, limit, offset],
            ).fetchall()
            total = rows[0]["total_groups"] if rows else db.execute(
                event_rows + "SELECT count(DISTINCT display_turn) FROM keyed" + where,
                [str(trail_id), *params],
            ).fetchone()[0]
        items = [dict(row) for row in rows]
        for item in items:
            item.pop("total_groups")
        return {"items": items, "total": total, "offset": offset}

    def relationships(self, trail_id: UUID, event_ids: list[UUID] | None = None) -> list[JsonValue]:
        params = [str(trail_id), str(trail_id)]
        focused = ""
        if event_ids is not None:
            if not event_ids:
                return []
            if len(event_ids) > 100:
                raise ValueError("Relationship focus is limited to 100 events")
            placeholders = ",".join("?" for _ in event_ids)
            focused = (
                f" AND (r.source_event_id IN ({placeholders}) "
                f"OR r.target_event_id IN ({placeholders}))"
            )
            params.extend([str(item) for item in event_ids] * 2)
        with self.review_connection() as db:
            rows = db.execute(
                "SELECT r.envelope FROM relationships r "
                "JOIN events s ON s.event_id=r.source_event_id "
                "JOIN events d ON d.event_id=r.target_event_id "
                "WHERE (s.trail_id=? OR d.trail_id=?)"
                + focused
                + " ORDER BY r.relationship_id LIMIT 10001",
                params,
            )
            result = [parse_json(row[0]) for row in rows]
            if len(result) > 10000:
                raise ValueError("Relationship retrieval limit is 10000; split very large Trails")
            return result

    def export(self, trail_id: UUID) -> dict[str, JsonValue]:
        trail = self.trail(trail_id)
        if trail is None:
            raise LookupError("Trail not found")
        if int(str(trail["event_count"])) > 10000:
            raise ValueError("Export limit is 10000 events; use paginated event retrieval")
        events = self.events(trail_id, 10000)["items"]
        assert isinstance(events, list)
        payloads: dict[str, JsonValue] = {}
        unavailable: list[JsonValue] = []
        size = 0
        for item in events:
            assert isinstance(item, dict)
            ref = item.get("payload_ref")
            if isinstance(ref, str) and ref not in payloads:
                try:
                    payloads[ref] = self.object_get(ref)
                except (OSError, ValueError):
                    unavailable.append(ref)
                    continue
                size += len(canonical(payloads[ref]))
                if size > 32 * 1024 * 1024:
                    raise ValueError(
                        "Export payload limit is 32 MiB; use paginated event retrieval"
                    )
        return {
            "format": "sitrails.trail",
            "schema_version": 1,
            "trail": trail,
            "events": events,
            "relationships": self.relationships(trail_id),
            "payloads": payloads,
            "unavailable_payloads": unavailable,
        }


class MemoryObjectStore(ObjectStore):
    def __init__(self) -> None:
        self._values: dict[str, bytes] = {}
        self._lock = RLock()

    def put(self, sanitized_value: JsonValue) -> str:
        data = canonical(sanitized_value)
        digest = hashlib.sha256(data).hexdigest()
        with self._lock:
            self._values[digest] = data
        return digest

    def get(self, digest: str) -> JsonValue:
        if not DIGEST.fullmatch(digest):
            raise ValueError("Invalid object digest")
        with self._lock:
            data = self._values.get(digest)
        if data is None:
            raise FileNotFoundError(digest)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Object integrity check failed")
        return parse_json(data)

    def close(self) -> None:
        with self._lock:
            self._values.clear()

    def size(self, digest: str) -> int:
        if not DIGEST.fullmatch(digest):
            raise ValueError("Invalid object digest")
        with self._lock:
            data = self._values.get(digest)
        if data is None:
            raise FileNotFoundError(digest)
        return len(data)

    def remove(self, digest: str) -> bool:
        if not DIGEST.fullmatch(digest):
            return False
        with self._lock:
            return self._values.pop(digest, None) is not None

    @property
    def usage_bytes(self) -> int:
        with self._lock:
            return sum(len(value) for value in self._values.values())

    def retain(self, digests: set[str]) -> None:
        with self._lock:
            self._values = {key: value for key, value in self._values.items() if key in digests}


class TemporaryStore(Store):
    objects: MemoryObjectStore

    def __init__(
        self, max_bytes: int = 256 * 1024 * 1024, checkpoint_db: Path | None = None,
    ) -> None:
        if max_bytes < 1024 * 1024:
            raise ValueError("Temporary storage limit must be at least 1 MiB")
        self.max_bytes = max_bytes
        self.temporary_limit_bytes = max_bytes
        self.evicted_trails = 0
        self._budget_lock = RLock()
        self._checkpoint_db = checkpoint_db
        self._checkpoint_context = local()
        self._uri = f"file:sitrails-{uuid4()}?mode=memory&cache=shared"
        self._anchor = sqlite3.connect(self._uri, uri=True, check_same_thread=False)
        self._anchor.execute("PRAGMA auto_vacuum=FULL")
        self.home = Path(os.devnull)
        self.db = self.home
        self.objects = MemoryObjectStore()
        self._lock: BinaryIO | None = None
        self.migrate()
        with self.connection() as db:
            db.execute(
                "CREATE TABLE external_relationships(relationship_id TEXT PRIMARY KEY,"
                "source_event_id TEXT NOT NULL,target_event_id TEXT NOT NULL,"
                "owner_trail_id TEXT NOT NULL,"
                "envelope TEXT NOT NULL CHECK(json_valid(envelope)))"
            )
            db.execute(
                "CREATE TABLE event_order(event_id TEXT PRIMARY KEY REFERENCES events(event_id) "
                "ON DELETE CASCADE,saved_seq INTEGER NOT NULL)"
            )
        self._seed_alert_ignores()
        self._upgrade_alert_patterns()
        self._merge_default_alert_patterns()
        self.capture_after: datetime | None = None
        self.audit_trails_enabled = True
        self.redaction_enabled = True
        self.audit_resume_after: datetime | None = None
        self._recent_inputs: OrderedDict[UUID, Event] = OrderedDict()
        self._session_secrets: OrderedDict[str, str] = OrderedDict()
        self._session_secrets_lock = RLock()
        self._temporary: TemporaryStore | None = None
        self._temporary_closed = False
        self._temporary_policy_lock = RLock()
        self._temporary_policy_dirty = False

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        with self._budget_lock:
            connection = sqlite3.connect(self._uri, uri=True, timeout=5)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA busy_timeout=5000")
            connection.execute("PRAGMA temp_store=MEMORY")
            if getattr(self._checkpoint_context, "attached", False):
                assert self._checkpoint_db is not None
                connection.execute(
                    "ATTACH DATABASE ? AS durable_checkpoint", (str(self._checkpoint_db),),
                )
            try:
                with connection:
                    yield connection
            finally:
                connection.close()

    def close(self) -> None:
        with self._budget_lock:
            self._anchor.close()
            self.objects.close()
            self._recent_inputs.clear()
            with self._session_secrets_lock:
                self._session_secrets.clear()

    def _expire_external_relationships(self, db: sqlite3.Connection) -> None:
        db.execute(
            "DELETE FROM external_relationships WHERE owner_trail_id IN "
            "(SELECT trail_id FROM expired_trails) OR source_event_id IN "
            "(SELECT event_id FROM expired_events) OR target_event_id IN "
            "(SELECT event_id FROM expired_events)"
        )

    @property
    def usage_bytes(self) -> int:
        with self.connection() as db:
            pages = int(db.execute("PRAGMA page_count").fetchone()[0])
            page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
        with self._session_secrets_lock:
            secret_bytes = sum(
                len(key.encode()) + len(value.encode())
                for key, value in self._session_secrets.items()
            )
        return pages * page_size + self.objects.usage_bytes + secret_bytes

    def _enforce_limit(self) -> None:
        while self.usage_bytes > self.max_bytes:
            with self.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    "SELECT trail_id FROM trails "
                    "ORDER BY (status='active' OR active_count>0),"
                    "CASE WHEN status='active' OR active_count>0 THEN started_at "
                    "ELSE coalesce(ended_at,last_activity) END,trail_id LIMIT 1"
                ).fetchone()
                if row is None:
                    checkpoint = db.execute(
                        "SELECT source FROM source_cursors ORDER BY rowid LIMIT 1"
                    ).fetchone()
                    if checkpoint is None:
                        raise OSError("Temporary storage limit is below its required overhead")
                    db.execute("DELETE FROM source_cursors WHERE source=?", (checkpoint[0],))
                    continue
                trail_id = row[0]
                reveal_ids = [
                    row[0] for row in db.execute(
                        "SELECT json_extract(identifier.value,'$.reveal_id') FROM events e,"
                        "json_each(e.envelope,'$.attributes.context_identifiers') identifier "
                        "WHERE e.trail_id=?", (trail_id,),
                    ) if isinstance(row[0], str)
                ]
                db.execute(
                    "UPDATE trails SET title_event_id=NULL WHERE title_event_id IN "
                    "(SELECT event_id FROM events WHERE trail_id=?)", (trail_id,),
                )
                db.execute(
                    "DELETE FROM relationships WHERE source_event_id IN "
                    "(SELECT event_id FROM events WHERE trail_id=?) OR target_event_id IN "
                    "(SELECT event_id FROM events WHERE trail_id=?)", (trail_id, trail_id),
                )
                db.execute(
                    "DELETE FROM external_relationships WHERE owner_trail_id=? "
                    "OR source_event_id IN "
                    "(SELECT event_id FROM events WHERE trail_id=?) OR target_event_id IN "
                    "(SELECT event_id FROM events WHERE trail_id=?)",
                    (trail_id, trail_id, trail_id),
                )
                db.execute("DELETE FROM sdk_records WHERE trail_id=?", (trail_id,))
                db.execute(
                    "UPDATE sdk_records SET event_id=NULL WHERE event_id IN "
                    "(SELECT event_id FROM events WHERE trail_id=?)", (trail_id,),
                )
                db.execute("DELETE FROM events WHERE trail_id=?", (trail_id,))
                db.execute("DELETE FROM tool_definition_state WHERE trail_id=?", (trail_id,))
                db.execute("DELETE FROM trails WHERE trail_id=?", (trail_id,))
                referenced = {
                    row[0] for row in db.execute(
                        "SELECT json_extract(envelope,'$.payload_ref') FROM events "
                        "WHERE json_extract(envelope,'$.payload_ref') IS NOT NULL"
                    ) if isinstance(row[0], str)
                }
            self.objects.retain(referenced)
            with self._session_secrets_lock:
                for identity in reveal_ids:
                    self._session_secrets.pop(identity, None)
            self.evicted_trails += 1

    def set_limit(self, max_bytes: int) -> None:
        if max_bytes < 1024 * 1024:
            raise ValueError("Temporary storage limit must be at least 1 MiB")
        with self._budget_lock:
            self.max_bytes = max_bytes
            self._enforce_limit()

    @staticmethod
    def _write_durable_checkpoint(
        db: sqlite3.Connection, checkpoint: tuple[str, dict[str, JsonValue]],
    ) -> None:
        source, value = checkpoint
        db.execute(
            "INSERT INTO durable_checkpoint.source_cursors VALUES (?,?) ON CONFLICT(source) "
            "DO UPDATE SET checkpoint=excluded.checkpoint", (source, canonical(value).decode()),
        )

    @staticmethod
    def _rotate_global_metric_checkpoints(db: sqlite3.Connection, protect_before: str) -> None:
        from sitrails.capture import CaptureFormatError

        row = db.execute(
            "SELECT revision_count FROM durable_checkpoint.metric_checkpoint_usage "
            "WHERE singleton=1"
        ).fetchone()
        if row is None:
            raise sqlite3.DatabaseError("Temporary metric checkpoint usage is missing")
        excess = int(row[0]) - MAX_TEMP_GLOBAL_METRIC_REVISIONS
        if excess <= 0:
            return
        candidates: dict[str, str] = {}
        for source, timestamp in db.execute(
            "SELECT source,timestamp FROM durable_checkpoint.metric_checkpoint_revisions "
            "WHERE timestamp IS NOT NULL AND timestamp<? ORDER BY timestamp,source,revision "
            "LIMIT ?",
            (protect_before, min(excess, MAX_TEMP_GLOBAL_METRIC_ROTATIONS_PER_PASS)),
        ):
            candidates[source] = timestamp
        for source, timestamp in candidates.items():
            saved = db.execute(
                "SELECT checkpoint FROM durable_checkpoint.source_cursors WHERE source=?",
                (source,),
            ).fetchone()
            if saved is None:
                raise CaptureFormatError("Temporary metric checkpoint state is missing")
            try:
                checkpoint = parse_json(saved[0])
                if not isinstance(checkpoint, dict) or set(checkpoint) != {
                    "cutoff", "legacy_digest",
                }:
                    raise ValueError
                digest = checkpoint["legacy_digest"]
                if digest is not None and not (
                    isinstance(digest, str) and DIGEST.fullmatch(digest)
                ):
                    raise ValueError
                boundary = datetime.fromisoformat(timestamp)
                if boundary.utcoffset() is None or (
                    boundary.astimezone(UTC).isoformat(timespec="microseconds") != timestamp
                ):
                    raise ValueError
                previous = checkpoint["cutoff"]
                if previous is not None:
                    if not isinstance(previous, str):
                        raise ValueError
                    prior = datetime.fromisoformat(previous)
                    if prior.utcoffset() is None or prior >= boundary:
                        raise ValueError
                checkpoint["cutoff"] = timestamp
            except (ValueError, OverflowError) as exc:
                raise CaptureFormatError("Invalid temporary metric checkpoint") from exc
            db.execute(
                "DELETE FROM durable_checkpoint.metric_checkpoint_revisions "
                "WHERE source=? AND timestamp IS NOT NULL AND timestamp<=?",
                (source, timestamp),
            )
            TemporaryStore._write_durable_checkpoint(db, (source, checkpoint))

    @staticmethod
    def _checkpoint(
        db: sqlite3.Connection, checkpoint: tuple[str, dict[str, JsonValue]],
    ) -> None:
        for relationship in getattr(_temporary_import_context, "relationships", []):
            db.execute(
                "INSERT OR IGNORE INTO external_relationships VALUES (?,?,?,?,?)",
                (str(relationship.relationship_id), str(relationship.source_event_id),
                 str(relationship.target_event_id), _temporary_import_context.trail_id,
                 relationship.model_dump_json()),
            )
        attached = any(row[1] == "durable_checkpoint" for row in db.execute("PRAGMA database_list"))
        delta = getattr(_temporary_import_context, "metric_delta", None)
        if isinstance(delta, MetricCheckpointDelta):
            if not attached or delta.source != checkpoint[0]:
                raise ValueError("Invalid temporary metric checkpoint transaction")
            if delta.cutoff is not None:
                db.execute(
                    "DELETE FROM durable_checkpoint.metric_checkpoint_revisions "
                    "WHERE source=? AND timestamp IS NOT NULL AND timestamp<=?",
                    (delta.source, delta.cutoff),
                )
            db.executemany(
                "INSERT INTO durable_checkpoint.metric_checkpoint_revisions "
                "(source,revision,timestamp) VALUES (?,?,NULL) "
                "ON CONFLICT(source,revision) DO UPDATE SET timestamp=NULL",
                ((delta.source, revision) for revision in delta.legacy),
            )
            db.executemany(
                "INSERT INTO durable_checkpoint.metric_checkpoint_revisions "
                "(source,revision,timestamp) VALUES (?,?,?)",
                ((delta.source, revision, timestamp) for revision, timestamp in delta.additions),
            )
        if attached:
            TemporaryStore._write_durable_checkpoint(db, checkpoint)
            if isinstance(delta, MetricCheckpointDelta):
                TemporaryStore._rotate_global_metric_checkpoints(db, delta.protect_before)
        else:
            Store._checkpoint(db, checkpoint)

    def _insert(self, db: sqlite3.Connection, event: Event) -> None:
        saved_seq = 0
        if self._checkpoint_db is not None:
            if getattr(self._checkpoint_context, "attached", False):
                row = db.execute(
                    "SELECT seq FROM durable_checkpoint.sqlite_sequence WHERE name='events'"
                ).fetchone()
            else:
                with closing(sqlite3.connect(self._checkpoint_db, timeout=5)) as saved:
                    row = saved.execute(
                        "SELECT seq FROM sqlite_sequence WHERE name='events'"
                    ).fetchone()
            saved_seq = row[0] if row is not None else 0
        super()._insert(db, event)
        db.execute(
            "INSERT INTO event_order VALUES (?,?)", (str(event.event_id), saved_seq),
        )

    def append(
        self,
        event: Event,
        payload: JsonValue = None,
        relations: list[Relationship] | None = None,
    ) -> Event:
        with self._budget_lock:
            result = super().append(event, payload, relations)
            self._enforce_limit()
            return result

    def begin(self, event: Event, payload: JsonValue) -> None:
        with self._budget_lock:
            super().begin(event, payload)
            self._enforce_limit()

    def finish(
        self,
        events: list[tuple[Event, JsonValue]],
        relations: list[Relationship],
        status: Status,
        tokens: int | None = None,
    ) -> None:
        with self._budget_lock:
            if events:
                with self.connection() as db:
                    active = db.execute(
                        "SELECT active_count FROM trails WHERE trail_id=?",
                        (str(events[0][0].trail_id),),
                    ).fetchone()
                    terminal_ids = {event.event_id for event, _ in events}
                    requests = [
                        edge.target_event_id for edge in relations
                        if edge.kind == "caused_by" and edge.source_event_id in terminal_ids
                    ]
                    missing_request = any(
                        db.execute(
                            "SELECT 1 FROM events WHERE event_id=? AND trail_id=? "
                            "AND kind='model.request'",
                            (str(request), str(events[0][0].trail_id)),
                        ).fetchone() is None for request in requests
                    )
                if active is None:
                    return
                if missing_request:
                    logger.info("Temporary request no longer available; terminal capture omitted")
                    return
            super().finish(events, relations, status, tokens)
            self._enforce_limit()

    def import_session(
        self,
        batch: TrailImport,
        *,
        checkpoint: tuple[str, dict[str, JsonValue]] | None = None,
        sdk_links: dict[str, UUID | None] | None = None,
        incremental: bool = False,
        session_counts: tuple[int, int] | None = None,
        capture_time_retention: bool = False,
        temporary_metric_stream: bool = False,
        temporary_metric_protect_after: datetime | None = None,
        external_relationships: list[Relationship] | None = None,
        metric_delta: MetricCheckpointDelta | None = None,
    ) -> int:
        if temporary_metric_stream:
            raise ValueError("Metric stream imports must use the parent store")
        with self._budget_lock:
            with self._session_secrets_lock:
                previous_secrets = set(self._session_secrets)
            self._checkpoint_context.attached = (
                checkpoint is not None and self._checkpoint_db is not None
            )
            _temporary_import_context.relationships = [
                Relationship.model_validate(
                    sanitize(item.model_dump(mode="json")).value if self.redaction_enabled
                    else retain_unredacted(item.model_dump(mode="json"))
                ) for item in external_relationships or []
            ]
            _temporary_import_context.metric_delta = metric_delta
            _temporary_import_context.trail_id = str(batch.trail_id)
            try:
                result = super().import_session(
                    batch, checkpoint=checkpoint, sdk_links=sdk_links,
                    incremental=incremental, session_counts=session_counts,
                    capture_time_retention=capture_time_retention,
                )
            except BaseException:
                with self.connection() as db:
                    referenced = {
                        row[0] for row in db.execute(
                            "SELECT json_extract(envelope,'$.payload_ref') FROM events "
                            "WHERE json_extract(envelope,'$.payload_ref') IS NOT NULL"
                        ) if isinstance(row[0], str)
                    }
                self.objects.retain(referenced)
                with self._session_secrets_lock:
                    for identity in set(self._session_secrets) - previous_secrets:
                        self._session_secrets.pop(identity, None)
                raise
            finally:
                self._checkpoint_context.attached = False
                _temporary_import_context.relationships = []
                _temporary_import_context.metric_delta = None
            self._enforce_limit()
            return result

    def import_external_relationships(
        self, batch: TrailImport, relationships: list[Relationship],
        checkpoint: tuple[str, dict[str, JsonValue]],
    ) -> None:
        with self._budget_lock:
            self._checkpoint_context.attached = self._checkpoint_db is not None
            _temporary_import_context.trail_id = str(batch.trail_id)
            _temporary_import_context.relationships = [
                Relationship.model_validate(
                    sanitize(item.model_dump(mode="json")).value if self.redaction_enabled
                    else retain_unredacted(item.model_dump(mode="json"))
                ) for item in relationships
            ]
            try:
                with self.connection() as db:
                    db.execute("BEGIN IMMEDIATE")
                    event = self._sanitize_event(batch.events[0][0], None, local=True)[0]
                    self._trail(db, event)
                    db.execute(
                        "UPDATE trails SET capture_mode='session',last_activity=?,status=?,"
                        "model=? WHERE trail_id=?",
                        (batch.last_activity.isoformat(), batch.status, sanitize(batch.model).value,
                         str(batch.trail_id)),
                    )
                    self._checkpoint(db, checkpoint)
            finally:
                self._checkpoint_context.attached = False
                _temporary_import_context.relationships = []
            self._enforce_limit()

    def scan_threats(self, limit: int = 200) -> bool:
        with self._budget_lock:
            backlog = super().scan_threats(limit)
            self._enforce_limit()
            return backlog


def search_query(query: str) -> tuple[list[str], list[str]]:
    if len(query) > 1000:
        raise ValueError("Search is limited to 1000 characters")
    clauses: list[str] = []
    params: list[str] = []
    for token in shlex.split(query):
        if ":" not in token:
            clauses.append(
                "(t.title LIKE ? ESCAPE '\\' OR EXISTS("
                "SELECT 1 FROM events e WHERE e.trail_id=t.trail_id "
                "AND e.search_text LIKE ? ESCAPE '\\'))"
            )
            escaped = (
                "%" + token.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            )
            params.extend([escaped, escaped])
            continue
        key, value = token.split(":", 1)
        if not value:
            raise ValueError("Search filters require a value")
        if key in {"model", "agent", "tool", "source"}:
            path = "source.type" if key == "source" else f"attributes.{key}"
            clauses.append(
                "EXISTS(SELECT 1 FROM events e WHERE e.trail_id=t.trail_id AND "
                f"json_extract(e.envelope,'$.{path}')=?)"
            )
            params.append(value)
        elif key == "type":
            if value not in {"activity", "memory", "issues"}:
                raise ValueError("Invalid Trail type filter")
            clauses.append(f"({TRAIL_TYPE})=?")
            params.append(value)
        elif key == "status":
            if value not in {"active", "ok", "error", "cancelled"}:
                raise ValueError("Invalid status filter")
            clauses.append("t.status=?")
            params.append(value)
        elif key in {"after", "before"}:
            date = time_bound(value)
            assert date is not None
            clauses.append("t.last_activity" + (">=?" if key == "after" else "<?"))
            params.append(date.isoformat())
        else:
            raise ValueError(f"Unsupported search filter: {key}")
    return clauses, params


def event_conditions(options: EventQuery) -> tuple[list[str], list[str]]:
    clauses: list[str] = []
    params: list[str] = []
    if not options.include_details:
        clauses.append(f"kind NOT IN ({DETAIL_KINDS})")
    if options.q:
        clauses.append("search_text LIKE ? ESCAPE '\\'")
        params.append(
            "%" + options.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        )
    if options.lane:
        clauses.append("lane=?")
        params.append(options.lane)
    if options.status:
        clauses.append("status=?")
        params.append(options.status)
    if options.turn:
        clauses.append("display_turn=?")
        params.append(options.turn)
    start, end = time_window(options.after, options.before)
    if start:
        clauses.append("timestamp>=?")
        params.append(start)
    if end:
        clauses.append("timestamp<?")
        params.append(end)
    return clauses, params


def first_line(text: str) -> str | None:
    text = re.sub(r"^\s*<current_datetime>.*?</current_datetime>\s*", "", text, flags=re.S)
    for line in text.splitlines():
        line = re.sub(r"^#{1,6}\s+", "", line.strip())
        line = re.sub(r"[\x00-\x1f\x7f]", "", line)
        if line:
            return line[:119] + "\u2026" if len(line) > 120 else line
    return None


def text_content(value: JsonValue) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for part in value:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                text = part["text"]
                assert isinstance(text, str)
                parts.append(text)
        return "\n".join(parts) if parts else None
    return None


def input_title(event: Event, payload: JsonValue) -> tuple[str, str] | None:
    if event.kind == "inspection.model_file" and isinstance(event.attributes.get("model"), str):
        title = first_line("Model inspection: " + str(event.attributes["model"]))
        return (title, "inspection") if title else None
    if not isinstance(payload, dict):
        return None
    content: str | None = None
    kind = "user_input"
    if event.kind in {"user.message", "eva.turn.user"}:
        content = text_content(payload.get("content"))
    elif event.kind == "model.request" and event.source.type == "openai_proxy":
        messages = payload.get("messages")
        if isinstance(messages, list):
            for message in messages:
                if isinstance(message, dict) and message.get("role") == "user":
                    content = text_content(message.get("content"))
                    if content and first_line(content):
                        break
        if content is None:
            content = text_content(payload.get("prompt", payload.get("input")))
    elif event.kind == "eva.memory.snapshot":
        content = text_content(payload.get("value"))
        kind = "memory"
    title = first_line(content) if content is not None else None
    if title:
        return (
            (first_line("Memory: " + title) or title, kind) if kind == "memory" else (title, kind)
        )
    return None
