from __future__ import annotations

import logging
import os
import sqlite3
import stat
import sys
import time
from collections.abc import Callable
from contextlib import nullcontext
from pathlib import Path
from uuid import UUID

from pydantic import JsonValue

from sitrails.capture import CaptureFormatError
from sitrails.copilot import (
    MAX_FILES,
    MAX_SESSION_AGE_DAYS,
    MAX_SESSION_AGE_SECONDS,
    CollectorState,
    CopilotAdapter,
)
from sitrails.models import TrailImport, now
from sitrails.native_tail import NativeTailer
from sitrails.redaction import sanitize
from sitrails.sdk_tail import ANCHOR_BYTES, SDKJSONLTailer, checkpoint_key, fingerprint
from sitrails.storage import Store

logger = logging.getLogger("sitrails")
RECENT_SECONDS = 300
IDLE_POLL_SECONDS = 60.0
MAX_DISCOVERY_ENTRIES = 10000


def validate_directory(path: Path) -> Path:
    if path.is_symlink() or not path.is_dir():
        raise ValueError("Copilot source must be an existing, non-symlinked directory")
    path = path.resolve()
    if path.name != "chatSessions" and not (path / "events.jsonl").is_file():
        raise ValueError("Choose a chatSessions directory or an SDK session with events.jsonl")
    return path


def discovery_roots() -> list[Path]:
    home = Path.home()
    if sys.platform == "win32":
        base = Path(os.getenv("APPDATA", str(home / "AppData/Roaming")))
        roots = [base / name / "User/workspaceStorage" for name in ("Code", "Code - Insiders")]
    elif sys.platform == "darwin":
        roots = [
            home / "Library/Application Support" / name / "User/workspaceStorage"
            for name in ("Code", "Code - Insiders")
        ]
    else:
        base = Path(os.getenv("XDG_CONFIG_HOME", str(home / ".config")))
        roots = [base / name / "User/workspaceStorage" for name in ("Code", "Code - Insiders")]
    roots.append(home / ".copilot/session-state")
    return roots


def discover_directories(roots: list[Path] | None = None) -> list[Path]:
    result: list[Path] = []
    for root in discovery_roots() if roots is None else roots:
        if root.is_symlink():
            raise ValueError("Symlinked discovery roots are not supported")
        if not root.is_dir():
            continue
        children = []
        with os.scandir(root) as entries:
            for entry in entries:
                children.append(entry)
                if len(children) > MAX_DISCOVERY_ENTRIES:
                    raise ValueError("Discovery root exceeds the 10000-entry limit")
        for directory in sorted(children, key=lambda entry: entry.name):
            if directory.is_symlink() or not directory.is_dir(follow_symlinks=False):
                continue
            source = Path(directory.path)
            candidate = source / "chatSessions"
            if candidate.is_dir() and not candidate.is_symlink():
                result.append(candidate)
            elif (source / "events.jsonl").is_file():
                result.append(source)
            if len(result) > MAX_FILES:
                raise ValueError("Too many session directories; select a source manually")
    return result


class CopilotCollector:
    def __init__(
        self,
        directory: Path,
        store: Store,
        capture_content: bool,
        max_body_bytes: int,
        since: float | None = None,
        on_session_update: Callable[[TrailImport], None] | None = None,
        capture_reasoning: bool = False,
    ):
        self.directory = validate_directory(directory)
        self.store = store
        self.adapter = CopilotAdapter(
            self.directory,
            capture_content,
            max_body_bytes,
            capture_reasoning,
        )
        self.sdk_mode = (self.directory / "events.jsonl").is_file()
        self.on_session_update = on_session_update
        self.since = since
        self.state = CollectorState()
        self.last_scan: str | None = None
        self._signatures: dict[Path, tuple[int, int]] = {}
        self._temporary_native_markers: dict[Path, dict[str, JsonValue] | None] = {}
        self._temporary_native_suppressed: set[Path] = set()
        self._partials: set[Path] = set()
        self._failures: dict[Path, str] = {}
        self._coverage_gaps: dict[Path, int] = {}
        self._backlogs: set[Path] = set()
        self._tailer = SDKJSONLTailer(store, self.adapter) if self.sdk_mode else None
        self._native_tailer = NativeTailer(store, self.adapter) if not self.sdk_mode else None

    def scan(self, *, checkpoint_db: sqlite3.Connection | None = None) -> None:
        with self.store._temporary_policy_lock:
            self._scan(checkpoint_db=checkpoint_db)

    def _scan(self, *, checkpoint_db: sqlite3.Connection | None = None) -> None:
        try:
            if self.directory.is_symlink() or not self.directory.is_dir():
                raise CaptureFormatError("Selected source directory is missing or symlinked")
            if self.sdk_mode:
                paths = [self.directory / "events.jsonl"]
            else:
                paths = []
                for path in self.directory.iterdir():
                    if path.suffix not in {".json", ".jsonl"}:
                        continue
                    try:
                        UUID(path.stem)
                    except ValueError:
                        continue
                    paths.append(path)
                    if len(paths) > MAX_FILES:
                        raise CaptureFormatError("Source exceeds the 1000-file scan limit")
                # VS Code prefers the mutation log when both formats exist.
                logged = {path.stem for path in paths if path.suffix == ".jsonl"}
                paths = [p for p in paths if p.suffix == ".jsonl" or p.stem not in logged]
            cutoff = time.time() - MAX_SESSION_AGE_SECONDS
            eligible = []
            for path in paths:
                modified = path.stat(follow_symlinks=False).st_mtime
                if modified < cutoff:
                    continue
                if self.since is None or (
                    modified >= self.since or path in self._signatures
                    or self.store.source_checkpoint(
                        checkpoint_key(path), db=checkpoint_db,
                    ) is not None
                ):
                    eligible.append(path)
            paths = eligible
            self.state.files = len(paths)
            current = set(paths)
            for vanished in (
                set(self._signatures) | set(self._failures) | set(self._coverage_gaps)
                | self._partials | self._backlogs
            ) - current:
                self._signatures.pop(vanished, None)
                self._failures.pop(vanished, None)
                self._coverage_gaps.pop(vanished, None)
                self._partials.discard(vanished)
                self._backlogs.discard(vanished)
                self._temporary_native_markers.pop(vanished, None)
                self._temporary_native_suppressed.discard(vanished)
                if self._native_tailer is not None:
                    self._native_tailer.forget(vanished)
            for path in sorted(paths):
                try:
                    info = path.stat()
                    signature = (info.st_mtime_ns, info.st_size)
                    marker_key = "temporary-native:" + checkpoint_key(path)
                    marker: dict[str, JsonValue] = {
                        "device": info.st_dev, "inode": info.st_ino,
                        "modified": info.st_mtime_ns, "size": info.st_size,
                        "policy": [self.adapter.capture_content, self.adapter.capture_reasoning,
                                   self.adapter.max_body_bytes],
                    }
                    if self._native_tailer is not None and not self.store.audit_trails_enabled:
                        descriptor = os.open(
                            path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                            | getattr(os, "O_NONBLOCK", 0),
                        )
                        with os.fdopen(descriptor, "rb") as handle:
                            current_info = os.fstat(handle.fileno())
                            if not stat.S_ISREG(current_info.st_mode) or (
                                current_info.st_dev, current_info.st_ino,
                                current_info.st_mtime_ns, current_info.st_size,
                            ) != (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size):
                                raise CaptureFormatError("Native source changed before scanning")
                            anchor_size = min(ANCHOR_BYTES, info.st_size)
                            marker["prefix_hash"] = fingerprint(handle, 0, anchor_size)
                            marker["tail_hash"] = fingerprint(
                                handle, info.st_size - anchor_size, anchor_size,
                            )
                        if path not in self._temporary_native_markers:
                            self._temporary_native_markers[path] = self.store.source_checkpoint(
                                marker_key, db=checkpoint_db,
                            )
                            if self._temporary_native_markers[path] == marker:
                                self._temporary_native_suppressed.add(path)
                        if path in self._temporary_native_suppressed:
                            if self._temporary_native_markers[path] == marker:
                                self._signatures[path] = signature
                                continue
                            self._temporary_native_suppressed.discard(path)
                    if (
                        self._signatures.get(path) == signature
                        and path not in self._backlogs and self._tailer is None
                        and self._native_tailer is None
                    ):
                        continue
                    if self._tailer is not None:
                        before = self._tailer.imported_events
                        batch, partial = self._tailer.scan(path)
                        self.state.imported_events += self._tailer.imported_events - before
                        if self._tailer.backlog:
                            self._backlogs.add(path)
                        else:
                            self._backlogs.discard(path)
                    else:
                        assert self._native_tailer is not None
                        before = self._native_tailer.imported_events
                        batch, partial = self._native_tailer.scan(path)
                        self.state.imported_events += self._native_tailer.imported_events - before
                        if self._native_tailer.backlog:
                            self._backlogs.add(path)
                        else:
                            self._backlogs.discard(path)
                    if self._native_tailer is not None and batch is not None:
                        batch = self.store.filter_temporary_native_preview(batch)
                    if self.on_session_update is not None and batch is not None:
                        self.on_session_update(batch)
                    if self._tailer is not None and batch is not None:
                        self._tailer.acknowledge_update()
                    if self._native_tailer is not None and batch is not None:
                        self._native_tailer.acknowledge_update(path)
                    after = path.stat()
                    if (after.st_mtime_ns, after.st_size) == signature:
                        self._signatures[path] = signature
                        if (
                            self._native_tailer is not None and not self.store.audit_trails_enabled
                            and not partial and path not in self._backlogs
                            and not self._native_tailer.gaps
                        ):
                            with self.store.connection() as db:
                                self.store._checkpoint(db, (marker_key, marker))
                            self._temporary_native_markers[path] = marker
                    self._failures.pop(path, None)
                    if self._tailer is not None and self._tailer.gaps:
                        message = (
                            f"{self._tailer.gaps} SDK capture gaps recorded; "
                            "see recorded capture gaps"
                        )
                        if message not in self.state.errors:
                            logger.warning("Copilot collection: %s", message)
                        self._failures[path] = message
                    if self._native_tailer is not None:
                        gaps = self._native_tailer.gaps
                        if gaps and self._coverage_gaps.get(path) != gaps:
                            logger.warning(
                                "Copilot coverage: %s native capture gaps recorded", gaps
                            )
                        self._coverage_gaps[path] = gaps
                    if partial:
                        self._partials.add(path)
                    else:
                        self._partials.discard(path)
                except (OSError, ValueError, sqlite3.Error) as exc:
                    message = (
                        str(exc)
                        if isinstance(exc, CaptureFormatError)
                        else (f"Unable to read or persist session ({type(exc).__name__})")
                    )
                    if self._failures.get(path) != message:
                        logger.warning("Copilot collection: %s", message)
                    self._failures[path] = message
            self.state.errors = sorted(set(self._failures.values()))[:20]
            self.state.partial_files = len(self._partials)
            self.state.backlog_files = len(self._backlogs)
            self.state.status = (
                "degraded"
                if self._failures
                else (
                    "waiting_for_write" if self._partials
                    else "catching_up" if self._backlogs else "watching"
                )
            )
        except (OSError, ValueError, sqlite3.Error) as exc:
            message = (
                str(exc)
                if isinstance(exc, CaptureFormatError)
                else (f"Unable to scan source ({type(exc).__name__})")
            )
            logger.warning("Copilot collection: %s", message)
            self.state.status = "degraded"
            self.state.errors = [message]
        self.last_scan = now().isoformat()

    @property
    def coverage_gaps(self) -> int:
        return sum(self._coverage_gaps.values())

    def disclosure(self) -> dict[str, JsonValue]:
        value = sanitize(
            {
                "enabled": True,
                "mode": "explicit",
                "directory": str(self.directory),
                "status": self.state.status,
                "files": self.state.files,
                "imported_events": self.state.imported_events,
                "partial_files": self.state.partial_files,
                "backlog_files": self.state.backlog_files,
                "errors": [message for message in self.state.errors],
                "coverage_gaps": self.coverage_gaps,
                "coverage_warnings": [
                    f"{self.coverage_gaps} native capture gaps recorded; see recorded capture gaps"
                ] if self.coverage_gaps else [],
                "last_scan": self.last_scan,
                "poll_seconds": IDLE_POLL_SECONDS,
            }
        ).value
        assert isinstance(value, dict)
        return dict(value)


class AutomaticCopilotCollector:
    def __init__(
        self,
        store: Store,
        capture_content: bool,
        max_body_bytes: int,
        on_session_update: Callable[[TrailImport], None] | None = None,
        capture_reasoning: bool = False,
    ):
        self.store = store
        self.capture_content = capture_content
        self.max_body_bytes = max_body_bytes
        self.on_session_update = on_session_update
        self.capture_reasoning = capture_reasoning
        self.roots = discovery_roots()
        self.since = time.time() - RECENT_SECONDS
        self.state = CollectorState()
        self.last_scan: str | None = None
        self.directories_found = 0
        self.collectors: dict[Path, CopilotCollector] = {}

    def scan(self) -> None:
        errors: list[str] = []
        directories: set[Path] = set()
        for root in self.roots:
            try:
                directories.update(discover_directories([root]))
            except (OSError, ValueError) as exc:
                errors.append(f"Unable to discover a Copilot store ({type(exc).__name__})")
                logger.warning("Copilot discovery failed (%s)", type(exc).__name__)
        if len(directories) > MAX_FILES:
            self.state.status = "degraded"
            self.state.errors = ["Automatic discovery exceeds the 1000-directory limit"]
            self.last_scan = now().isoformat()
            return
        self.directories_found = len(directories)
        for vanished in set(self.collectors) - directories:
            self.collectors.pop(vanished)
        try:
            with (self.store.connection() if directories else nullcontext()) as checkpoint_db:
                for directory in sorted(directories):
                    try:
                        if directory not in self.collectors:
                            source = directory.resolve()
                            home = self.store.home.resolve()
                            if (
                                home == source or home.is_relative_to(source)
                                or source.is_relative_to(home)
                            ):
                                raise ValueError("Recorder storage overlaps a discovered source")
                            self.collectors[directory] = CopilotCollector(
                                directory,
                                self.store,
                                self.capture_content,
                                self.max_body_bytes,
                                self.since,
                                self.on_session_update,
                                self.capture_reasoning,
                            )
                        collector = self.collectors[directory]
                        before = collector.state.imported_events
                        collector.scan(checkpoint_db=checkpoint_db)
                        self.state.imported_events += collector.state.imported_events - before
                        errors.extend(collector.state.errors)
                    except (OSError, ValueError) as exc:
                        errors.append(f"Unable to watch a discovered source ({type(exc).__name__})")
                        logger.warning("Copilot source discovery failed (%s)", type(exc).__name__)
        except (OSError, sqlite3.Error) as exc:
            errors.append(f"Unable to read Copilot checkpoints ({type(exc).__name__})")
            logger.warning("Copilot checkpoint discovery failed (%s)", type(exc).__name__)
        self.state.files = sum(c.state.files for c in self.collectors.values())
        self.state.partial_files = sum(c.state.partial_files for c in self.collectors.values())
        self.state.backlog_files = sum(c.state.backlog_files for c in self.collectors.values())
        self.state.errors = sorted(set(errors))[:20]
        self.state.status = (
            "degraded"
            if errors
            else (
                "waiting_for_write"
                if self.state.partial_files
                else (
                    "catching_up" if self.state.backlog_files
                    else "watching" if self.state.files else "searching"
                )
            )
        )
        self.last_scan = now().isoformat()

    @property
    def coverage_gaps(self) -> int:
        return sum(collector.coverage_gaps for collector in self.collectors.values())

    def disclosure(self) -> dict[str, JsonValue]:
        sources: list[JsonValue] = [
            collector.disclosure()
            for collector in self.collectors.values()
            if collector.state.files or collector.state.errors
        ]
        value = sanitize(
            {
                "enabled": True,
                "mode": "automatic",
                "status": self.state.status,
                "search_roots": [str(root) for root in self.roots],
                "directories_found": self.directories_found,
                "sources": sources,
                "files": self.state.files,
                "imported_events": self.state.imported_events,
                "partial_files": self.state.partial_files,
                "backlog_files": self.state.backlog_files,
                "errors": [message for message in self.state.errors],
                "coverage_gaps": self.coverage_gaps,
                "coverage_warnings": [
                    f"{self.coverage_gaps} native capture gaps recorded; see recorded capture gaps"
                ] if self.coverage_gaps else [],
                "last_scan": self.last_scan,
                "poll_seconds": IDLE_POLL_SECONDS,
                "recent_seconds": RECENT_SECONDS,
                "max_session_age_days": MAX_SESSION_AGE_DAYS,
            }
        ).value
        assert isinstance(value, dict)
        return value
