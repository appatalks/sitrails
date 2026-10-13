from __future__ import annotations

import logging
import os
import sqlite3
import sys
import time
from collections.abc import Callable
from pathlib import Path
from uuid import UUID

from pydantic import JsonValue

from sitrails.capture import CaptureFormatError
from sitrails.copilot import MAX_FILES, CollectorState, CopilotAdapter
from sitrails.models import TrailImport, now
from sitrails.redaction import sanitize
from sitrails.storage import Store

logger = logging.getLogger("sitrails")
RECENT_SECONDS = 300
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
        for directory in root.iterdir():
            children.append(directory)
            if len(children) > MAX_DISCOVERY_ENTRIES:
                raise ValueError("Discovery root exceeds the 10000-entry limit")
        for directory in sorted(children):
            if directory.is_symlink() or not directory.is_dir():
                continue
            candidate = directory / "chatSessions"
            if candidate.is_dir() and not candidate.is_symlink():
                result.append(candidate)
            elif (directory / "events.jsonl").is_file():
                result.append(directory)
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
        self._partials: set[Path] = set()
        self._failures: dict[Path, str] = {}

    def scan(self) -> None:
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
            self.state.files = len(paths)
            if self.since is not None:
                eligible = []
                for path in paths:
                    if path.stat().st_mtime >= self.since or path in self._signatures:
                        eligible.append(path)
                paths = eligible
                self.state.files = len(paths)
            current = set(paths)
            for vanished in (
                set(self._signatures) | set(self._failures) | self._partials
            ) - current:
                self._signatures.pop(vanished, None)
                self._failures.pop(vanished, None)
                self._partials.discard(vanished)
            for path in sorted(paths):
                try:
                    info = path.stat()
                    signature = (info.st_mtime_ns, info.st_size)
                    if self._signatures.get(path) == signature:
                        continue
                    batch, partial = self.adapter.load(path)
                    self.state.imported_events += self.store.import_session(batch)
                    if self.on_session_update is not None:
                        self.on_session_update(batch)
                    after = path.stat()
                    if (after.st_mtime_ns, after.st_size) == signature:
                        self._signatures[path] = signature
                    self._failures.pop(path, None)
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
            self.state.status = (
                "degraded"
                if self._failures
                else ("waiting_for_write" if self._partials else "watching")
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
                "errors": [message for message in self.state.errors],
                "last_scan": self.last_scan,
                "poll_seconds": 2,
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
        for directory in sorted(directories):
            try:
                if directory not in self.collectors:
                    source = directory.resolve()
                    home = self.store.home.resolve()
                    if home == source or home.is_relative_to(source) or source.is_relative_to(home):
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
                collector.scan()
                self.state.imported_events += collector.state.imported_events - before
                errors.extend(collector.state.errors)
            except (OSError, ValueError) as exc:
                errors.append(f"Unable to watch a discovered source ({type(exc).__name__})")
                logger.warning("Copilot source discovery failed (%s)", type(exc).__name__)
        self.state.files = sum(c.state.files for c in self.collectors.values())
        self.state.partial_files = sum(c.state.partial_files for c in self.collectors.values())
        self.state.errors = sorted(set(errors))[:20]
        self.state.status = (
            "degraded"
            if errors
            else (
                "waiting_for_write"
                if self.state.partial_files
                else ("watching" if self.state.files else "searching")
            )
        )
        self.last_scan = now().isoformat()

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
                "errors": [message for message in self.state.errors],
                "last_scan": self.last_scan,
                "poll_seconds": 2,
                "recent_seconds": RECENT_SECONDS,
            }
        ).value
        assert isinstance(value, dict)
        return value
