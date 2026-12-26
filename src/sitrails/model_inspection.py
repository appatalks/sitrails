"""On-demand GGUF Radar inspections of local model files, recorded as Sitrails evidence."""

from __future__ import annotations

import asyncio
import importlib.metadata
import importlib.util
import json
import logging
import os
import sqlite3
import sys
from collections.abc import Awaitable, Callable, Generator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Literal
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

import anyio
from pydantic import JsonValue

from sitrails.capture import bounded_payload
from sitrails.models import Actor, Event, Evidence, Relationship, Source, now
from sitrails.storage import Store

SUPPORTED_RADAR_VERSION = "0.2.8"
RADAR_DISTRIBUTION = "gguf-radar"
RADAR_MODULE = "gguf_radar"
EVENT_KIND = "inspection.model_file"
SOURCE_TYPE = "gguf_radar"
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 7200.0
MAX_PATH_CHARS = 4096
MAX_TEXT = 2000
MAX_SNIPPET = 1000
MAX_ITEMS = 100
MAX_FOLDER_MODELS = 10_000
MAX_FOLDER_DIRECTORIES = 100_000
VERDICTS = ("CLEAN", "SUSPICIOUS", "MALICIOUS", "ERROR")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
TOKEN_VARIABLES = ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN", "HF_HUB_TOKEN")
EVIDENCE_RATIONALE = (
    "GGUF Radar heuristic static analysis of local file bytes and chat template text. "
    "A finding is not proof of malicious intent and a CLEAN verdict is not a safety guarantee."
)
LINK_RATIONALE = (
    "User-asserted association made in Sitrails. It does not prove that this model file "
    "served the linked Trail."
)
COVERAGE: dict[str, JsonValue] = {
    "checked": [
        "GGUF header, metadata and tensor layout",
        "Bytes past the final tensor (overlays) and alignment slack",
        "Zero-scale quantized blocks for hidden payloads",
        "Chat template text for conditional triggers and risky instructions",
    ],
    "not_checked": [
        "Model weights or behavior when the model runs",
        "Template execution with real conversations",
        "Contents of vocabulary rows for unused tokens",
        "Files other than the selected .gguf file",
    ],
    "note": "Static heuristics only. Re-scan after upgrading GGUF Radar; earlier results are kept.",
}

JobState = Literal["running", "completed", "failed", "cancelled"]


class InspectionError(ValueError):
    pass


class InspectionBusy(RuntimeError):
    pass


class InspectionUnavailable(RuntimeError):
    pass


class RadarFailure(RuntimeError):
    pass


@dataclass(frozen=True)
class RadarRun:
    exit_code: int
    stdout: bytes


Runner = Callable[[Path, float], Awaitable[RadarRun]]


def radar_availability() -> dict[str, JsonValue]:
    base: dict[str, JsonValue] = {"supported_version": SUPPORTED_RADAR_VERSION}
    if importlib.util.find_spec(RADAR_MODULE) is None:
        return {
            **base, "available": False, "version": None,
            "message": "GGUF Radar is not installed. Install the sitrails[radar] extra.",
        }
    try:
        version = importlib.metadata.version(RADAR_DISTRIBUTION)
    except importlib.metadata.PackageNotFoundError:
        version = None
    if version != SUPPORTED_RADAR_VERSION:
        return {
            **base, "available": False, "version": version,
            "message": (
                f"GGUF Radar {version or 'unknown'} is installed; this Sitrails release is "
                f"tested with {SUPPORTED_RADAR_VERSION}. Reinstall the sitrails[radar] extra."
            ),
        }
    return {**base, "available": True, "version": version, "message": "GGUF Radar is ready."}


def resolve_target(raw: str, *, allow_directory: bool = False) -> Path:
    text = raw.strip()
    if not text or len(text) > MAX_PATH_CHARS or "\x00" in text:
        raise InspectionError("Enter the full path to a local .gguf file")
    candidate = Path(text).expanduser()
    if not candidate.is_absolute():
        raise InspectionError("Enter an absolute path to a local .gguf file")
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        raise InspectionError("The model file does not exist or cannot be accessed") from None
    if allow_directory and resolved.is_dir():
        if not os.access(resolved, os.R_OK | os.X_OK):
            raise InspectionError("The model folder is not accessible by Sitrails")
        return resolved
    if not resolved.is_file():
        raise InspectionError("Select a single .gguf file, not a directory or device")
    if resolved.suffix.lower() != ".gguf":
        raise InspectionError("Only .gguf model files can be inspected")
    if not os.access(resolved, os.R_OK):
        raise InspectionError("The model file is not readable by Sitrails")
    return resolved


def folder_entries(root: Path) -> Generator[list[Path], None, None]:
    directories = [root]
    directory_count = 1
    while directories:
        directory = directories.pop()
        try:
            with os.scandir(directory) as entries:
                models: list[Path] = []
                count = 0
                for entry in entries:
                    count += 1
                    if not entry.is_symlink():
                        if entry.is_dir(follow_symlinks=False):
                            directory_count += 1
                            if directory_count > MAX_FOLDER_DIRECTORIES:
                                raise InspectionError("Folder directory limit exceeded")
                            directories.append(Path(entry.path))
                        elif entry.name.lower().endswith(".gguf") and entry.is_file(
                            follow_symlinks=False,
                        ):
                            models.append(Path(entry.path))
                    if count == 128:
                        yield models
                        models = []
                        count = 0
                yield models
        except OSError as exc:
            raise InspectionError(f"Unable to read a model folder: {exc.strerror or exc}") from exc


def validate_folder_target(path: Path) -> None:
    try:
        if path.is_symlink() or path.resolve(strict=True) != path or not path.is_file():
            raise RadarFailure("Model file changed or became a symbolic link before scanning")
        if not os.access(path, os.R_OK):
            raise RadarFailure("Model file is not readable")
    except OSError as exc:
        raise RadarFailure(f"Model file is no longer accessible: {exc.strerror or exc}") from exc


def radar_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    environment = dict(os.environ if base is None else base)
    for name in TOKEN_VARIABLES:
        environment.pop(name, None)
    environment.update({
        "HF_HUB_OFFLINE": "1", "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
    })
    return environment


def radar_command(path: Path) -> list[str]:
    return [
        sys.executable, "-P", "-m", RADAR_MODULE, "scan", "--json", "-", "--no-color",
        "--no-token", "--workers", "1", "--", str(path),
    ]


async def run_radar(
    path: Path, limit_seconds: float, *, max_output: int = MAX_OUTPUT_BYTES,
    command: list[str] | None = None,
) -> RadarRun:
    process = await asyncio.create_subprocess_exec(
        *(command or radar_command(path)),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env=radar_environment(),
    )
    chunks: list[bytes] = []
    size = 0
    try:
        async with asyncio.timeout(limit_seconds):
            assert process.stdout is not None
            while chunk := await process.stdout.read(65536):
                size += len(chunk)
                if size > max_output:
                    raise RadarFailure("GGUF Radar output exceeded the Sitrails limit")
                chunks.append(chunk)
            exit_code = await process.wait()
    except TimeoutError:
        raise RadarFailure(f"GGUF Radar did not finish within {limit_seconds:g} seconds") from None
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    return RadarRun(exit_code, b"".join(chunks))


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise RadarFailure("GGUF Radar report has an unexpected field type")
    return value if len(value) <= limit else value[:limit] + "\u2026"


def _number(value: Any) -> int | float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise RadarFailure("GGUF Radar report has an unexpected field type")
    number: int | float = value
    return number


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise RadarFailure("GGUF Radar report has an unexpected field type")
    return value


def _strings(value: Any, limit: int = MAX_TEXT) -> list[JsonValue]:
    items = _list(value)
    return [_text(item if isinstance(item, str) else json.dumps(item), limit)
            for item in items[:MAX_ITEMS]]


def _finding(item: Any) -> dict[str, JsonValue]:
    if not isinstance(item, dict):
        raise RadarFailure("GGUF Radar template finding is malformed")
    severity = item.get("severity")
    if severity not in SEVERITIES:
        raise RadarFailure("GGUF Radar template finding has an unknown severity")
    return {
        "severity": severity,
        "category": _text(item.get("category"), 200),
        "description": _text(item.get("description")),
        "snippet": _text(item.get("snippet"), MAX_SNIPPET),
        "template_key": _text(item.get("template_key"), 200),
        "trigger_literals": _strings(item.get("trigger_literals"), 200),
        "absent_literals": _strings(item.get("absent_literals"), 200),
        "branch_text": _text(item.get("branch_text"), MAX_SNIPPET),
        "known_template": _text(item.get("known_template"), 200),
    }


def expected_exit_code(verdict: str) -> int:
    return 2 if verdict in {"SUSPICIOUS", "MALICIOUS"} else 1 if verdict == "ERROR" else 0


def normalize_report(stdout: bytes, exit_code: int, path: Path) -> dict[str, JsonValue]:
    try:
        document = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RadarFailure("GGUF Radar did not return a JSON report") from None
    if not isinstance(document, dict) or document.get("tool") != RADAR_DISTRIBUTION:
        raise RadarFailure("GGUF Radar returned an unrecognized report")
    if document.get("version") != SUPPORTED_RADAR_VERSION:
        raise RadarFailure("GGUF Radar report version does not match the supported version")
    results = document.get("results")
    if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
        raise RadarFailure("GGUF Radar report must contain exactly one target result")
    result = results[0]
    verdict = result.get("verdict")
    if verdict not in VERDICTS:
        raise RadarFailure("GGUF Radar report has an unknown verdict")
    if exit_code != expected_exit_code(verdict):
        raise RadarFailure("GGUF Radar exit status does not match its reported verdict")
    if result.get("target") != str(path):
        raise RadarFailure("GGUF Radar report describes a different target")
    files = _list(result.get("files"))
    if len(files) > 1 or (verdict != "ERROR" and len(files) != 1):
        raise RadarFailure("GGUF Radar report must describe the selected file only")
    normalized_files: list[JsonValue] = []
    for item in files:
        if not isinstance(item, dict) or item.get("target") != str(path):
            raise RadarFailure("GGUF Radar report describes a different file")
        if item.get("verdict") not in VERDICTS:
            raise RadarFailure("GGUF Radar file result has an unknown verdict")
        findings = _list(item.get("template_findings"))
        normalized_files.append({
            "verdict": item["verdict"],
            "source_type": _text(item.get("source_type"), 50),
            "file_size": _number(item.get("file_size")),
            "bytes_inspected": _number(item.get("bytes_inspected")),
            "gguf_version": _number(item.get("gguf_version")),
            "architecture": _text(item.get("architecture"), 200),
            "alignment": _number(item.get("alignment")),
            "expected_eof": _number(item.get("expected_eof")),
            "overlay_bytes": _number(item.get("overlay_bytes")),
            "overlay_magic": _strings(item.get("overlay_magic"), 300),
            "overlay_entropy": _number(item.get("overlay_entropy")),
            "slack_nonzero_bytes": _number(item.get("slack_nonzero_bytes")),
            "zero_scale_data_blocks": _number(item.get("zero_scale_data_blocks")),
            "zero_scale_uncompared_blocks": _number(item.get("zero_scale_uncompared_blocks")),
            "partly_unused_data_blocks": _number(item.get("partly_unused_data_blocks")),
            "dead_block_payloads": _number(item.get("dead_block_payloads")),
            "zero_scale_content": _strings(item.get("zero_scale_content"), 300),
            "zero_scale_tensors": _strings(item.get("zero_scale_tensors"), 300),
            "neg_zero_scales": _number(item.get("neg_zero_scales")),
            "duplicate_keys": _strings(item.get("duplicate_keys"), 300),
            "anomalies": _strings(item.get("anomalies")),
            "template_risk_score": _number(item.get("template_risk_score")),
            "template_sha256": _text(item.get("template_sha256"), 64),
            "template_key": _text(item.get("template_key"), 200),
            "template_findings": [_finding(finding) for finding in findings[:MAX_ITEMS]],
            "template_findings_total": len(findings),
            "error": _text(item.get("error")),
        })
    return {
        "radar_version": SUPPORTED_RADAR_VERSION,
        "verdict": verdict,
        "exit_code": exit_code,
        "error": _text(result.get("error")),
        "files": normalized_files,
    }


def _identity(path: Path) -> dict[str, JsonValue] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return {"size": stat.st_size, "mtime_ns": stat.st_mtime_ns}


def _summary(report: dict[str, JsonValue]) -> dict[str, JsonValue]:
    files = report.get("files")
    first = files[0] if isinstance(files, list) and files else {}
    assert isinstance(first, dict)
    findings = first.get("template_findings")
    anomalies = first.get("anomalies")
    highest = next(
        (severity for severity in SEVERITIES if isinstance(findings, list) and any(
            isinstance(finding, dict) and finding.get("severity") == severity
            for finding in findings
        )),
        None,
    )
    return {
        "template_findings": first.get("template_findings_total", 0),
        "highest_template_severity": highest,
        "anomalies": len(anomalies) if isinstance(anomalies, list) else 0,
        "overlay_bytes": first.get("overlay_bytes"),
        "architecture": first.get("architecture"),
    }


@dataclass
class InspectionJob:
    path: Path
    link_trail_id: UUID | None
    job_id: UUID = field(default_factory=uuid4)
    started_at: datetime = field(default_factory=now)
    state: JobState = "running"
    finished_at: datetime | None = None
    verdict: str | None = None
    message: str | None = None
    summary: dict[str, JsonValue] | None = None
    event_id: UUID | None = None
    trail_id: UUID | None = None
    linked: bool = False
    cancel_requested: bool = False

    def describe(self) -> dict[str, JsonValue]:
        return {
            "job_id": str(self.job_id),
            "path": str(self.path),
            "name": self.path.name,
            "state": self.state,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "verdict": self.verdict,
            "message": self.message,
            "summary": self.summary,
            "event_id": str(self.event_id) if self.event_id else None,
            "trail_id": str(self.trail_id) if self.trail_id else None,
            "link_trail_id": str(self.link_trail_id) if self.link_trail_id else None,
            "linked": self.linked,
        }


@dataclass
class FolderInspectionJob:
    path: Path
    link_trail_id: UUID | None
    parallelism: int
    job_id: UUID = field(default_factory=uuid4)
    started_at: datetime = field(default_factory=now)
    state: JobState = "running"
    phase: str = "discovering"
    finished_at: datetime | None = None
    message: str | None = None
    discovered: int = 0
    completed: int = 0
    failed: int = 0
    cancelled: int = 0
    active: dict[UUID, InspectionJob] = field(default_factory=dict)
    results: list[dict[str, JsonValue]] = field(default_factory=list)
    cancel_requested: bool = False

    def describe(self) -> dict[str, JsonValue]:
        return {
            "job_id": str(self.job_id), "path": str(self.path), "name": self.path.name,
            "kind": "folder", "state": self.state, "phase": self.phase,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "message": self.message, "parallelism": self.parallelism,
            "discovered": self.discovered, "completed": self.completed,
            "failed": self.failed, "cancelled": self.cancelled,
            "active": [item.describe() for item in self.active.values()],
            "results": list(self.results), "results_truncated": self.completed > len(self.results),
            "link_trail_id": str(self.link_trail_id) if self.link_trail_id else None,
        }


def inspection_trail(path: Path) -> UUID:
    return uuid5(NAMESPACE_URL, f"sitrails:gguf-radar:{path}")


class ModelInspections:
    def __init__(
        self,
        store: Store,
        *,
        capture_content: Callable[[], bool],
        max_body_bytes: int,
        runner: Runner | None = None,
        availability: Callable[[], dict[str, JsonValue]] = radar_availability,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self.store = store
        self.capture_content = capture_content
        self.max_body_bytes = max_body_bytes
        self.runner: Runner = runner or run_radar
        self.availability = availability
        self.timeout = timeout
        self.job: InspectionJob | FolderInspectionJob | None = None
        self._task: asyncio.Task[None] | None = None
        self._closed = False

    def status(self) -> dict[str, JsonValue]:
        return {
            **self.availability(),
            "coverage": COVERAGE,
            "job": self.job.describe() if self.job else None,
        }

    async def start(
        self, raw_path: str, link_trail_id: UUID | None, parallelism: int = 4,
    ) -> dict[str, JsonValue]:
        if self._closed:
            raise InspectionUnavailable("Sitrails is shutting down")
        if self._task is not None and not self._task.done():
            raise InspectionBusy("Another model inspection is already running")
        availability = self.availability()
        if availability.get("available") is not True:
            raise InspectionUnavailable(str(availability.get("message")))
        path = await anyio.to_thread.run_sync(
            lambda: resolve_target(raw_path, allow_directory=True),
        )
        if link_trail_id is not None and await anyio.to_thread.run_sync(
            self.store.trail, link_trail_id,
        ) is None:
            raise LookupError("Trail not found")
        if self._task is not None and not self._task.done():
            raise InspectionBusy("Another model inspection is already running")
        job: InspectionJob | FolderInspectionJob
        if path.is_dir():
            job = FolderInspectionJob(path, link_trail_id, parallelism)
            task = self._run_folder(job)
        else:
            job = InspectionJob(path, link_trail_id)
            task = self._run(job)
        self.job = job
        self._task = asyncio.create_task(task)
        self._task.add_done_callback(lambda _: self._settle(job))
        # Let the job enter its handler so an early cancel is still recorded.
        await asyncio.sleep(0)
        return job.describe()

    @staticmethod
    def _settle(job: InspectionJob | FolderInspectionJob) -> None:
        if job.state == "running":
            job.state = "cancelled"
            job.message = job.message or "Inspection cancelled before GGUF Radar started"
            job.finished_at = now()

    async def _run_folder(self, job: FolderInspectionJob) -> None:
        entries = folder_entries(job.path)
        paths: list[Path] = []
        try:
            while True:
                pending_chunk = asyncio.create_task(anyio.to_thread.run_sync(next, entries, None))
                try:
                    chunk = await asyncio.shield(pending_chunk)
                except asyncio.CancelledError:
                    await pending_chunk
                    raise
                if chunk is None:
                    break
                paths.extend(chunk)
                job.discovered = len(paths)
                if len(paths) > MAX_FOLDER_MODELS:
                    raise InspectionError(
                        f"Folder contains more than the {MAX_FOLDER_MODELS} model limit; "
                        "no models were scanned"
                    )
                await asyncio.sleep(0)
            job.phase = "scanning"
            if not paths:
                job.message = "No .gguf models found in this folder"
            else:
                pending = iter(paths)

                async def worker() -> None:
                    while not job.cancel_requested:
                        path = next(pending, None)
                        if path is None:
                            return
                        item = InspectionJob(path, job.link_trail_id)
                        job.active[item.job_id] = item
                        await self._run(item, folder_target=True)
                        job.active.pop(item.job_id, None)
                        job.completed += 1
                        job.failed += item.state == "failed"
                        job.cancelled += item.state == "cancelled"
                        job.results.append(item.describe())
                        if len(job.results) > MAX_ITEMS:
                            job.results.pop(0)

                async with asyncio.TaskGroup() as group:
                    for _ in range(min(job.parallelism, len(paths))):
                        group.create_task(worker())
                job.message = (
                    f"Scanned {job.completed} of {job.discovered} models; "
                    f"{job.failed} failed"
                )
            job.state = "failed" if job.failed else "completed"
        except asyncio.CancelledError:
            job.state = "cancelled"
            job.message = (
                f"Scan cancelled; {job.completed} of {job.discovered} models finished or stopped"
            )
        except InspectionError as exc:
            job.state = "failed"
            job.message = str(exc)
        except Exception as exc:
            job.state = "failed"
            job.message = "Folder inspection failed"
            logging.getLogger("sitrails").error(
                "Folder inspection failed (%s)", type(exc).__name__,
            )
        finally:
            entries.close()
            job.phase = "finished"
            job.finished_at = now()

    async def cancel(self) -> dict[str, JsonValue]:
        if self._task is None or self._task.done() or self.job is None:
            raise LookupError("No model inspection is running")
        self.job.cancel_requested = True
        self._task.cancel()
        try:
            await asyncio.wait_for(asyncio.shield(self._task), timeout=10)
        except (asyncio.CancelledError, TimeoutError):
            pass
        return self.job.describe()

    async def close(self) -> None:
        self._closed = True
        if self._task is None or self._task.done():
            return
        if self.job is not None:
            self.job.cancel_requested = True
        self._task.cancel()
        try:
            await asyncio.wait_for(self._task, timeout=10)
        except (asyncio.CancelledError, TimeoutError, Exception):
            pass

    async def _run(self, job: InspectionJob, *, folder_target: bool = False) -> None:
        before = _identity(job.path)
        report: dict[str, JsonValue] | None = None
        state: JobState
        try:
            if folder_target:
                await anyio.to_thread.run_sync(validate_folder_target, job.path)
            run = await self.runner(job.path, self.timeout)
            report = normalize_report(run.stdout, run.exit_code, job.path)
            verdict = report["verdict"]
            assert isinstance(verdict, str)
            job.verdict = verdict
            job.summary = _summary(report)
            state = "failed" if verdict == "ERROR" else "completed"
            job.message = (
                _text(report.get("error")) if verdict == "ERROR"
                else f"GGUF Radar reported {verdict}"
            )
        except asyncio.CancelledError:
            state = "cancelled"
            job.message = "Inspection cancelled"
        except RadarFailure as exc:
            state = "failed"
            job.message = str(exc)
        except Exception as exc:
            state = "failed"
            job.message = "GGUF Radar could not run"
            logging.getLogger("sitrails").error("Model inspection failed (%s)", type(exc).__name__)
        after = _identity(job.path)
        try:
            recording = asyncio.create_task(self._record(job, state, report, before, after))
            try:
                await asyncio.shield(recording)
            except asyncio.CancelledError:
                await recording
        except Exception as exc:
            state = "failed"
            job.message = "The inspection finished but Sitrails could not record it"
            logging.getLogger("sitrails").error(
                "Model inspection recording failed (%s)", type(exc).__name__,
            )
        job.state = state
        job.finished_at = now()

    async def _record(
        self,
        job: InspectionJob,
        state: JobState,
        report: dict[str, JsonValue] | None,
        before: dict[str, JsonValue] | None,
        after: dict[str, JsonValue] | None,
    ) -> None:
        changed = before is None or after is None or before != after
        status: Literal["ok", "error", "cancelled"] = (
            "ok" if state == "completed" else "cancelled" if state == "cancelled" else "error"
        )
        attributes: dict[str, JsonValue] = {
            "agent": "GGUF Radar",
            "model": job.path.name,
            "radar_version": SUPPORTED_RADAR_VERSION,
            "inspection_state": state,
            "verdict": job.verdict,
            "file_size": before.get("size") if before else None,
            "file_changed_during_scan": changed,
            **({"summary": job.summary} if job.summary else {}),
        }
        if report is not None:
            attributes["exit_code"] = report.get("exit_code")
        event = Event(
            trail_id=inspection_trail(job.path),
            timestamp=job.started_at,
            source=Source(type=SOURCE_TYPE, name="GGUF Radar", instance=str(job.path)[:1000]),
            actor=Actor(type="tool", name="GGUF Radar", id=SUPPORTED_RADAR_VERSION),
            kind=EVENT_KIND,
            subject=f"GGUF Radar inspection of {job.path.name}: {job.verdict or state}"[:1000],
            evidence=Evidence(type="interpreted", rationale=EVIDENCE_RATIONALE),
            status=status,
            duration_ms=max((now() - job.started_at).total_seconds() * 1000, 0),
            attributes=attributes,
        )
        payload: JsonValue = {
            "path": str(job.path),
            "state": state,
            "message": job.message,
            "file_before": before,
            "file_after": after,
            "report": report,
            "coverage": COVERAGE,
        }
        event, payload = bounded_payload(
            event, payload, self.capture_content(), self.max_body_bytes,
        )
        relations: list[Relationship] = []
        if job.link_trail_id is not None:
            target = await anyio.to_thread.run_sync(
                self.store.latest_recording_event, job.link_trail_id,
            )
            if target is not None:
                relations.append(Relationship(
                    source_event_id=event.event_id,
                    target_event_id=target,
                    kind="references",
                    evidence=Evidence(type="interpreted", rationale=LINK_RATIONALE),
                ))
        try:
            recorded = await anyio.to_thread.run_sync(
                self.store.append, event, payload, relations,
            )
        except sqlite3.IntegrityError:
            if not relations:
                raise
            relations = []
            recorded = await anyio.to_thread.run_sync(self.store.append, event, payload, [])
        job.event_id = recorded.event_id
        job.trail_id = recorded.trail_id
        job.linked = bool(relations)
