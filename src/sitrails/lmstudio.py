from __future__ import annotations

import asyncio
import logging
import shutil
import sqlite3
import time
from functools import partial
from uuid import NAMESPACE_URL, uuid5

import anyio
import httpx
from pydantic import JsonValue

from sitrails.capture import (
    CaptureFormatError,
    bounded_payload,
    object_value,
    string_value,
    timestamp,
)
from sitrails.models import Actor, Event, Evidence, Source, TrailImport, now
from sitrails.redaction import parse_json, sanitize
from sitrails.storage import Store

logger = logging.getLogger("sitrails")

PROBE_BASE_SECONDS = 60.0
PROBE_MAX_SECONDS = 300.0


def normalize_diagnostic(
    record: JsonValue,
    endpoint: str,
    capture_content: bool,
    max_body_bytes: int,
) -> tuple[Event, JsonValue]:
    item = object_value(record)
    data = object_value(item.get("data"))
    kind = data.get("type")
    if kind not in {"llm.prediction.input", "llm.prediction.output"}:
        raise CaptureFormatError("Unsupported LM Studio diagnostic event")
    model = string_value(data.get("modelIdentifier"))
    at = timestamp(item.get("timestamp"))
    field = "input" if kind == "llm.prediction.input" else "output"
    content = data.get(field)
    if not isinstance(content, str):
        raise CaptureFormatError("LM Studio diagnostic content is missing")
    trail = uuid5(NAMESPACE_URL, f"sitrails:lmstudio:{endpoint}:{model}:{at.date()}")
    attributes: dict[str, JsonValue] = {
        "agent": "LM Studio",
        "model": model,
        "model_evidence": "reported",
        "timestamp_source": "lmstudio_diagnostics",
        "diagnostic_type": kind,
        "grouping": "model_and_UTC_day_not_request",
        "format": "formatted_model_io",
        "request_identity": "not_provided",
        "token_stream": False,
    }
    if isinstance(data.get("stats"), dict):
        attributes["stats"] = data["stats"]
        attributes["stats_evidence"] = "reported"
    event = Event(
        trail_id=trail,
        timestamp=at,
        source=Source(type="lmstudio_diagnostics", name="LM Studio diagnostics", instance=endpoint),
        actor=Actor(type="model", name=model),
        kind="model.request" if field == "input" else "model.response",
        subject=f"LM Studio model {field}",
        evidence=Evidence(type="reported"),
        attributes=attributes,
    )
    return bounded_payload(event, {field: content}, capture_content, max_body_bytes)


class LMStudioCollector:
    def __init__(
        self,
        store: Store,
        client: httpx.AsyncClient,
        port: int,
        capture_content: bool,
        max_body_bytes: int,
    ):
        self.store = store
        self.client = client
        self.port = port
        self.endpoint = f"http://127.0.0.1:{port}"
        self.capture_content = capture_content
        self.max_body_bytes = max_body_bytes
        self.status = "searching"
        self.errors: list[str] = []
        self.imported_events = 0
        self.dropped_records = 0
        self.endpoints: list[JsonValue] = []
        self.process: asyncio.subprocess.Process | None = None
        self.reader: asyncio.Task[None] | None = None
        self.diagnostics_expected = False
        self.last_check: str | None = None
        self.line_limit = max_body_bytes * 6 + 65536
        self.probe_failures = 0
        self.probe_wait = 0.0

    def _back_off_probe(self) -> None:
        self.probe_failures += 1
        self.probe_wait = time.monotonic() + min(
            PROBE_BASE_SECONDS * 2 ** (self.probe_failures - 1),
            PROBE_MAX_SECONDS,
        )

    def reset_probe_backoff(self) -> None:
        self.probe_failures = 0
        self.probe_wait = 0.0

    @property
    def capturing(self) -> bool:
        return (
            self.process is not None
            and self.process.returncode is None
            and self.reader is not None
            and not self.reader.done()
        )

    async def small_json(self, url: str) -> tuple[int, JsonValue]:
        async with self.client.stream("GET", url, timeout=1) as response:
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                raw.extend(chunk)
                if len(raw) > 65536:
                    raise CaptureFormatError("Local endpoint discovery response exceeds 64 KiB")
            if response.status_code >= 400:
                return response.status_code, None
            return response.status_code, parse_json(bytes(raw))

    async def discover_endpoints(self) -> None:
        endpoints: list[JsonValue] = []
        for port in sorted({self.port, 8080, 11434}):
            base = f"http://127.0.0.1:{port}"
            try:
                code, body = await self.small_json(base + "/v1/models")
                if code in {401, 403}:
                    endpoints.append(
                        {"endpoint": base, "status": "authentication_required", "capturing": False}
                    )
                elif isinstance(body, dict) and isinstance(body.get("data"), list):
                    entries = body["data"]
                    assert isinstance(entries, list)
                    models: list[JsonValue] = []
                    for item in entries[:20]:
                        model = item.get("id") if isinstance(item, dict) else None
                        if isinstance(model, str):
                            models.append(model[:200])
                    endpoints.append(
                        {
                            "endpoint": base,
                            "status": "available",
                            "models": models,
                            "classification": "OpenAI-compatible model listing (reported)",
                            "capturing": base == self.endpoint and self.capturing,
                            "coverage": "diagnostics"
                            if base == self.endpoint and self.capturing
                            else "not_captured",
                        }
                    )
            except httpx.ConnectError:
                continue
            except (httpx.HTTPError, ValueError, UnicodeError, RecursionError) as exc:
                endpoints.append(
                    {
                        "endpoint": base,
                        "status": "probe_failed",
                        "capturing": False,
                        "error": type(exc).__name__,
                    }
                )
        self.endpoints = endpoints

    async def tick(self) -> None:
        self.last_check = now().isoformat()
        if self.process is not None:
            self.diagnostics_expected = True
        if self.process is not None and (
            self.process.returncode is not None or (self.reader is not None and self.reader.done())
        ):
            self.errors = [f"LM Studio diagnostic subscription exited ({self.process.returncode})"]
            self.status = "degraded"
            await self.close()
        if self.process is None:
            if self.probe_failures and time.monotonic() < self.probe_wait:
                await self.discover_endpoints()
                return
            try:
                code, greeting = await self.small_json(self.endpoint + "/lmstudio-greeting")
                available = (
                    code == 200 and isinstance(greeting, dict) and greeting.get("lmstudio") is True
                )
            except httpx.ConnectError:
                available = False
            except (httpx.HTTPError, ValueError, UnicodeError, RecursionError) as exc:
                self.errors = [f"Unable to inspect LM Studio endpoint ({type(exc).__name__})"]
                self.status = "degraded" if self.diagnostics_expected else "not_monitoring"
                self._back_off_probe()
                await self.discover_endpoints()
                return
            if not available:
                self._back_off_probe()
                self.status = "degraded" if self.diagnostics_expected else "not_running"
                self.errors = (
                    self.errors or ["Expected LM Studio diagnostics endpoint is unavailable"]
                    if self.diagnostics_expected
                    else []
                )
            else:
                self.reset_probe_backoff()
                self.diagnostics_expected = True
                executable = shutil.which("lms")
                if executable is None:
                    self.status = "missing_cli"
                    self.errors = ["LM Studio is available but its lms CLI is not installed"]
                else:
                    try:
                        self.process = await asyncio.create_subprocess_exec(
                            executable,
                            "log",
                            "stream",
                            "--source",
                            "model",
                            "--json",
                            "--port",
                            str(self.port),
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.DEVNULL,
                        )
                        self.reader = asyncio.create_task(self.read_stream())
                        self.status = "subscribed"
                        self.errors = []
                    except OSError as exc:
                        self.status = "degraded"
                        self.errors = [
                            f"Unable to start diagnostic subscription ({type(exc).__name__})"
                        ]
        await self.discover_endpoints()

    def record(self, raw: bytes) -> None:
        event, payload = normalize_diagnostic(
            parse_json(raw),
            self.endpoint,
            self.capture_content,
            self.max_body_bytes,
        )
        existing = self.store.recording_trail(event.trail_id)
        count = int(str(existing["request_count"])) if existing else 0
        start = timestamp(str(existing["started_at"])) if existing else event.timestamp
        end = (
            max(timestamp(str(existing["last_activity"])), event.timestamp)
            if existing
            else event.timestamp
        )
        self.imported_events += self.store.import_session(
            TrailImport(
                event.trail_id,
                [(event, payload)],
                [],
                "ok",
                count + int(event.kind == "model.request"),
                event.actor.name,
                start,
                end,
            )
        )

    async def consume(self, raw: bytes) -> None:
        try:
            await anyio.to_thread.run_sync(partial(self.record, raw))
        except (ValueError, OSError, sqlite3.Error, UnicodeError, RecursionError) as exc:
            await self.gap(f"Diagnostic record could not be captured ({type(exc).__name__})")
            logger.warning("LM Studio diagnostic record omitted (%s)", type(exc).__name__)

    async def gap(self, message: str) -> None:
        self.dropped_records += 1
        self.status = "degraded"
        self.errors = [message]
        at = now()
        event = Event(
            trail_id=uuid5(NAMESPACE_URL, f"sitrails:lmstudio:gaps:{self.endpoint}:{at.date()}"),
            source=Source(
                type="lmstudio_diagnostics", name="LM Studio capture", instance=self.endpoint
            ),
            actor=Actor(type="system", name="Sitrails"),
            kind="capture.gap",
            subject=message,
            timestamp=at,
            status="error",
            evidence=Evidence(type="observed"),
            attributes={"agent": "LM Studio", "model": "Capture gaps", "capture": "omitted"},
        )
        batch = TrailImport(
            event.trail_id,
            [(event, None)],
            [],
            "error",
            0,
            "Capture gaps",
            at,
            at,
        )
        try:
            await anyio.to_thread.run_sync(partial(self.store.import_session, batch))
        except (OSError, ValueError, sqlite3.Error) as exc:
            logger.error("Diagnostic capture gap could not be persisted (%s)", type(exc).__name__)

    async def read_stream(self) -> None:
        try:
            await self._read_stream()
        except OSError as exc:
            await self.gap(f"Diagnostic stream read failed ({type(exc).__name__})")
            logger.warning("LM Studio diagnostic stream failed (%s)", type(exc).__name__)

    async def _read_stream(self) -> None:
        assert self.process is not None and self.process.stdout is not None
        buffer = bytearray()
        oversized = False
        while chunk := await self.process.stdout.read(8192):
            for fragment in chunk.splitlines(keepends=True):
                if not oversized:
                    if len(buffer) + len(fragment) > self.line_limit:
                        buffer.clear()
                        oversized = True
                    else:
                        buffer.extend(fragment)
                if fragment.endswith(b"\n"):
                    if oversized:
                        await self.gap("Diagnostic JSON record exceeded the bounded capture limit")
                    elif buffer.strip():
                        await self.consume(bytes(buffer))
                    buffer.clear()
                    oversized = False
        if buffer or oversized:
            await self.gap("Diagnostic stream ended with an incomplete record")

    async def close(self) -> None:
        process = self.process
        if process is not None:
            if process.returncode is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(process.wait(), timeout=3)
                except TimeoutError:
                    process.kill()
                    await process.wait()
            if self.reader is not None:
                await self.reader
        self.process = None
        self.reader = None

    def disclosure(self) -> dict[str, JsonValue]:
        value = sanitize(
            {
                "enabled": True,
                "status": self.status,
                "capturing": self.capturing,
                "endpoint": self.endpoint,
                "imported_events": self.imported_events,
                "dropped_records": self.dropped_records,
                "errors": [message for message in self.errors],
                "last_check": self.last_check,
                "detected_endpoints": self.endpoints,
                "scope": "Formatted model inputs and completed outputs, across LM Studio clients",
                "limitations": (
                    "No prediction IDs or per-token output; daily grouping is not causation"
                ),
                "system_interception": (
                    "Not enabled; detected non-LM Studio endpoints are not captured"
                ),
            }
        ).value
        assert isinstance(value, dict)
        return value
