from __future__ import annotations

import asyncio
import logging
import secrets
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from functools import partial
from importlib.resources import files
from itertools import islice
from typing import TYPE_CHECKING, Annotated
from uuid import UUID, uuid4

import anyio
import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from pydantic import JsonValue, ValidationError
from starlette.background import BackgroundTask
from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sitrails import __version__
from sitrails.agent_glass import AgentGlass
from sitrails.autostart import LoginSettings, LoginStartup
from sitrails.capture import CaptureFormatError
from sitrails.cli_sessions import (
    McpInventoryScanner,
    claude_code_collector,
    codex_collector,
    gemini_cli_collector,
)
from sitrails.collector import IDLE_POLL_SECONDS, AutomaticCopilotCollector, CopilotCollector
from sitrails.config import Settings
from sitrails.eva import EvaCollector
from sitrails.lmstudio import LMStudioCollector
from sitrails.model_inspection import (
    InspectionBusy,
    InspectionError,
    InspectionUnavailable,
    ModelInspections,
)
from sitrails.models import (
    AlertPatternPreview,
    AlertQuery,
    AlertReview,
    AlertRuleBundle,
    EventQuery,
    ModelInspectionRequest,
    MonitoringQuery,
    MonitoringUrlQuery,
    PricingOverrides,
    TrailQuery,
    UserPreferences,
)
from sitrails.monitoring import Monitoring
from sitrails.notifications import desktop_notifier
from sitrails.pi import PiCollector
from sitrails.pi_stream import PiLiveReceiver, publish_connection, remove_connection
from sitrails.proxy import Recorder
from sitrails.redaction import parse_json, pattern_signature, sanitize, validate_ignore_pattern
from sitrails.s3_credentials import KeyringUnavailable, S3Credentials, S3CredentialStore
from sitrails.s3_forwarding import S3DependencyUnavailable, S3Forwarder
from sitrails.startup import StartupManager, StartupSettings
from sitrails.storage import MAX_EXPIRED_METRICS_PER_PASS, Store
from sitrails.threats import (
    candidate_ignore_status,
    effective_redactions,
    secret_signal_categories,
)
from sitrails.updater import UpdateError, check_for_updates
from sitrails.vscode_usage import VSCodeUsageCollector

if TYPE_CHECKING:
    from sitrails.otel import CopilotOTelCollector
    from sitrails.otel_metrics import CopilotOTelMetricsCollector

HOUSEKEEPING_INTERVAL_SECONDS = 2.0
RETENTION_INTERVAL_SECONDS = 60.0
IDLE_BACKOFF_AFTER_QUIET_CYCLES = 3
IDLE_BACKOFF_MAX_SECONDS = 300.0


class IdleBackoff:
    """Extends the idle poll interval while scan cycles report no changes."""

    def __init__(self) -> None:
        self.sleep = IDLE_POLL_SECONDS
        self.quiet = 0

    def observe(self, changed: bool) -> float:
        """Record an idle cycle result and return the next poll interval."""
        if changed:
            self.quiet = 0
            self.sleep = IDLE_POLL_SECONDS
        else:
            self.quiet += 1
            if self.quiet >= IDLE_BACKOFF_AFTER_QUIET_CYCLES:
                self.sleep = min(self.sleep * 2, IDLE_BACKOFF_MAX_SECONDS)
        return self.sleep

    def reset(self) -> None:
        self.quiet = 0
        self.sleep = IDLE_POLL_SECONDS


class LocalBoundary:
    def __init__(self, app: ASGIApp, port: int, startup: StartupManager):
        self.app = app
        self.startup = startup
        self.allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        host = headers.get("host", "")
        origin = headers.get("origin")
        if host not in self.allowed:
            await JSONResponse({"detail": "Only the configured loopback host is allowed"}, 403)(
                scope, receive, send
            )
            return
        dashboard_navigation = (
            scope["method"] == "GET" and scope["path"] == "/" and origin is None
            and headers.get("sec-fetch-mode") == "navigate"
            and headers.get("sec-fetch-dest") == "document"
        )
        if (origin is not None and origin != f"http://{host}") or (
            headers.get("sec-fetch-site") == "cross-site" and not dashboard_navigation
        ):
            await JSONResponse({"detail": "Cross-origin access is not allowed"}, 403)(
                scope, receive, send
            )
            return
        if (
            self.startup.purge_recovery_blocked and scope["method"] not in ("GET", "HEAD")
            and scope["path"] not in ("/api/restart", "/api/shutdown")
        ):
            response = JSONResponse(
                {"detail": "Local purge recovery is incomplete; restart to retry"}, 503,
            )
            await response(scope, receive, send)
            return

        async def secured_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                response_headers["x-content-type-options"] = "nosniff"
                response_headers["referrer-policy"] = "no-referrer"
                response_headers["content-security-policy"] = (
                    "default-src 'self'; script-src 'self'; style-src 'self'; "
                    "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                    "base-uri 'none'; form-action 'none'"
                )
                if scope["path"].startswith("/api/"):
                    response_headers["cache-control"] = "no-store"
            await send(message)

        await self.app(scope, receive, secured_send)


def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    startup: StartupManager | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    startup = startup or StartupManager(settings)
    store = Store(settings.home, alert_notifier=desktop_notifier)
    s3 = S3Forwarder.create(store, settings) if settings.s3_bucket else None
    monitoring = Monitoring(store)
    defaults = UserPreferences(
        capture_content=settings.capture_content,
        copilot_enabled=settings.copilot_auto_discover or settings.copilot_sessions is not None,
        pi_enabled=settings.copilot_auto_discover,
        claude_code_enabled=settings.copilot_auto_discover,
        codex_enabled=settings.copilot_auto_discover,
        gemini_cli_enabled=settings.copilot_auto_discover,
        mcp_inventory_enabled=settings.copilot_auto_discover,
        eva_enabled=settings.eva_enabled,
        lmstudio_enabled=settings.lmstudio_enabled,
    )
    saved = store.preferences()
    preferences = UserPreferences.model_validate(saved) if saved is not None else defaults
    capabilities = {
        "audit_trails_enabled": True,
        "redaction_enabled": True,
        "experimental_secret_detection_enabled": True,
        "capture_content": settings.capture_content,
        "copilot_enabled": defaults.copilot_enabled,
        "pi_enabled": settings.copilot_auto_discover,
        "claude_code_enabled": settings.copilot_auto_discover,
        "codex_enabled": settings.copilot_auto_discover,
        "gemini_cli_enabled": settings.copilot_auto_discover,
        "mcp_inventory_enabled": settings.copilot_auto_discover,
        "capture_pi_reasoning": settings.copilot_auto_discover and settings.capture_content,
        "vscode_usage_enabled": settings.copilot_auto_discover,
        "capture_copilot_reasoning": defaults.copilot_enabled and settings.capture_content,
        "eva_enabled": settings.eva_enabled,
        "lmstudio_enabled": settings.lmstudio_enabled,
    }
    capabilities["capture_copilot_reasoning"] = (
        (defaults.copilot_enabled or settings.otel_enabled) and settings.capture_content
    )
    preferences = preferences.model_copy(
        update={
            key: getattr(preferences, key) and available for key, available in capabilities.items()
        }
    )
    client = httpx.AsyncClient(
        timeout=httpx.Timeout(settings.timeout_seconds),
        follow_redirects=False,
        trust_env=False,
        transport=transport,
        limits=httpx.Limits(
            max_connections=settings.max_concurrent,
            max_keepalive_connections=settings.max_concurrent,
        ),
    )
    agent_glass = AgentGlass(
        preferences.capture_content,
        settings.max_body_bytes,
        preferences.capture_copilot_reasoning,
        preferences.capture_pi_reasoning,
    )
    recorder = Recorder(
        replace(settings, capture_content=preferences.capture_content),
        store,
        client,
        agent_glass,
    )
    collector: CopilotCollector | AutomaticCopilotCollector | None = None
    if preferences.copilot_enabled and settings.copilot_sessions is not None:
        collector = CopilotCollector(
            settings.copilot_sessions,
            store,
            preferences.capture_content,
            settings.max_body_bytes,
            on_session_update=agent_glass.sync_copilot,
            capture_reasoning=preferences.capture_copilot_reasoning,
        )
    elif preferences.copilot_enabled and settings.copilot_auto_discover:
        collector = AutomaticCopilotCollector(
            store,
            preferences.capture_content,
            settings.max_body_bytes,
            on_session_update=agent_glass.sync_copilot,
            capture_reasoning=preferences.capture_copilot_reasoning,
        )
    pi = (
        PiCollector(
            store, preferences.capture_content, settings.max_body_bytes,
            on_session_update=agent_glass.sync_pi,
        )
        if preferences.pi_enabled else None
    )
    pi_live = PiLiveReceiver(pi, agent_glass, settings.max_body_bytes) if pi else None
    cli_collectors = (
        [
            claude_code_collector(
                store, preferences.capture_content, settings.max_body_bytes,
                on_session_update=agent_glass.sync_cli,
            ) if preferences.claude_code_enabled else None,
            codex_collector(
                store, preferences.capture_content, settings.max_body_bytes,
                on_session_update=agent_glass.sync_cli,
            ) if preferences.codex_enabled else None,
            gemini_cli_collector(
                store, preferences.capture_content, settings.max_body_bytes,
                on_session_update=agent_glass.sync_cli,
            ) if preferences.gemini_cli_enabled else None,
        ]
        if (
            preferences.claude_code_enabled or preferences.codex_enabled
            or preferences.gemini_cli_enabled
        ) else []
    )
    mcp_inventory = (
        McpInventoryScanner(store, preferences.workspace_roots)
        if preferences.mcp_inventory_enabled else None
    )
    pi_token = secrets.token_hex(32)
    pi_connection_published = False
    collector_lock = anyio.Lock()
    control_lock = anyio.Lock()
    eva = (
        EvaCollector(
            settings.eva_db,
            store,
            preferences.capture_content,
            settings.max_body_bytes,
        )
        if preferences.eva_enabled
        else None
    )
    lmstudio = (
        LMStudioCollector(
            store,
            client,
            settings.lmstudio_port,
            preferences.capture_content,
            settings.max_body_bytes,
        )
        if preferences.lmstudio_enabled
        else None
    )
    inspections = ModelInspections(
        store,
        capture_content=lambda: preferences.capture_content,
        max_body_bytes=settings.max_body_bytes,
    )
    otel: CopilotOTelCollector | None = None
    otel_metrics: CopilotOTelMetricsCollector | None = None
    if settings.otel_enabled:
        from sitrails.otel import CopilotOTelCollector, OTelFormatError
        from sitrails.otel_metrics import CopilotOTelMetricsCollector

        otel = CopilotOTelCollector(
            store,
            preferences.capture_content,
            settings.otel_max_body_bytes,
            preferences.capture_copilot_reasoning,
            on_trace_update=agent_glass.sync_copilot,
        )
        otel_metrics = CopilotOTelMetricsCollector(store, settings.otel_max_body_bytes)
    vscode_usage = VSCodeUsageCollector(store) if preferences.vscode_usage_enabled else None
    retention_checked = -RETENTION_INTERVAL_SECONDS
    retention_catchup = False
    threat_catchup = False
    scan_running = False
    pi_live_waiters = 0
    stop = asyncio.Event()
    wake = asyncio.Event()
    live_wake = asyncio.Event()

    async def expire_retention() -> None:
        nonlocal retention_checked, retention_catchup
        counts = await anyio.to_thread.run_sync(store.expire_evidence)
        retention_checked = asyncio.get_running_loop().time()
        retention_catchup = counts["events"] >= MAX_EXPIRED_METRICS_PER_PASS

    async def scan_steps() -> None:
        nonlocal threat_catchup
        if stop.is_set():
            return
        fast = (
            retention_catchup or threat_catchup
            or (collector is not None and collector.state.backlog_files > 0)
        )
        current = asyncio.get_running_loop().time()
        interval = (
            HOUSEKEEPING_INTERVAL_SECONDS if retention_catchup else RETENTION_INTERVAL_SECONDS
        )
        if current - retention_checked >= interval:
            await expire_retention()
        if stop.is_set():
            return
        if fast:
            # Catch-up passes keep retention and the threat scan; the collector
            # pipeline only runs while it still reports a backlog.
            if collector is not None and collector.state.backlog_files > 0:
                await anyio.to_thread.run_sync(collector.scan)
            if stop.is_set():
                return
            threat_catchup = await anyio.to_thread.run_sync(store.scan_threats)
            return
        if collector is not None:
            await anyio.to_thread.run_sync(collector.scan)
        if stop.is_set():
            return
        if pi is not None:
            await anyio.to_thread.run_sync(pi.scan)
        if stop.is_set():
            return
        for cli in cli_collectors:
            if cli is not None:
                await anyio.to_thread.run_sync(cli.scan)
        if stop.is_set():
            return
        if mcp_inventory is not None:
            await anyio.to_thread.run_sync(mcp_inventory.scan)
        if stop.is_set():
            return
        if pi_live is not None and not pi_live_waiters:
            await anyio.to_thread.run_sync(pi_live.expire)
        if stop.is_set():
            return
        if vscode_usage is not None:
            await anyio.to_thread.run_sync(vscode_usage.scan)
        if stop.is_set():
            return
        if eva is not None:
            await anyio.to_thread.run_sync(eva.scan)
        if stop.is_set():
            return
        if lmstudio is not None:
            await lmstudio.tick()
        if stop.is_set():
            return
        threat_catchup = await anyio.to_thread.run_sync(store.scan_threats)

    async def scan() -> None:
        nonlocal scan_running
        async with collector_lock:
            scan_running = True
            try:
                await scan_steps()
            finally:
                scan_running = False

    def reported_events() -> int:
        total = 0
        if collector is not None:
            total += collector.state.imported_events
        for item in (pi, eva, lmstudio, vscode_usage, *cli_collectors):
            if item is not None:
                total += item.imported_events
        return total

    async def watch(stop: asyncio.Event) -> None:
        idle = IdleBackoff()
        reported = reported_events()
        while not stop.is_set():
            wake.clear()
            try:
                await scan()
                if not stop.is_set():
                    startup.stage = "ready"
            except Exception as exc:
                startup.stage = "degraded"
                logging.getLogger("sitrails").error(
                    "Collector scan failed (%s)", type(exc).__name__,
                )
            current = reported_events()
            changed = current > reported
            reported = current
            fast = (
                retention_catchup or threat_catchup
                or (collector is not None and collector.state.backlog_files > 0)
            )
            try:
                if fast:
                    await asyncio.wait_for(wake.wait(), timeout=HOUSEKEEPING_INTERVAL_SECONDS)
                else:
                    idle.observe(changed)
                    await asyncio.wait_for(wake.wait(), timeout=idle.sleep)
            except TimeoutError:
                pass
            else:
                idle.reset()

    async def watch_pi_live() -> None:
        while not stop.is_set():
            live_wake.clear()
            active = pi_live is not None and bool(pi_live.active_streams)
            if active:
                try:
                    async with collector_lock:
                        if pi_live is not None and not pi_live_waiters:
                            await anyio.to_thread.run_sync(pi_live.expire)
                except Exception as exc:
                    startup.stage = "degraded"
                    logging.getLogger("sitrails").error(
                        "Pi live timeout check failed (%s)", type(exc).__name__,
                    )
            if stop.is_set():
                break
            active = pi_live is not None and bool(pi_live.active_streams)
            try:
                await asyncio.wait_for(
                    live_wake.wait(),
                    timeout=HOUSEKEEPING_INTERVAL_SECONDS if active else None,
                )
            except TimeoutError:
                pass

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        nonlocal pi_connection_published
        store.acquire()
        watcher: asyncio.Task[None] | None = None
        live_watcher: asyncio.Task[None] | None = None
        s3_watcher: asyncio.Task[None] | None = None
        try:
            if store.pending_purge() is not None and not startup.purge_recovery_blocked:
                raise RuntimeError("Pending local purge requires a managed recorder restart")
            if not startup.purge_recovery_blocked:
                if pi_live is not None:
                    await anyio.to_thread.run_sync(
                        publish_connection, settings.home, settings.port, pi_token,
                        preferences.capture_content, preferences.capture_pi_reasoning,
                    )
                    pi_connection_published = True
                startup.stage = "recovering"
                await anyio.to_thread.run_sync(store.recover)
                startup.stage = "catching_up"
                watcher = asyncio.create_task(watch(stop))
                live_watcher = asyncio.create_task(watch_pi_live())
                if s3 is not None:
                    s3_watcher = asyncio.create_task(s3.watch(stop))
            else:
                startup.stage = "purge_incomplete"
            yield
        finally:
            stop.set()
            wake.set()
            live_wake.set()
            try:
                await inspections.close()
                if watcher is not None:
                    await watcher
                if live_watcher is not None:
                    await live_watcher
            finally:
                try:
                    if s3_watcher is not None:
                        await s3_watcher
                finally:
                    try:
                        if s3 is not None:
                            s3.close()
                    finally:
                        try:
                            if lmstudio is not None:
                                await lmstudio.close()
                        finally:
                            if eva is not None:
                                eva.close()
                            if vscode_usage is not None:
                                vscode_usage.close()
                            await client.aclose()
                            try:
                                try:
                                    if pi_connection_published:
                                        await anyio.to_thread.run_sync(
                                            remove_connection, settings.home, pi_token,
                                        )
                                finally:
                                    store.close_temporary()
                            finally:
                                store.release()

    app = FastAPI(
        title="Sitrails local API",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.store = store
    app.state.recorder = recorder
    app.state.agent_glass = agent_glass
    app.state.collector = collector
    app.state.pi = pi
    app.state.pi_live = pi_live
    app.state.cli_collectors = cli_collectors
    app.state.mcp_inventory = mcp_inventory
    app.state.eva = eva
    app.state.lmstudio = lmstudio
    app.state.vscode_usage = vscode_usage
    app.state.s3_forwarder = s3
    app.state.model_inspections = inspections

    app.add_middleware(LocalBoundary, port=settings.port, startup=startup)

    @app.exception_handler(sqlite3.Error)
    async def database_error(request: Request, exc: sqlite3.Error) -> Response:
        logging.getLogger("sitrails").error("Database operation failed (%s)", type(exc).__name__)
        if request.url.path == "/v1/traces" and otel is not None:
            otel.record_rejection("Recorder storage failed during trace export")
        elif request.url.path == "/v1/metrics" and otel_metrics is not None:
            otel_metrics.record_rejection("Recorder storage failed during metric export")
        return JSONResponse({"detail": "Database operation failed; check recorder storage"}, 503)

    @app.get("/api/ready")
    async def ready() -> dict[str, JsonValue]:
        return {
            "service": "sitrails", "version": __version__,
            "ready": not startup.shutting_down and not startup.restarting
            and not startup.purge_recovery_blocked,
            "stage": startup.stage,
        }

    @app.get("/api/status")
    async def status() -> dict[str, JsonValue]:
        degraded = (
            startup.purge_recovery_blocked
            or startup.stage == "degraded"
            or (settings.proxy_enabled and recorder.degraded)
            or (collector is not None and collector.state.status == "degraded")
            or (pi is not None and pi.status == "degraded")
            or (pi_live is not None and pi_live.coverage_gaps > 0)
            or any(cli is not None and cli.status == "degraded" for cli in cli_collectors)
            or (mcp_inventory is not None and mcp_inventory.status == "degraded")
            or (eva is not None and eva.status == "degraded")
            or (lmstudio is not None and lmstudio.status == "degraded")
            or (vscode_usage is not None and vscode_usage.status == "degraded")
        )
        observing: list[JsonValue] = []
        if settings.proxy_enabled:
            observing.extend(["Model requests and responses", "Tool-call declarations"])
        if collector is not None:
            observing.append("Copilot persisted messages and tool reports (read-only)")
        if pi is not None:
            observing.append("Pi persisted messages and tool reports (read-only)")
        for cli in cli_collectors:
            if cli is not None:
                observing.append(f"{cli.label} persisted sessions and tool reports (read-only)")
        if mcp_inventory is not None:
            observing.append("Configured MCP server inventory (configuration-reported)")
        if pi_live is not None and pi_live.accepted:
            observing.append("Pi live extension events (session-reported)")
        if vscode_usage is not None:
            observing.append("VS Code numeric turn usage and reported Copilot credits (read-only)")
        if eva is not None and eva.status == "watching":
            observing.append("EVA saved conversations, memory snapshots and source lineage")
        if lmstudio is not None and lmstudio.capturing:
            observing.append("LM Studio formatted model input and completed output")
        if otel is not None and otel_metrics is not None:
            observing.append(
                "VS Code Copilot Chat OpenTelemetry traces and metrics (local OTLP/HTTP)"
            )
        enabled = (
            settings.proxy_enabled
            or collector is not None
            or pi is not None
            or any(cli is not None for cli in cli_collectors)
            or mcp_inventory is not None
            or eva is not None
            or lmstudio is not None
            or otel is not None
            or vscode_usage is not None
        )
        return {
            "version": __version__,
            "recording": enabled and not degraded,
            "paused": not enabled,
            "degraded": degraded,
            "coverage_gaps": (collector.coverage_gaps if collector else 0)
            + (pi_live.coverage_gaps if pi_live else 0),
            "proxy_enabled": settings.proxy_enabled,
            "audit_trails_enabled": store.audit_trails_enabled,
            "temporary_retention": await anyio.to_thread.run_sync(
                store.temporary_retention_status
            ),
            "redaction_enabled": store.redaction_enabled,
            "s3_forwarding": await anyio.to_thread.run_sync(s3.disclosure)
            if s3 else {"enabled": False},
            "copilot": collector.disclosure() if collector else {"enabled": False},
            "pi": pi.disclosure() if pi else {"enabled": False},
            "pi_live": pi_live.disclosure() if pi_live else {"enabled": False},
            "claude_code": (
                next(
                    cli.disclosure() for cli in cli_collectors
                    if cli is not None and cli.label == "Claude Code"
                ) if any(cli is not None and cli.label == "Claude Code" for cli in cli_collectors)
                else {"enabled": False}
            ),
            "codex": (
                next(
                    cli.disclosure() for cli in cli_collectors
                    if cli is not None and cli.label == "Codex"
                ) if any(cli is not None and cli.label == "Codex" for cli in cli_collectors)
                else {"enabled": False}
            ),
            "gemini_cli": (
                next(
                    cli.disclosure() for cli in cli_collectors
                    if cli is not None and cli.label == "Gemini CLI"
                ) if any(cli is not None and cli.label == "Gemini CLI" for cli in cli_collectors)
                else {"enabled": False}
            ),
            "mcp_inventory": (
                mcp_inventory.disclosure() if mcp_inventory else {"enabled": False}
            ),
            "eva": eva.disclosure() if eva else {"enabled": False},
            "lmstudio": lmstudio.disclosure() if lmstudio else {"enabled": False},
            "vscode_usage": vscode_usage.disclosure() if vscode_usage else {"enabled": False},
            "otel": {
                "enabled": True,
                "traces": otel.disclosure(),
                "metrics": {
                    **otel_metrics.disclosure(),
                    "temporary_checkpoints": await anyio.to_thread.run_sync(
                        store.metric_checkpoint_status,
                    ),
                } if otel_metrics else {},
            }
            if otel
            else {"enabled": False},
            "active_requests": recorder.active,
            "active_sessions": await anyio.to_thread.run_sync(store.active_session_count),
            "upstream": settings.upstream,
            "capture_content": preferences.capture_content,
            "capture_copilot_reasoning": preferences.capture_copilot_reasoning,
            "capture_pi_reasoning": preferences.capture_pi_reasoning,
            "max_body_bytes": settings.max_body_bytes,
            "otel_max_body_bytes": settings.otel_max_body_bytes,
            "otel_enabled": settings.otel_enabled,
            "observing": observing,
            "not_observing": [
                "Independent MCP transport / filesystem / shell observation; configured "
                "MCP servers are inventoried, but their traffic is not observed",
                "Arbitrary encrypted AI traffic or system-level interception",
                "EVA memory retrieval influence unless explicitly recorded by its source",
            ],
            "not_persisted": ["HTTP credentials and cookies", "Hidden internal reasoning"],
            "privacy_notice": "Redaction is best-effort. Recorded content may remain sensitive.",
        }

    def settings_response() -> dict[str, JsonValue]:
        return {
            "preferences": preferences.model_dump(mode="json"),
            "capabilities": {key: value for key, value in capabilities.items()},
            "fixed": {
                "proxy_enabled": settings.proxy_enabled,
                "otel_enabled": settings.otel_enabled,
                "upstream": settings.upstream,
                "port": settings.port,
                "max_body_bytes": settings.max_body_bytes,
                "otel_max_body_bytes": settings.otel_max_body_bytes,
            },
            "notice": (
                "Disabling capture does not delete stored evidence. "
                "CLI privacy restrictions take precedence."
            ),
            "startup": startup.report(),
        }

    @app.get("/api/settings")
    async def get_settings() -> dict[str, JsonValue]:
        return settings_response()

    login_startup = LoginStartup(settings, startup.locked, startup.path)

    @app.get("/api/login-startup")
    async def login_startup_status() -> dict[str, JsonValue]:
        return await anyio.to_thread.run_sync(login_startup.report)

    @app.put("/api/login-startup")
    async def update_login_startup(desired: LoginSettings) -> dict[str, JsonValue]:
        if startup.restarting:
            raise HTTPException(409, "Wait for the recorder restart before changing login startup")
        try:
            return await anyio.to_thread.run_sync(partial(login_startup.save, desired))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        except OSError:
            raise HTTPException(422, "Unable to update this user's login startup entries") from None

    @app.put("/api/startup-settings")
    async def update_startup_settings(request: Request) -> dict[str, JsonValue]:
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 16384:
                raise HTTPException(413, "Startup settings exceed 16 KiB")
        try:
            desired = StartupSettings.model_validate(parse_json(bytes(body)))
            async with control_lock:
                await anyio.to_thread.run_sync(partial(startup.save, desired))
        except S3DependencyUnavailable as exc:
            raise HTTPException(422, str(exc)) from None
        except (ValueError, RecursionError):
            raise HTTPException(
                422, "Invalid startup settings or launch restriction; check paths, ports, "
                "upstream URL and limits"
            ) from None
        return startup.report()

    credential_store = S3CredentialStore(settings.home)

    @app.get("/api/s3-credentials")
    async def s3_credentials_status() -> dict[str, bool]:
        return await anyio.to_thread.run_sync(credential_store.report)

    @app.put("/api/s3-credentials")
    async def save_s3_credentials(request: Request) -> dict[str, bool]:
        if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
            raise HTTPException(415, "Credentials require application/json")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 16384:
                raise HTTPException(413, "Credential request exceeds 16 KiB")
        try:
            credentials = S3Credentials.model_validate(parse_json(bytes(body)))
        except (ValueError, RecursionError):
            raise HTTPException(422, "Invalid AWS credential fields") from None
        finally:
            body.clear()
        async with control_lock:
            if startup.restarting or startup.shutting_down:
                raise HTTPException(
                    409, "Wait for the recorder transition before changing credentials"
                )
            try:
                await anyio.to_thread.run_sync(partial(credential_store.save, credentials))
            except KeyringUnavailable:
                raise HTTPException(503, "System keyring is unavailable or locked") from None
            startup.credentials_changed = True
        return {"available": True, "stored": True}

    @app.delete("/api/s3-credentials")
    async def remove_s3_credentials() -> dict[str, bool]:
        async with control_lock:
            if startup.restarting or startup.shutting_down:
                raise HTTPException(
                    409, "Wait for the recorder transition before changing credentials"
                )
            try:
                await anyio.to_thread.run_sync(credential_store.remove)
            except KeyringUnavailable:
                raise HTTPException(503, "System keyring is unavailable or locked") from None
            startup.credentials_changed = True
        return {"available": True, "stored": False}

    @app.get("/api/purge/{operation_id}")
    async def get_purge_status(operation_id: str) -> dict[str, JsonValue]:
        try:
            result = await anyio.to_thread.run_sync(store.purge_status, operation_id)
        except ValueError:
            raise HTTPException(422, "Invalid purge operation ID") from None
        if result is None:
            raise HTTPException(404, "Purge operation not found")
        return result

    @app.post("/api/purge")
    async def purge_local_evidence(request: Request) -> Response:
        if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
            raise HTTPException(415, "Purge confirmation requires application/json")
        body = bytearray()
        try:
            async with asyncio.timeout(2):
                async for chunk in request.stream():
                    body.extend(chunk)
                    if len(body) > 1024:
                        raise HTTPException(413, "Purge confirmation exceeds 1 KiB")
        except TimeoutError:
            raise HTTPException(408, "Purge confirmation timed out") from None
        try:
            payload = parse_json(bytes(body))
        except (ValueError, RecursionError):
            payload = None
        if not isinstance(payload, dict) or payload.get("confirm") != "purge-local-events" or (
            set(payload) - {"confirm", "operation_id"}
        ):
            raise HTTPException(422, "Explicit confirmation is required to purge local evidence")
        supplied_id = payload.get("operation_id")
        if "operation_id" in payload and not isinstance(supplied_id, str):
            raise HTTPException(422, "Invalid purge operation ID")
        operation_id = supplied_id if isinstance(supplied_id, str) else str(uuid4())
        try:
            existing = store.purge_status(operation_id)
        except ValueError:
            raise HTTPException(422, "Invalid purge operation ID") from None
        if existing is not None:
            return JSONResponse(
                {**existing, "purging": True, "url": startup.report()["next_url"]},
                status_code=202,
            )
        try:
            control_lock.acquire_nowait()
        except anyio.WouldBlock:
            raise HTTPException(409, "Recorder settings are changing; try again shortly") from None
        collector_acquired = False
        try:
            collector_lock.acquire_nowait()
            collector_acquired = True
        except anyio.WouldBlock:
            if not scan_running:
                control_lock.release()
                raise HTTPException(
                    409, "Recorder settings are changing; try again shortly"
                ) from None
        try:
            if recorder.active:
                raise HTTPException(409, "Wait for active proxy requests to finish before purging")
            if startup.report()["restart_required"]:
                raise HTTPException(409, "Apply pending startup changes before purging local logs")
            try:
                next_url = startup.prepare_restart()
            except (ValueError, OSError) as exc:
                raise HTTPException(409, str(exc)) from None
            try:
                store.queue_purge(operation_id)
            except (ValueError, OSError, sqlite3.Error):
                startup.restarting = False
                raise HTTPException(
                    409, "Unable to accept purge; another operation may be pending"
                ) from None
            startup.purge_requested = True
            startup.purge_operation_id = operation_id
            recorder.configuration_transition = True
            stop.set()
            wake.set()
            live_wake.set()
            assert startup.restart is not None
            startup.restart()
            return JSONResponse(
                {"purging": True, "url": next_url, "operation_id": operation_id,
                 "status": "accepted", "phase": "stopping"},
                status_code=202 if supplied_id else 200,
            )
        finally:
            if collector_acquired:
                collector_lock.release()
            control_lock.release()

    @app.post("/api/shutdown")
    async def shutdown_recorder() -> Response:
        async with collector_lock:
            if recorder.active:
                raise HTTPException(409, "Wait for active proxy requests to finish before quitting")
            if startup.shutdown is None:
                raise HTTPException(
                    409, "This launch cannot quit itself; stop its service manually"
                )
            if startup.restarting or startup.shutting_down:
                raise HTTPException(409, "Recorder restart or shutdown is already in progress")
            startup.shutting_down = True
            recorder.configuration_transition = True
            return JSONResponse(
                {"shutting_down": True}, background=BackgroundTask(startup.shutdown),
            )

    @app.post("/api/restart")
    async def restart_recorder() -> Response:
        async with collector_lock:
            if recorder.active:
                raise HTTPException(
                    409, "Wait for active proxy requests to finish before restarting"
                )
            try:
                next_url = startup.prepare_restart()
            except (ValueError, OSError) as exc:
                raise HTTPException(409, str(exc)) from None
            recorder.configuration_transition = True
            return JSONResponse(
                {"restarting": True, "url": next_url},
                background=BackgroundTask(startup.restart) if startup.restart else None,
            )

    @app.post("/api/updates/check")
    async def check_updates() -> dict[str, JsonValue]:
        try:
            return await anyio.to_thread.run_sync(check_for_updates)
        except UpdateError as exc:
            logging.getLogger("sitrails").warning("Update check failed: %s", exc)
            raise HTTPException(502, str(exc)) from None

    @app.get("/api/alert-rules")
    async def alert_rules() -> dict[str, JsonValue]:
        return await anyio.to_thread.run_sync(store.alert_rules)

    async def read_rule_bundle(request: Request) -> AlertRuleBundle:
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 1048576:
                raise HTTPException(413, "Rule imports are limited to 1 MiB")
        try:
            return AlertRuleBundle.model_validate(parse_json(bytes(body)))
        except (ValueError, RecursionError):
            raise HTTPException(
                422, "Invalid rule bundle: check schema, IDs and conditions"
            ) from None

    async def save_rules(request: Request, rule_id: str | None = None) -> dict[str, JsonValue]:
        bundle = await read_rule_bundle(request)
        try:
            await anyio.to_thread.run_sync(partial(store.save_alert_rules, bundle, rule_id))
        except KeyError:
            raise HTTPException(404, "Custom rule not found") from None
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None
        return await anyio.to_thread.run_sync(store.alert_rules)

    @app.post("/api/alert-rules")
    async def import_alert_rules(request: Request) -> dict[str, JsonValue]:
        return await save_rules(request)

    @app.put("/api/alert-rules")
    async def replace_alert_rules(request: Request) -> dict[str, JsonValue]:
        bundle = await read_rule_bundle(request)
        try:
            await anyio.to_thread.run_sync(partial(
                store.save_alert_rules, bundle, replace_library=True,
            ))
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None
        return await anyio.to_thread.run_sync(store.alert_rules)

    @app.put("/api/alert-rule-ignores")
    async def edit_alert_ignores(request: Request) -> dict[str, JsonValue]:
        bundle = await read_rule_bundle(request)
        try:
            await anyio.to_thread.run_sync(partial(
                store.save_alert_rules, bundle, replace_ignores=True,
            ))
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None
        return await anyio.to_thread.run_sync(store.alert_rules)

    @app.post("/api/alert-pattern-preview")
    async def preview_alert_pattern(request: Request) -> dict[str, JsonValue]:
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > 65536:
                raise HTTPException(413, "Pattern previews are limited to 64 KiB")
        try:
            preview = AlertPatternPreview.model_validate(parse_json(bytes(raw)))
        except (ValueError, RecursionError):
            raise HTTPException(
                422, "Provide a valid text pattern and 1-8192 sample characters"
            ) from None
        pattern = preview.entry.pattern
        if pattern is None:
            raise HTTPException(422, "Choose a text pattern to preview")
        try:
            compiled = validate_ignore_pattern(pattern)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

        categories = secret_signal_categories(preferences.experimental_secret_detection_enabled)

        def evaluate() -> dict[str, JsonValue]:
            matches = list(islice((match for match in compiled.finditer(preview.sample)
                                  if match.end() > match.start()), 257)) if compiled else []
            clean = sanitize(preview.sample, ignore_patterns=[pattern], identify=True)
            fingerprint_matches = sum(
                candidate_ignore_status(item.get("ignore_coverage"), {pattern_signature(pattern)})
                == "ignored" for item in clean.identifiers
            ) if pattern.mode == "sha256" else 0
            effective = effective_redactions(clean.counts, [preview.entry], preview.entry.rule_id)
            original = sum(clean.counts.get(category, 0) for category in categories)
            remaining = sum(effective.get(category, 0) for category in categories)
            return {
                "match_count": min(len(matches), 256) + fingerprint_matches,
                "limited": len(matches) > 256,
                "ignored_signals": original - remaining, "remaining_signals": remaining,
                "would_alert": remaining > 0, "redacted": clean.value,
            }

        return await anyio.to_thread.run_sync(evaluate)

    @app.put("/api/alert-rules/{rule_id}")
    async def edit_alert_rule(rule_id: str, request: Request) -> dict[str, JsonValue]:
        return await save_rules(request, rule_id)

    @app.delete("/api/alert-rules/{rule_id}")
    async def delete_alert_rule(rule_id: str) -> dict[str, JsonValue]:
        try:
            await anyio.to_thread.run_sync(partial(store.delete_alert_rule, rule_id))
        except KeyError:
            raise HTTPException(404, "Custom rule not found") from None
        return {"deleted": True}

    @app.get("/api/alerts")
    async def alerts_report(
        options: Annotated[AlertQuery, Depends()],
    ) -> dict[str, JsonValue]:
        try:
            if not startup.purge_recovery_blocked:
                await anyio.to_thread.run_sync(store.scan_threats)
            return await anyio.to_thread.run_sync(partial(store.threat_alerts, options))
        except ValueError:
            raise HTTPException(422, "Invalid alert time window") from None

    @app.put("/api/alerts/{alert_id}")
    async def review_alert(alert_id: UUID, review: AlertReview) -> dict[str, JsonValue]:
        try:
            await anyio.to_thread.run_sync(partial(store.review_alert, alert_id, review.action))
        except KeyError:
            raise HTTPException(404, "Alert not found") from None
        return {"updated": True}

    @app.post("/api/alerts/{alert_id}/ignore-draft")
    async def alert_ignore_draft(alert_id: UUID) -> Response:
        try:
            draft = await anyio.to_thread.run_sync(partial(store.alert_ignore_draft, alert_id))
        except KeyError:
            raise HTTPException(404, "Alert not found") from None
        except (ValueError, LookupError, OSError) as exc:
            raise HTTPException(409, str(exc)) from None
        return JSONResponse(draft, headers={"Cache-Control": "no-store"})

    @app.get("/api/monitoring")
    async def monitoring_report(
        options: Annotated[MonitoringQuery, Depends()],
    ) -> dict[str, JsonValue]:
        try:
            return await anyio.to_thread.run_sync(partial(monitoring.report, options))
        except ValueError as exc:
            raise HTTPException(
                413 if "exceed" in str(exc) or "Too many" in str(exc) else 400, str(exc)
            ) from None

    @app.get("/api/monitoring/urls")
    async def monitoring_urls(options: Annotated[MonitoringUrlQuery, Depends()]) -> Response:
        try:
            result = await anyio.to_thread.run_sync(partial(monitoring.urls, options))
        except ValueError as exc:
            raise HTTPException(
                413 if "exceeds" in str(exc) else 400, str(exc)
            ) from None
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @app.get("/api/pricing")
    async def get_pricing() -> dict[str, JsonValue]:
        return await anyio.to_thread.run_sync(monitoring.pricing)

    @app.put("/api/pricing")
    async def update_pricing(request: Request) -> dict[str, JsonValue]:
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > 65536:
                raise HTTPException(413, "Pricing configuration exceeds 64 KiB")
        try:
            value = PricingOverrides.model_validate(parse_json(bytes(raw)))
            await anyio.to_thread.run_sync(partial(monitoring.save_pricing, value))
        except (ValueError, UnicodeError, RecursionError):
            raise HTTPException(
                422,
                "Invalid pricing overrides; use unique model/provider pairs "
                "and nonnegative USD rates",
            ) from None
        return await anyio.to_thread.run_sync(monitoring.pricing)

    @app.put("/api/settings")
    async def update_settings(request: Request) -> dict[str, JsonValue]:
        nonlocal preferences, collector, pi, pi_live, pi_connection_published
        nonlocal eva, lmstudio, vscode_usage, cli_collectors, mcp_inventory
        if startup.restarting:
            raise HTTPException(409, "Restart is in progress; retry after reconnecting")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 8192:
                raise HTTPException(413, "Settings request exceeds 8 KiB")
        try:
            submitted = parse_json(bytes(body))
            if isinstance(submitted, dict):
                submitted = {
                    **{field: getattr(preferences, field) for field in (
                        "outbound_policy_enabled", "approved_request_origins",
                        "workspace_roots", "http_tool_mappings",
                        "pi_enabled", "capture_pi_reasoning",
                        "claude_code_enabled", "codex_enabled", "gemini_cli_enabled",
                        "mcp_inventory_enabled",
                    )},
                    **submitted,
                }
            desired = UserPreferences.model_validate(submitted)
            if "audit_trails_enabled" not in desired.model_fields_set:
                desired = desired.model_copy(update={
                    "audit_trails_enabled": preferences.audit_trails_enabled,
                })
            if "retention_days" not in desired.model_fields_set:
                desired = desired.model_copy(update={"retention_days": preferences.retention_days})
            if "temporary_retention_mib" not in desired.model_fields_set:
                desired = desired.model_copy(update={
                    "temporary_retention_mib": preferences.temporary_retention_mib,
                })
            if "redaction_enabled" not in desired.model_fields_set:
                desired = desired.model_copy(update={
                    "redaction_enabled": preferences.redaction_enabled,
                })
            if "experimental_secret_detection_enabled" not in desired.model_fields_set:
                desired = desired.model_copy(update={
                    "experimental_secret_detection_enabled":
                        preferences.experimental_secret_detection_enabled,
                })
            if "alert_notifications_enabled" not in desired.model_fields_set:
                desired = desired.model_copy(update={
                    "alert_notifications_enabled": preferences.alert_notifications_enabled,
                })
        except (ValidationError, ValueError, UnicodeError, RecursionError):
            raise HTTPException(
                422, "Invalid settings; use the supported values shown in Settings"
            ) from None
        for key, available in capabilities.items():
            if getattr(desired, key) and not available:
                raise HTTPException(
                    409, "This option was disabled at startup; restart without the CLI restriction"
                )
        async with collector_lock:
            if startup.restarting or startup.shutting_down:
                raise HTTPException(
                    409, "Wait for the recorder transition before changing settings"
                )
            recording_change = any(
                getattr(desired, key) != getattr(preferences, key)
                for key in capabilities if key != "experimental_secret_detection_enabled"
            )
            if recording_change and recorder.active:
                raise HTTPException(
                    409, "Wait for active proxy requests to finish before changing capture"
                )
            new_collector: CopilotCollector | AutomaticCopilotCollector | None = None
            try:
                if recording_change and desired.copilot_enabled:
                    new_collector = (
                        CopilotCollector(
                            settings.copilot_sessions,
                            store,
                            desired.capture_content,
                            settings.max_body_bytes,
                            on_session_update=agent_glass.sync_copilot,
                            capture_reasoning=desired.capture_copilot_reasoning,
                        )
                        if settings.copilot_sessions is not None
                        else AutomaticCopilotCollector(
                            store,
                            desired.capture_content,
                            settings.max_body_bytes,
                            on_session_update=agent_glass.sync_copilot,
                            capture_reasoning=desired.capture_copilot_reasoning,
                        )
                    )
            except (OSError, ValueError):
                raise HTTPException(
                    409, "Capture source is unavailable; settings were not saved"
                ) from None
            recorder.configuration_transition = recording_change
            try:
                previous_connection = pi_connection_published
                connection_changed = recording_change and (
                    desired.pi_enabled != preferences.pi_enabled
                    or desired.capture_content != preferences.capture_content
                    or desired.capture_pi_reasoning != preferences.capture_pi_reasoning
                )
                if connection_changed:
                    try:
                        if desired.pi_enabled:
                            await anyio.to_thread.run_sync(
                                publish_connection, settings.home, settings.port, pi_token,
                                desired.capture_content, desired.capture_pi_reasoning,
                            )
                        elif previous_connection:
                            await anyio.to_thread.run_sync(
                                remove_connection, settings.home, pi_token,
                            )
                    except (OSError, ValueError):
                        raise HTTPException(
                            409, "Pi connection could not be updated; settings were not saved"
                        ) from None
                try:
                    await anyio.to_thread.run_sync(
                        partial(store.save_preferences, desired.model_dump(mode="json"))
                    )
                except (OSError, ValueError, sqlite3.Error):
                    if connection_changed:
                        try:
                            if previous_connection:
                                await anyio.to_thread.run_sync(
                                    publish_connection, settings.home, settings.port, pi_token,
                                    preferences.capture_content, preferences.capture_pi_reasoning,
                                )
                            elif desired.pi_enabled:
                                await anyio.to_thread.run_sync(
                                    remove_connection, settings.home, pi_token,
                                )
                        except (OSError, ValueError):
                            startup.stage = "degraded"
                            logging.getLogger("sitrails").error(
                                "Pi connection rollback failed; restart the recorder"
                            )
                    raise
                if connection_changed:
                    pi_connection_published = desired.pi_enabled
                if recording_change:
                    if lmstudio is not None:
                        await lmstudio.close()
                    if eva is not None:
                        eva.close()
                    if vscode_usage is not None:
                        vscode_usage.close()
                    collector = new_collector
                    pi = (
                        PiCollector(
                            store, desired.capture_content, settings.max_body_bytes,
                            on_session_update=agent_glass.sync_pi,
                        )
                        if desired.pi_enabled else None
                    )
                    if pi is None:
                        if pi_live is not None:
                            pi_live.close()
                        pi_live = None
                    elif pi_live is None:
                        pi_live = PiLiveReceiver(pi, agent_glass, settings.max_body_bytes)
                    else:
                        pi_live.configure(pi, desired.capture_pi_reasoning)
                    vscode_usage = (
                        VSCodeUsageCollector(store) if desired.vscode_usage_enabled else None
                    )
                    cli_collectors = [
                        cli for cli in (
                            claude_code_collector(
                                store, desired.capture_content, settings.max_body_bytes,
                                on_session_update=agent_glass.sync_cli,
                            ) if desired.claude_code_enabled else None,
                            codex_collector(
                                store, desired.capture_content, settings.max_body_bytes,
                                on_session_update=agent_glass.sync_cli,
                            ) if desired.codex_enabled else None,
                            gemini_cli_collector(
                                store, desired.capture_content, settings.max_body_bytes,
                                on_session_update=agent_glass.sync_cli,
                            ) if desired.gemini_cli_enabled else None,
                        ) if cli is not None
                    ]
                    mcp_inventory = (
                        McpInventoryScanner(store, desired.workspace_roots)
                        if desired.mcp_inventory_enabled else None
                    )
                    eva = (
                        EvaCollector(
                            settings.eva_db,
                            store,
                            desired.capture_content,
                            settings.max_body_bytes,
                        )
                        if desired.eva_enabled
                        else None
                    )
                    lmstudio = (
                        LMStudioCollector(
                            store,
                            client,
                            settings.lmstudio_port,
                            desired.capture_content,
                            settings.max_body_bytes,
                        )
                        if desired.lmstudio_enabled
                        else None
                    )
                    recorder.settings = replace(settings, capture_content=desired.capture_content)
                    agent_glass.configure(
                        desired.capture_content,
                        desired.capture_copilot_reasoning,
                        desired.capture_pi_reasoning,
                    )
                    if otel is not None and otel_metrics is not None:
                        otel.configure(
                            desired.capture_content,
                            desired.capture_copilot_reasoning,
                        )
                    app.state.collector = collector
                    app.state.pi = pi
                    app.state.pi_live = pi_live
                    app.state.cli_collectors = cli_collectors
                    app.state.mcp_inventory = mcp_inventory
                    app.state.eva = eva
                    app.state.lmstudio = lmstudio
                    app.state.vscode_usage = vscode_usage
                preferences = desired
                if lmstudio is not None:
                    lmstudio.reset_probe_backoff()
                await expire_retention()
                wake.set()
            finally:
                recorder.configuration_transition = False
        return settings_response()

    @app.get("/api/trails")
    async def trails(
        options: Annotated[TrailQuery, Depends()],
        q: str = Query(default="", max_length=1000),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, JsonValue]:
        try:
            return await anyio.to_thread.run_sync(partial(store.trails, q, limit, offset, options))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None

    @app.get("/api/agent-glass")
    async def agent_glass_snapshot(
        since: int = Query(default=0, ge=0),
    ) -> dict[str, JsonValue]:
        return agent_glass.snapshot(since)

    @app.post("/api/agent-glass/clear-completed")
    async def clear_completed_glass_sessions() -> dict[str, list[str]]:
        async with collector_lock:
            return {"cleared": agent_glass.clear_completed()}

    @app.get("/api/agent-glass/{session_id}/log")
    async def agent_glass_log(session_id: UUID) -> Response:
        try:
            content = agent_glass.session_log(session_id)
        except LookupError:
            raise HTTPException(404, "Agent Glass session not found") from None
        return Response(
            content,
            media_type="application/x-ndjson",
            headers={
                "content-disposition": (
                    f'attachment; filename="agent-glass-{session_id}.jsonl"'
                )
            },
        )

    @app.get("/api/model-inspections")
    async def model_inspection_status() -> dict[str, JsonValue]:
        return inspections.status()

    @app.post("/api/model-inspections", status_code=202)
    async def start_model_inspection(request: ModelInspectionRequest) -> dict[str, JsonValue]:
        try:
            return await inspections.start(request.path, request.link_trail_id, request.parallelism)
        except InspectionError as exc:
            raise HTTPException(400, str(exc)) from None
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from None
        except InspectionBusy as exc:
            raise HTTPException(409, str(exc)) from None
        except InspectionUnavailable as exc:
            raise HTTPException(503, str(exc)) from None

    @app.post("/api/model-inspections/cancel")
    async def cancel_model_inspection() -> dict[str, JsonValue]:
        try:
            return await inspections.cancel()
        except LookupError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.get("/api/trails/facets")
    async def trail_facets() -> dict[str, JsonValue]:
        return await anyio.to_thread.run_sync(store.facets)

    async def require_trail(trail_id: UUID) -> dict[str, JsonValue]:
        result = await anyio.to_thread.run_sync(partial(store.trail, trail_id))
        if result is None:
            raise HTTPException(404, "Trail not found")
        return result

    @app.get("/api/trails/{trail_id}")
    async def trail(trail_id: UUID) -> dict[str, JsonValue]:
        return await require_trail(trail_id)

    @app.get("/api/trails/{trail_id}/events")
    async def events(
        trail_id: UUID,
        options: Annotated[EventQuery, Depends()],
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, JsonValue]:
        await require_trail(trail_id)
        try:
            return await anyio.to_thread.run_sync(
                partial(store.events, trail_id, limit, offset, options)
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None

    @app.get("/api/trails/{trail_id}/turns")
    async def turns(
        trail_id: UUID,
        options: Annotated[EventQuery, Depends()],
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, JsonValue]:
        await require_trail(trail_id)
        try:
            return await anyio.to_thread.run_sync(
                partial(store.turns, trail_id, options, limit, offset)
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None

    @app.get("/api/trails/{trail_id}/relationships")
    async def relationships(
        trail_id: UUID,
        ids: str | None = Query(default=None, max_length=4000),
    ) -> list[JsonValue]:
        await require_trail(trail_id)
        try:
            event_ids = [UUID(value) for value in ids.split(",")] if ids else None
            if event_ids is not None and len(event_ids) > 100:
                raise ValueError("Relationship focus is limited to 100 events")
            return await anyio.to_thread.run_sync(partial(store.relationships, trail_id, event_ids))
        except ValueError as exc:
            raise HTTPException(400 if ids else 413, str(exc)) from None

    @app.get("/api/trails/{trail_id}/export")
    async def export(trail_id: UUID) -> Response:
        try:
            result = await anyio.to_thread.run_sync(partial(store.export, trail_id))
        except LookupError:
            raise HTTPException(404, "Trail not found") from None
        except ValueError as exc:
            raise HTTPException(413, str(exc)) from None
        return JSONResponse(
            result,
            headers={
                "content-disposition": f'attachment; filename="sitrails-{trail_id}.json"',
            },
        )

    @app.get("/api/objects/{digest}")
    async def object_payload(digest: str) -> Response:
        try:
            result = await anyio.to_thread.run_sync(partial(store.object_get, digest))
        except (ValueError, OSError):
            raise HTTPException(404, "Payload unavailable or failed integrity validation") from None
        return JSONResponse(result)

    @app.get("/api/events/{event_id}/payload")
    async def event_payload(event_id: UUID) -> dict[str, JsonValue]:
        try:
            return await anyio.to_thread.run_sync(partial(store.event_payload, event_id))
        except LookupError:
            raise HTTPException(404, "Event not found") from None

    @app.post("/api/events/{event_id}/secrets/{identity}/reveal")
    async def reveal_secret(event_id: UUID, identity: UUID) -> Response:
        try:
            value = await anyio.to_thread.run_sync(partial(store.reveal_secret, event_id, identity))
        except LookupError:
            raise HTTPException(
                410, "Original value is unavailable; only current-session secrets can be revealed",
            ) from None
        return JSONResponse({"value": value}, headers={"cache-control": "no-store"})

    @app.get("/api/events/{event_id}")
    async def event_by_id(event_id: UUID) -> JsonValue:
        try:
            return await anyio.to_thread.run_sync(partial(store.event, event_id))
        except LookupError:
            raise HTTPException(404, "Event not found") from None

    if settings.proxy_enabled:
        for path in ("/v1/chat/completions", "/v1/completions", "/v1/embeddings"):
            app.add_api_route(path, recorder.proxy, methods=["POST"])

    @app.post("/api/pi/live")
    async def pi_live_event(request: Request) -> dict[str, JsonValue]:
        nonlocal pi_live_waiters
        token = request.headers.get("x-sitrails-pi-token", "")
        if not token.isascii() or not secrets.compare_digest(token, pi_token):
            raise HTTPException(401, "Invalid Pi live connection")
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != (
            "application/json"
        ):
            raise HTTPException(415, "Pi live events require JSON")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > settings.max_body_bytes:
                if pi_live is not None:
                    pi_live.gap("Pi live event exceeds the configured body limit")
                raise HTTPException(413, "Pi live event exceeds the configured body limit")
            body.extend(chunk)
        try:
            value = parse_json(bytes(body))
        except (ValueError, UnicodeError, RecursionError):
            logging.getLogger("sitrails").warning("Rejected malformed Pi live JSON")
            raise HTTPException(400, "Invalid Pi live JSON") from None
        pi_live_waiters += 1
        try:
            async with collector_lock:
                if pi_live is None or startup.restarting or startup.shutting_down:
                    raise HTTPException(409, "Pi live capture is unavailable")
                try:
                    was_active = bool(pi_live.active_streams)
                    await anyio.to_thread.run_sync(pi_live.ingest, value)
                    if not was_active and pi_live.active_streams:
                        live_wake.set()
                except CaptureFormatError as exc:
                    pi_live.gap(str(exc))
                    raise HTTPException(400, str(exc)) from None
                except (OSError, ValueError, sqlite3.Error) as exc:
                    pi_live.gap(f"Pi live recording failed ({type(exc).__name__})")
                    raise HTTPException(503, "Pi live recording failed; check storage") from None
        finally:
            pi_live_waiters -= 1
        return {"accepted": True}

    if otel is not None and otel_metrics is not None:

        @app.post("/v1/traces")
        async def otel_traces(request: Request) -> Response:
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > settings.otel_max_body_bytes:
                    otel.record_rejection("OTLP request exceeds the configured body limit")
                    raise HTTPException(413, "OTLP request exceeds the configured body limit")
                body.extend(chunk)
            try:
                await anyio.to_thread.run_sync(
                    partial(
                        otel.ingest,
                        bytes(body),
                        request.headers.get("content-type", ""),
                    )
                )
            except OTelFormatError as exc:
                otel.record_rejection(str(exc))
                raise HTTPException(400, str(exc)) from None
            except CaptureFormatError as exc:
                otel.record_rejection(str(exc))
                raise HTTPException(503, str(exc)) from None
            if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() == (
                "application/json"
            ):
                return JSONResponse({})
            return Response(b"", media_type="application/x-protobuf")

        @app.post("/v1/metrics")
        async def otel_metric_export(request: Request) -> Response:
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > settings.otel_max_body_bytes:
                    otel_metrics.record_rejection("OTLP request exceeds the configured body limit")
                    raise HTTPException(413, "OTLP request exceeds the configured body limit")
                body.extend(chunk)
            try:
                await anyio.to_thread.run_sync(
                    partial(
                        otel_metrics.ingest,
                        bytes(body),
                        request.headers.get("content-type", ""),
                    )
                )
            except OTelFormatError as exc:
                otel_metrics.record_rejection(str(exc))
                raise HTTPException(400, str(exc)) from None
            except CaptureFormatError as exc:
                otel_metrics.record_rejection(str(exc))
                raise HTTPException(503, str(exc)) from None
            if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() == (
                "application/json"
            ):
                return JSONResponse({})
            return Response(b"", media_type="application/x-protobuf")

    @app.post("/api/collectors/copilot/scan")
    async def scan_copilot() -> dict[str, JsonValue]:
        if collector is None:
            raise HTTPException(409, "Copilot collector is not configured")
        await scan()
        wake.set()
        return collector.disclosure()

    @app.get("/v1/models")
    async def models(request: Request) -> Response:
        if not settings.proxy_enabled:
            raise HTTPException(404, "Model proxy is disabled in passive-only mode")
        headers = {"accept-encoding": "identity"}
        for name in ("authorization", "api-key", "x-api-key"):
            if name in request.headers:
                headers[name] = request.headers[name]
        try:
            async with client.stream(
                "GET", settings.endpoint("/v1/models"), headers=headers
            ) as result:
                body = bytearray()
                async for chunk in result.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > settings.max_body_bytes:
                        raise HTTPException(502, "Upstream model list exceeds body limit")
                return Response(
                    bytes(body),
                    result.status_code,
                    headers={
                        "content-type": result.headers.get("content-type", "application/json")
                    },
                )
        except httpx.TimeoutException:
            raise HTTPException(504, "Model listing timed out") from None
        except httpx.HTTPError:
            raise HTTPException(502, "Unable to list upstream models") from None

    assets = files("sitrails").joinpath("web")

    @app.get("/")
    async def index() -> Response:
        return FileResponse(
            str(assets.joinpath("index.html")),
            media_type="text/html",
            headers={"cache-control": "no-cache"},
        )

    @app.get("/assets/{name}")
    async def asset(name: str) -> Response:
        if name not in {
            "agent-glass.css",
            "agent-glass.js",
            "alerts.css",
            "alerts.js",
            "alert-rules.js",
            "app.js",
            "style.css",
            "model-inspection.js",
            "monitoring.js",
            "workspace.js",
            "startup-settings.js",
            "sitrails.png",
        }:
            raise HTTPException(404, "Asset not found")
        return FileResponse(
            str(files("sitrails").joinpath("assets/sitrails.png")
                if name == "sitrails.png" else assets.joinpath(name)),
            media_type="image/png" if name == "sitrails.png" else None,
            headers={"cache-control": "no-cache"},
        )

    return app
