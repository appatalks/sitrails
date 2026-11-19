from __future__ import annotations

import logging
import sqlite3

import uvicorn
from pydantic import JsonValue

from sitrails.app import create_app
from sitrails.config import Settings
from sitrails.startup import StartupManager, StartupSettings, load_startup
from sitrails.storage import Store


def run_recorder(base: Settings, locked: dict[str, bool]) -> None:
    path = base.home / "startup.json"
    configured = load_startup(path, base)
    purge_result: dict[str, JsonValue] | None = None
    while True:
        values = StartupSettings.from_settings(configured).model_dump()
        values.update(locked)
        configured = StartupSettings.model_validate(values).apply(base)
        recovery_store = Store(configured.home)
        pending_purge = recovery_store.pending_purge()
        recovery_blocked = False
        if pending_purge is not None:
            try:
                purge_result = {**recovery_store.purge_evidence(pending_purge)}
            except (OSError, ValueError, sqlite3.Error) as exc:
                logging.getLogger("sitrails").error(
                    "Local purge recovery failed (%s)", type(exc).__name__,
                )
                purge_result = recovery_store.purge_status(pending_purge)
                recovery_blocked = recovery_store.pending_purge() is not None
        elif purge_result is None:
            purge_result = recovery_store.latest_purge()
        startup = StartupManager(configured, path, locked)
        startup.purge_result = purge_result
        startup.purge_recovery_blocked = recovery_blocked
        app = create_app(configured, startup=startup)
        server = uvicorn.Server(uvicorn.Config(
            app, host="127.0.0.1", port=configured.port, access_log=False,
            proxy_headers=False, limit_concurrency=configured.max_concurrent * 4,
        ))
        requested = False

        def request_restart(target: uvicorn.Server = server) -> None:
            nonlocal requested
            requested = True
            target.should_exit = True

        startup.restart = request_restart

        def request_shutdown(target: uvicorn.Server = server) -> None:
            target.should_exit = True

        startup.shutdown = request_shutdown
        print(f"Sitrails: http://127.0.0.1:{configured.port} (Ctrl-C to stop)", flush=True)
        print(
            f"Local OTLP/HTTP receiver enabled at http://127.0.0.1:{configured.port} "
            "(VS Code export must be configured separately)."
            if configured.otel_enabled else "Local OTLP/HTTP receiver disabled.", flush=True,
        )
        if configured.copilot_sessions is not None:
            print("Read-only Copilot collection enabled; client routing is unchanged.", flush=True)
        elif configured.copilot_auto_discover:
            print("Automatically discovering active Copilot sessions; routing is unchanged.",
                  flush=True)
        print("Body capture enabled (redacted, best-effort)." if configured.capture_content
              else "Metadata-only capture; conversation and tool bodies are not persisted.",
              flush=True)
        server.run()
        if not requested:
            return
        if startup.purge_requested:
            store: Store | None = None
            try:
                store = Store(configured.home)
                result = (
                    store.purge_evidence(startup.purge_operation_id)
                    if startup.purge_operation_id else store.purge_evidence()
                )
                purge_result = {"status": "completed", **result}
            except (OSError, ValueError, sqlite3.Error) as exc:
                logging.getLogger("sitrails").error(
                    "Local evidence purge failed (%s)", type(exc).__name__,
                )
                purge_result = {"status": "failed", "message": "Local purge could not complete."}
                if store is not None and startup.purge_operation_id:
                    try:
                        purge_result = (
                            store.purge_status(startup.purge_operation_id) or purge_result
                        )
                    except (OSError, ValueError, sqlite3.Error):
                        logging.getLogger("sitrails").error("Unable to read local purge status")
        configured = startup.pending()