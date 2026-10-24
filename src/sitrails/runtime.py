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
        startup = StartupManager(configured, path, locked)
        startup.purge_result = purge_result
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
            try:
                purge_result = {"status": "completed", **Store(configured.home).purge_evidence()}
            except (OSError, ValueError, sqlite3.Error) as exc:
                logging.getLogger("sitrails").error("Local evidence purge failed: %s", exc)
                purge_result = {"status": "failed", "message": str(exc)}
        configured = startup.pending()