from __future__ import annotations

import uvicorn

from sitrails.app import create_app
from sitrails.config import Settings
from sitrails.startup import StartupManager, StartupSettings, load_startup


def run_recorder(base: Settings, locked: dict[str, bool]) -> None:
    path = base.home / "startup.json"
    configured = load_startup(path, base)
    while True:
        values = StartupSettings.from_settings(configured).model_dump()
        values.update(locked)
        configured = StartupSettings.model_validate(values).apply(base)
        startup = StartupManager(configured, path, locked)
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
        configured = startup.pending()