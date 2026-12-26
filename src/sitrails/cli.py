from __future__ import annotations

import argparse
import json
import logging
import os
import sqlite3
import sys
import webbrowser
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import httpx

from sitrails import __version__
from sitrails.config import Settings
from sitrails.startup import load_startup
from sitrails.storage import SCHEMA_VERSION
from sitrails.updater import UpdateError, update


def doctor(settings: Settings) -> bool:
    healthy = True
    if not settings.home.exists():
        print("Storage: not created yet (start creates it privately)")
    else:
        if os.name == "nt":
            print("Storage: Windows ACLs (inspect access with icacls)")
        else:
            private = settings.home.stat().st_mode & 0o077 == 0
            print("Storage: private" if private else "Storage: WARNING - group/world permissions")
            healthy &= private
        db_path = settings.home / "sitrails.db"
        if db_path.exists():
            try:
                db = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
                try:
                    integrity = db.execute("PRAGMA quick_check").fetchone()[0]
                    version = db.execute("PRAGMA user_version").fetchone()[0]
                    valid = integrity == "ok" and version == SCHEMA_VERSION
                    print(
                        f"Database: healthy (schema {SCHEMA_VERSION})"
                        if valid
                        else "Database: check failed"
                    )
                    healthy &= valid
                finally:
                    db.close()
            except sqlite3.Error:
                print("Database: unreadable")
                healthy = False
    if settings.copilot_sessions is not None:
        print(f"Copilot: read-only source configured at {settings.copilot_sessions}")
    elif settings.copilot_auto_discover:
        from sitrails.collector import discover_directories

        print(f"Copilot: automatic discovery; {len(discover_directories())} candidate directories")
    if settings.eva_enabled:
        print(
            "EVA: ordinary memory database found"
            if settings.eva_db.is_file()
            else "EVA: no ordinary memory database found yet"
        )
    if settings.lmstudio_enabled:
        import shutil

        print(
            "LM Studio: lms CLI available"
            if shutil.which("lms")
            else "LM Studio: lms CLI unavailable; diagnostic capture needs it"
        )
    if not settings.proxy_enabled:
        print("Upstream: not required (passive-only mode)")
        return healthy
    try:
        with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as client:
            response = client.get(settings.endpoint("/v1/models"))
            print(f"Upstream: HTTP {response.status_code}")
            healthy &= response.is_success
    except httpx.HTTPError:
        print("Upstream: unreachable; start the model server or check SITRAILS_UPSTREAM")
        healthy = False
    return healthy


def main() -> None:
    parser = argparse.ArgumentParser(description="Sitrails - local-first AI provenance")
    parser.add_argument("--port", type=int, help="Local service port (default 8000)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.set_defaults(
        upstream=None,
        home=None,
        copilot_sessions=None,
        passive_only=False,
        metadata_only=False,
        no_eva=False,
        no_lmstudio=False,
        no_discovery=False,
        otel=None,
    )
    commands = parser.add_subparsers(dest="command")
    start = commands.add_parser("start", help="Run the local recorder; Ctrl-C to stop")
    start.add_argument("--upstream", help="OpenAI-compatible upstream base URL")
    start.add_argument("--home", type=Path, help="Private recorder data directory")
    start.add_argument(
        "--copilot-sessions",
        type=Path,
        help="Watch one VS Code chatSessions or Copilot SDK session directory",
    )
    start.add_argument("--passive-only", action="store_true", help="Disable the model proxy")
    start.add_argument("--metadata-only", action="store_true", help="Do not persist body content")
    start.add_argument("--no-eva", action="store_true", help="Disable ordinary EVA store capture")
    start.add_argument(
        "--no-lmstudio",
        action="store_true",
        help="Disable LM Studio diagnostics and local endpoint discovery",
    )
    start.add_argument(
        "--no-discovery", action="store_true", help="Disable automatic Copilot discovery"
    )
    otel_options = start.add_mutually_exclusive_group()
    otel_options.add_argument(
        "--otel", dest="otel", action="store_true",
        help="Enable the local OTLP/HTTP receiver (default; overrides environment opt-out)",
    )
    otel_options.add_argument(
        "--no-otel", dest="otel", action="store_false",
        help="Disable the local OTLP/HTTP receiver",
    )
    start.set_defaults(otel=None)
    commands.add_parser(
        "copilot-paths", help="List candidate session directories, without importing"
    )
    pi_extension = commands.add_parser(
        "install-pi-extension", help="Install the Pi live-capture extension for this user"
    )
    pi_extension.add_argument("--agent-dir", type=Path, help="Pi agent directory")
    commands.add_parser("status", help="Show recording state")
    commands.add_parser("open", help="Open the local GUI")
    desktop = commands.add_parser(
        "launch", help="Open the dashboard and start the recorder and tray in the background",
    )
    desktop.add_argument("--home", type=Path, help="Private recorder configuration directory")
    desktop.add_argument(
        "--browser", action="store_true",
        help="Open the dashboard in the system browser instead of a window",
    )
    tray = commands.add_parser("tray", help="Show desktop tray status for unacknowledged alerts")
    tray.add_argument("--home", type=Path, help="Private recorder configuration directory")
    launcher = commands.add_parser(
        "install-launcher", help="Install the Linux, macOS, or Windows application launcher"
    )
    launcher.add_argument("--home", type=Path, help="Private recorder configuration directory")
    commands.add_parser("doctor", help="Check storage and upstream reachability")
    commands.add_parser("version", help="Show the installed version")
    purge = commands.add_parser(
        "purge", help="Delete recorded evidence and payloads; preserve settings; start fresh"
    )
    purge.add_argument("--home", type=Path, help="Private recorder data directory")
    purge.add_argument("--confirm", action="store_true", help="Confirm permanent evidence deletion")
    reset_alerts = commands.add_parser(
        "reset-alerts", help="Delete local alerts and suppressions, preserving audit evidence"
    )
    reset_alerts.add_argument("--home", type=Path, help="Private recorder data directory")
    reset_alerts.add_argument(
        "--confirm", action="store_true", help="Confirm permanent alert and review deletion"
    )
    update_command = commands.add_parser("update", help="Install the latest stable release")
    update_command.add_argument(
        "--check", action="store_true", help="Check for a release without installing it"
    )
    trails = commands.add_parser("trails", help="List recent Trails")
    trails.add_argument("--query", default="")
    trails.add_argument("--limit", type=int, default=50)
    trails.add_argument("--offset", type=int, default=0)
    trails.add_argument(
        "--sort", choices=["recent", "started", "name", "events", "duration"], default="recent"
    )
    trails.add_argument("--order", choices=["asc", "desc"], default="desc")
    trails.add_argument("--source", default="")
    trails.add_argument("--status", choices=["active", "ok", "error", "cancelled"], default="")
    trails.add_argument(
        "--type", dest="trail_type", choices=["activity", "memory", "issues"], default=""
    )
    trails.add_argument("--model", default="")
    trails.add_argument("--agent", default="")
    trails.add_argument("--after", default="", help="ISO timestamp or range, e.g. --after=-15m")
    trails.add_argument("--before", default="", help="ISO timestamp, now, or relative range")
    for name in ("inspect", "export"):
        command = commands.add_parser(name, help=f"{name.capitalize()} a Trail as JSON")
        command.add_argument("trail_id", type=UUID)
        if name == "inspect":
            command.add_argument("--limit", type=int, default=100)
            command.add_argument("--offset", type=int, default=0)
    args = parser.parse_args()
    if args.command is None:
        args.command = "start"
    try:
        if args.command == "copilot-paths":
            from sitrails.collector import discover_directories

            paths = discover_directories()
            for directory in paths:
                print(directory)
            if not paths:
                print(
                    "No session directories found. Provide a custom path with --copilot-sessions."
                )
            return
        if args.command == "version":
            print(f"Sitrails {__version__}")
            return
        if args.command == "install-pi-extension":
            from sitrails.pi_stream import install_extension

            agent_dir = args.agent_dir or Path(
                os.getenv("PI_CODING_AGENT_DIR", str(Path.home() / ".pi/agent"))
            )
            print(f"Installed Pi extension at {install_extension(agent_dir.expanduser())}")
            print("Pi must reload or restart to activate the extension.")
            return
        if args.command == "update":
            update(check_only=args.check)
            return
        settings = (
            Settings.from_env()
            if args.otel is None
            else Settings.from_env(otel_enabled=args.otel)
        )
        if args.port is not None:
            settings = replace(settings, port=args.port)
        if args.command == "launch":
            from sitrails.launcher import launch

            launch(
                str(args.home.expanduser() if args.home else settings.home),
                browser=args.browser,
            )
            return
        if args.command == "install-launcher":
            from sitrails.launcher import install_launcher

            if args.home is not None:
                settings = replace(settings, home=args.home.expanduser())
            print(f"Installed application launcher at {install_launcher(settings)}")
            return
        if args.command == "purge":
            if not args.confirm:
                parser.error("purge requires --confirm; stop the recorder first")
            from sitrails.storage import Store

            home = args.home.expanduser() if args.home else settings.home
            home = load_startup(home / "startup.json", replace(settings, home=home)).home
            purge_summary = Store(home).purge_evidence()
            print(json.dumps(purge_summary))
            print("Settings preserved. Recording will not re-import pre-purge evidence.")
            if purge_summary.get("status") == "completed_with_warning":
                print("Warning: SQLite space reclamation was not completed.")
            return
        if args.command == "reset-alerts":
            if not args.confirm:
                parser.error("reset-alerts requires --confirm; stop the recorder first")
            from sitrails.storage import Store

            home = args.home.expanduser() if args.home else settings.home
            home = load_startup(home / "startup.json", replace(settings, home=home)).home
            if not (home / "sitrails.db").is_file():
                raise ValueError("No recorder database found; no alerts were reset")
            result = Store.reset_threat_alerts_offline(home)
            print(json.dumps(result))
            print(
                "Audit evidence and rules preserved. New captures or a rescan may create alerts."
            )
            return
        if args.command == "start":
            configuration_home = args.home.expanduser() if args.home else settings.home
            saved = load_startup(
                configuration_home / "startup.json", replace(settings, home=configuration_home),
            )
            settings = replace(
                settings, upstream=saved.upstream, proxy_enabled=saved.proxy_enabled,
                copilot_sessions=saved.copilot_sessions,
            )
            settings = replace(
                settings,
                upstream=args.upstream or settings.upstream,
                home=args.home.expanduser() if args.home else settings.home,
                copilot_sessions=args.copilot_sessions.expanduser()
                if args.copilot_sessions
                else settings.copilot_sessions,
                proxy_enabled=False
                if args.passive_only
                else (True if args.upstream else settings.proxy_enabled),
                copilot_auto_discover=False
                if args.no_discovery
                else settings.copilot_auto_discover,
                capture_content=False if args.metadata_only else settings.capture_content,
                eva_enabled=False if args.no_eva else settings.eva_enabled,
                lmstudio_enabled=False if args.no_lmstudio else settings.lmstudio_enabled,
            )
            from sitrails.runtime import run_recorder

            logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
            logging.getLogger("sitrails").setLevel(logging.INFO)
            restricted = {
                "capture_content": args.metadata_only or (
                    os.getenv("SITRAILS_CAPTURE_CONTENT", "").lower() == "false"
                ),
                "proxy_enabled": args.passive_only or (
                    os.getenv("SITRAILS_PROXY_ENABLED", "").lower() == "false"
                ),
                "otel_enabled": args.otel is False or (args.otel is None and (
                    os.getenv("SITRAILS_OTEL_ENABLED", "").lower() == "false"
                )),
                "copilot_auto_discover": args.no_discovery or (
                    os.getenv("SITRAILS_COPILOT_AUTO_DISCOVER", "").lower() == "false"
                ),
                "eva_enabled": args.no_eva or (
                    os.getenv("SITRAILS_CAPTURE_EVA", "").lower() == "false"
                ),
                "lmstudio_enabled": args.no_lmstudio or (
                    os.getenv("SITRAILS_CAPTURE_LMSTUDIO", "").lower() == "false"
                ),
            }
            run_recorder(settings, {key: False for key, disabled in restricted.items() if disabled})
            return
        if args.home is not None:
            settings = replace(settings, home=args.home.expanduser())
        settings = load_startup(settings.home / "startup.json", settings)
        if args.port is not None:
            settings = replace(settings, port=args.port)
        base = f"http://127.0.0.1:{settings.port}"
        if args.command == "tray":
            from sitrails.tray import run_tray

            run_tray(base, state_directory=settings.home)
            return
        if args.command == "open":
            if not webbrowser.open(base):
                print(f"Open {base} in your browser")
            return
        if args.command == "doctor":
            sys.exit(0 if doctor(settings) else 1)
        params: dict[str, str] = {}
        if args.command == "status":
            path = "/api/status"
        elif args.command == "trails":
            path = "/api/trails"
            params["q"] = args.query
            params.update(limit=str(args.limit), offset=str(args.offset))
            params.update(
                {
                    field: str(getattr(args, field))
                    for field in (
                        "sort",
                        "order",
                        "source",
                        "status",
                        "trail_type",
                        "model",
                        "agent",
                        "after",
                        "before",
                    )
                }
            )
        else:
            path = f"/api/trails/{args.trail_id}"
            if args.command == "export":
                path += "/export"
            else:
                path += "/events"
                params.update(limit=str(args.limit), offset=str(args.offset))
        with httpx.Client(timeout=30, trust_env=False) as client:
            response = client.get(base + path, params=params)
            if response.is_error:
                print(
                    f"Sitrails: {response.status_code} {response.json().get('detail')}",
                    file=sys.stderr,
                )
                sys.exit(1)
            print(json.dumps(response.json(), indent=2, ensure_ascii=True))
    except UpdateError as exc:
        print(f"Sitrails: update failed ({exc})", file=sys.stderr)
        sys.exit(1)
    except ValueError as exc:
        print(f"Sitrails: {exc}", file=sys.stderr)
        sys.exit(1)
    except (OSError, sqlite3.Error) as exc:
        print(f"Sitrails: configuration or storage failure ({type(exc).__name__})", file=sys.stderr)
        sys.exit(1)
    except httpx.HTTPError:
        print("Sitrails is unreachable. Run 'sitrails start' first.", file=sys.stderr)
        sys.exit(1)
