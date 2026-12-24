from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace

import httpx
import pytest
from network import serve

from sitrails import __version__
from sitrails.app import create_app
from sitrails.cli import doctor, main
from sitrails.config import Settings
from sitrails.updater import Release, UpdateError, install_release, latest_release


def cli(base, *args):
    port = base.rsplit(":", 1)[1]
    return subprocess.run(
        [sys.executable, "-c", "from sitrails.cli import main; main()", "--port", port, *args],
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_cli_launch_uses_configuration_home_without_foreground_start(settings, monkeypatch):
    calls = []
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda: settings)
    monkeypatch.setattr(
        "sitrails.launcher.launch", lambda home, *, browser=False: calls.append((home, browser))
    )
    home = settings.home / "custom configuration"
    monkeypatch.setattr(sys, "argv", ["sitrails", "launch", "--home", str(home)])
    main()
    assert calls == [(str(home), False)]


def test_cli_launch_browser_flag_forces_the_system_browser(settings, monkeypatch):
    calls = []
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda: settings)
    monkeypatch.setattr(
        "sitrails.launcher.launch", lambda home, *, browser=False: calls.append((home, browser))
    )
    home = settings.home / "custom configuration"
    monkeypatch.setattr(sys, "argv", ["sitrails", "launch", "--browser", "--home", str(home)])
    main()
    assert calls == [(str(home), True)]


def test_reset_alerts_requires_confirmation(settings, monkeypatch):
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda: settings)
    monkeypatch.setattr(sys, "argv", ["sitrails", "reset-alerts"])
    with pytest.raises(SystemExit) as failure:
        main()
    assert failure.value.code == 2
    assert not (settings.home / "sitrails.db").exists()


def test_reset_alerts_rejects_missing_database(settings, monkeypatch, capsys):
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda: settings)
    monkeypatch.setattr(sys, "argv", ["sitrails", "reset-alerts", "--confirm"])
    with pytest.raises(SystemExit) as failure:
        main()
    assert failure.value.code == 1
    assert "No recorder database found" in capsys.readouterr().err
    assert not (settings.home / "sitrails.db").exists()


def test_reset_alerts_clears_findings_without_removing_evidence(settings, monkeypatch, capsys):
    from uuid import uuid4

    from sitrails.models import Actor, Event, Source
    from sitrails.storage import Store

    store = Store(settings.home)
    store.append(
        Event(
            trail_id=uuid4(), source=Source(type="test", name="Test", instance="local"),
            actor=Actor(type="agent", name="Test"), kind="model.request",
            subject="Synthetic input",
        ),
        {"content": "ghp_syntheticResetCredential123456789"},
    )
    store.scan_threats()
    with store.connection() as db:
        assert db.execute("SELECT COUNT(*) FROM threat_alerts").fetchone()[0] == 1
        before = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        cursor = tuple(db.execute("SELECT * FROM threat_scan").fetchone())
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda: settings)
    monkeypatch.setattr(sys, "argv", ["sitrails", "reset-alerts", "--confirm"])
    main()
    assert "Audit evidence and rules preserved" in capsys.readouterr().out
    with store.connection() as db:
        assert db.execute("SELECT COUNT(*) FROM threat_alerts").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == before
        assert tuple(db.execute("SELECT * FROM threat_scan").fetchone()) == cursor


def test_bare_command_starts_recorder(settings, monkeypatch, capsys):
    app = object()
    started = {}
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda: settings)
    monkeypatch.setattr("sitrails.runtime.create_app", lambda configured, **kwargs: app)

    class Server:
        def __init__(self, config):
            started.update(target=config.app, host=config.host, port=config.port)

        def run(self):
            pass

    monkeypatch.setattr("sitrails.runtime.uvicorn.Server", Server)
    monkeypatch.setattr(sys, "argv", ["sitrails"])

    main()

    assert started["target"] is app
    assert started["host"] == "127.0.0.1"
    assert started["port"] == settings.port
    assert "Sitrails: http://127.0.0.1" in capsys.readouterr().out


@pytest.mark.parametrize(
    "arguments,environment,expected",
    [
        ([], None, True),
        (["start"], None, True),
        (["start", "--no-otel"], None, False),
        (["start"], "false", False),
        (["start", "--otel"], "false", True),
        (["start", "--no-otel"], "true", False),
    ],
)
def test_cli_otel_default_and_explicit_opt_out(
    settings, monkeypatch, capsys, arguments, environment, expected
):
    monkeypatch.setenv("SITRAILS_HOME", str(settings.home))
    monkeypatch.delenv("SITRAILS_OTEL_ENABLED", raising=False)
    if environment is not None:
        monkeypatch.setenv("SITRAILS_OTEL_ENABLED", environment)
    configured = []
    monkeypatch.setattr(
        "sitrails.runtime.create_app", lambda value, **kwargs: configured.append(value)
    )

    class Server:
        def __init__(self, config):
            pass

        def run(self):
            pass

    monkeypatch.setattr("sitrails.runtime.uvicorn.Server", Server)
    monkeypatch.setattr(sys, "argv", ["sitrails", *arguments])
    main()
    assert configured[0].otel_enabled is expected
    output = capsys.readouterr().out
    assert f"receiver {'enabled' if expected else 'disabled'}" in output


def test_otel_settings_default_environment_and_source_validation(monkeypatch):
    monkeypatch.delenv("SITRAILS_OTEL_ENABLED", raising=False)
    assert Settings().otel_enabled
    assert Settings.from_env().otel_enabled
    monkeypatch.setenv("SITRAILS_OTEL_ENABLED", "false")
    assert not Settings.from_env().otel_enabled
    assert Settings.from_env(otel_enabled=True).otel_enabled
    monkeypatch.setenv("SITRAILS_OTEL_ENABLED", "invalid")
    with pytest.raises(ValueError, match="SITRAILS_OTEL_ENABLED"):
        Settings.from_env()
    only_otel = Settings(
        proxy_enabled=False,
        copilot_auto_discover=False,
        eva_enabled=False,
        lmstudio_enabled=False,
    )
    assert only_otel.otel_enabled
    with pytest.raises(ValueError, match="capture source"):
        replace(only_otel, otel_enabled=False)


def test_cli_otel_switches_are_mutually_exclusive(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["sitrails", "start", "--otel", "--no-otel"])
    with pytest.raises(SystemExit) as failure:
        main()
    assert failure.value.code == 2


def test_version_and_update_commands(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["sitrails", "version"])
    main()
    assert capsys.readouterr().out.strip() == f"Sitrails {__version__}"

    called = []
    monkeypatch.setattr("sitrails.cli.update", lambda check_only: called.append(check_only))
    monkeypatch.setattr(sys, "argv", ["sitrails", "update", "--check"])
    main()
    assert called == [True]


def test_latest_release_requires_stable_semver_tag():
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"tag_name": "v0.2.0"})
        )
    ) as client:
        assert latest_release(client) == Release("v0.2.0", (0, 2, 0))

    with httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"tag_name": "latest"})
        )
    ) as client:
        try:
            latest_release(client)
        except UpdateError as exc:
            assert "unsupported release version" in str(exc)
        else:
            raise AssertionError("invalid release tag was accepted")


@pytest.mark.parametrize("s3_enabled", [False, True])
@pytest.mark.parametrize("tray_enabled", [False, True])
@pytest.mark.parametrize("radar_enabled", [False, True])
def test_install_release_uses_uv_tool(monkeypatch, s3_enabled, tray_enabled, radar_enabled):
    commands = []
    installed = set()
    if s3_enabled:
        installed.update({"boto3", "keyring"})
    if tray_enabled:
        installed.update({"pystray", "PIL"})
    if radar_enabled:
        installed.add("gguf_radar")
    monkeypatch.setattr(
        "sitrails.updater.find_spec", lambda name: object() if name in installed else None,
    )
    monkeypatch.setattr("sitrails.updater.shutil.which", lambda name: "/usr/bin/uv")
    monkeypatch.setattr(
        "sitrails.updater.subprocess.run",
        lambda command, check: commands.append((command, check)) or subprocess.CompletedProcess(
            command, 0
        ),
    )

    install_release(Release("v0.2.0", (0, 2, 0)))

    assert commands == [
        (
            [
                "/usr/bin/uv",
                "tool",
                "install",
                "--force",
                *(["--extra", "s3"] if s3_enabled else []),
                *(["--extra", "tray"] if tray_enabled else []),
                *(["--extra", "radar"] if radar_enabled else []),
                "https://github.com/appatalks/sitrails/archive/refs/tags/v0.2.0.tar.gz",
            ],
            False,
        )
    ]


def test_cli_workflows_against_live_recorder(settings):
    def upstream(request):
        return httpx.Response(200, json={"model": "fixture", "choices": []})

    with serve(
        lambda port: create_app(replace(settings, port=port), httpx.MockTransport(upstream))
    ) as (_, base):
        with httpx.Client(trust_env=False) as client:
            response = client.post(
                base + "/v1/chat/completions",
                json={
                    "model": "fixture",
                    "messages": [{"role": "user", "content": "CLI sorted Trail"}],
                },
            )
        trail = response.headers["x-sitrails-trail-id"]
        status = cli(base, "status")
        assert status.returncode == 0 and json.loads(status.stdout)["recording"]
        trails = cli(base, "trails", "--query", "model:fixture")
        assert trails.returncode == 0 and json.loads(trails.stdout)["total"] == 1
        sorted_trails = cli(
            base,
            "trails",
            "--sort",
            "name",
            "--order",
            "asc",
            "--source",
            "openai_proxy",
            "--type",
            "activity",
        )
        assert sorted_trails.returncode == 0
        assert json.loads(sorted_trails.stdout)["items"][0]["title_event_id"]
        inspect = cli(base, "inspect", trail, "--limit", "1", "--offset", "1")
        assert inspect.returncode == 0
        assert json.loads(inspect.stdout)["items"][0]["kind"] == "model.response"
        export = cli(base, "export", trail)
        assert export.returncode == 0 and json.loads(export.stdout)["format"] == "sitrails.trail"
        bad_query = cli(base, "trails", "--query", "status:unknown")
        assert bad_query.returncode == 1 and "Invalid status" in bad_query.stderr


def test_doctor_without_model_server(settings, monkeypatch, capsys):
    real_client = httpx.Client

    def unavailable(request):
        raise httpx.ConnectError("synthetic-secret")

    monkeypatch.setattr(
        "sitrails.cli.httpx.Client",
        lambda **kwargs: real_client(
            transport=httpx.MockTransport(unavailable),
            **kwargs,
        ),
    )
    assert not doctor(settings)
    output = capsys.readouterr().out
    assert "Upstream: unreachable" in output and "synthetic-secret" not in output


def test_cli_discovery_does_not_read_sources(tmp_path):
    import os

    base = tmp_path / "Library/Application Support" if sys.platform == "darwin" else tmp_path
    root = base / "Code/User/workspaceStorage/workspace/chatSessions"
    root.mkdir(parents=True)
    (root / "unreadable.jsonl").write_text("This is not session data")
    environment = {
        **os.environ,
        "XDG_CONFIG_HOME": str(tmp_path),
        "APPDATA": str(tmp_path),
        "HOME": str(tmp_path),
    }
    result = subprocess.run(
        [sys.executable, "-c", "from sitrails.cli import main; main()", "copilot-paths"],
        env=environment,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0 and str(root) in result.stdout
    assert "This is not session data" not in result.stdout
