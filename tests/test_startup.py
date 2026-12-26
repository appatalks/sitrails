from __future__ import annotations

import os
from dataclasses import replace

import pytest

from sitrails.startup import StartupManager, StartupSettings, load_startup, save_startup


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
def test_login_startup_roundtrip(settings, tmp_path, monkeypatch, platform):
    import plistlib

    from sitrails.autostart import LoginSettings, LoginStartup

    monkeypatch.setattr("sitrails.autostart.sys.platform", platform)
    monkeypatch.setattr("sitrails.autostart.Path.home", lambda: tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    monkeypatch.setattr("sitrails.autostart.find_spec", lambda name: object())
    manager = LoginStartup(settings, {"capture_content": False})
    assert not manager.report()["enabled"]
    assert not manager.directory.exists()
    report = manager.save(LoginSettings(enabled=True, tray=True))
    assert report["enabled"] and report["tray"]
    recorder = manager.paths["recorder"]
    if os.name != "nt":
        assert recorder.stat().st_mode & 0o777 == 0o600
    assert "--metadata-only" in manager.command("recorder")
    assert str(settings.home) in manager.command("tray")
    if platform == "darwin":
        data = plistlib.loads(recorder.read_bytes())
        assert data["ProgramArguments"] == manager.command("recorder")
        assert data["RunAtLoad"] and not data["KeepAlive"]
    elif platform == "win32":
        contents = recorder.read_text(encoding="utf-16")
        assert "Shell.Application" in contents
        assert "--metadata-only" in contents
        assert "shell.ShellExecute" in contents
        assert recorder.parent == tmp_path / "Roaming/Microsoft/Windows/Start Menu/Programs/Startup"
    else:
        assert "Type=Application" in recorder.read_text()
        assert "Terminal=false" in recorder.read_text()
    manager.save(LoginSettings(enabled=True, tray=False))
    assert not manager.paths["tray"].exists()
    manager.save(LoginSettings(enabled=False))
    assert not manager.report()["enabled"]
    assert not recorder.exists()


def test_login_startup_rejects_symlinks_and_unavailable_tray(settings, tmp_path, monkeypatch):
    from sitrails.autostart import LoginSettings, LoginStartup

    monkeypatch.setattr("sitrails.autostart.sys.platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr("sitrails.autostart.find_spec", lambda name: None)
    manager = LoginStartup(settings)
    with pytest.raises(ValueError, match="bindings"):
        manager.save(LoginSettings(enabled=True, tray=True))
    manager.directory.mkdir()
    target = tmp_path / "unrelated"
    target.write_text("unchanged")
    manager.paths["recorder"].symlink_to(target)
    with pytest.raises(ValueError, match="Symlinked"):
        manager.save(LoginSettings(enabled=False))
    assert target.read_text() == "unchanged"


def test_login_startup_registration_failure_rolls_back(settings, tmp_path, monkeypatch):
    import os

    from sitrails.autostart import LoginSettings, LoginStartup

    monkeypatch.setattr("sitrails.autostart.sys.platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setattr("sitrails.autostart.find_spec", lambda name: object())
    manager = LoginStartup(settings)
    original = os.replace

    def replace_entry(source, target):
        if target == manager.paths["tray"]:
            raise OSError("Synthetic tray entry failure")
        return original(source, target)

    monkeypatch.setattr("sitrails.autostart.os.replace", replace_entry)
    with pytest.raises(OSError, match="Synthetic"):
        manager.save(LoginSettings(enabled=True, tray=True))
    assert not manager.report()["enabled"]
    assert not manager.report()["tray"]
    assert not list(manager.directory.glob(".sitrails-*"))


def test_login_startup_serializes_saves_and_status_across_instances(
    settings, tmp_path, monkeypatch,
):
    from concurrent.futures import ThreadPoolExecutor, TimeoutError
    from threading import Event

    from sitrails.autostart import LoginSettings, LoginStartup

    monkeypatch.setattr("sitrails.autostart.sys.platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "login-config"))
    monkeypatch.setattr("sitrails.autostart.find_spec", lambda name: object())
    enabling = LoginStartup(settings)
    disabling = LoginStartup(settings)
    entered = Event()
    release = Event()
    disable_started = Event()
    original = enabling.write

    def paused_write(path, payload):
        original(path, payload)
        if path == enabling.paths["recorder"]:
            entered.set()
            assert release.wait(3)

    def disable():
        disable_started.set()
        return disabling.save(LoginSettings(enabled=False))

    monkeypatch.setattr(enabling, "write", paused_write)
    with ThreadPoolExecutor(max_workers=3) as pool:
        enabled = pool.submit(enabling.save, LoginSettings(enabled=True, tray=True))
        try:
            assert entered.wait(2)
            disabled = pool.submit(disable)
            assert disable_started.wait(2)
            status = pool.submit(disabling.report)
            with pytest.raises(TimeoutError):
                status.result(timeout=0.1)
            assert not disabled.done()
        finally:
            release.set()
        assert enabled.result(timeout=2)["tray"] is True
        assert disabled.result(timeout=2)["enabled"] is False
        status.result(timeout=2)
    assert not enabling.report()["enabled"]
    assert not enabling.report()["tray"]


@pytest.mark.parametrize("source", ["proxy", "custom-session"])
def test_login_command_loads_saved_sole_source_before_privacy_flags(
    settings, tmp_path, monkeypatch, source,
):
    import socket
    import subprocess
    import sys

    import httpx
    from network import eventually

    from sitrails.autostart import LoginStartup
    from sitrails.cli import main

    configuration_home = tmp_path / "configuration with spaces"
    session_home = tmp_path / "custom sessions" / "chatSessions"
    session_home.mkdir(parents=True)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    configured = replace(
        settings, home=tmp_path / "separate evidence", port=port,
        proxy_enabled=source == "proxy",
        copilot_sessions=session_home if source == "custom-session" else None,
        otel_enabled=False, copilot_auto_discover=False, eva_enabled=False, lmstudio_enabled=False,
    )
    configuration = configuration_home / "startup.json"
    save_startup(configuration, StartupSettings.from_settings(configured), settings)
    locked = {
        "capture_content": False, "otel_enabled": False, "copilot_auto_discover": False,
        "eva_enabled": False, "lmstudio_enabled": False,
    }
    if source == "custom-session":
        locked["proxy_enabled"] = False
    command = LoginStartup(configured, locked, configuration).command("recorder")
    called = []
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda **kwargs: settings)
    monkeypatch.setattr(
        "sitrails.runtime.run_recorder", lambda base, locks: called.append((base, locks)),
    )
    monkeypatch.setattr(sys, "argv", ["sitrails", *command[3:]])
    main()
    base, restrictions = called[0]
    assert base.home == configuration_home
    actual = load_startup(configuration, base)
    assert actual.home == configured.home
    assert actual.proxy_enabled == configured.proxy_enabled
    assert actual.copilot_sessions == configured.copilot_sessions
    assert restrictions == locked
    process = subprocess.Popen(
        command, cwd=tmp_path, env={
            "PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path),
            "USERPROFILE": str(tmp_path), "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        },
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        with httpx.Client(timeout=1, trust_env=False) as client:
            url = f"http://127.0.0.1:{port}"

            def ready():
                if process.poll() is not None:
                    raise AssertionError(process.communicate()[0])
                try:
                    return client.get(url + "/api/settings").status_code == 200
                except httpx.HTTPError:
                    return False

            eventually(ready, timeout=10)
            active = client.get(url + "/api/settings").json()["startup"]["active"]
            assert active["home"] == str(configured.home)
            assert active["proxy_enabled"] == configured.proxy_enabled
            assert active["capture_content"] is False
            assert active["otel_enabled"] is False
            assert client.post(url + "/api/shutdown").status_code == 200
            output, _ = process.communicate(timeout=10)
            assert process.returncode == 0, output
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=5)


def test_login_startup_escaping_and_unsupported_platform(settings, tmp_path, monkeypatch):
    from sitrails.autostart import LoginSettings, LoginStartup

    monkeypatch.setattr("sitrails.autostart.sys.platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    configured = replace(settings, home=tmp_path / 'space "quote" $cash %field')
    contents = LoginStartup(configured).contents("recorder").decode()
    assert "%%field" in contents
    assert '\\\\"quote\\\\"' in contents
    assert "\\\\$cash" in contents
    with pytest.raises(ValueError, match="control characters"):
        LoginStartup(replace(settings, home=tmp_path / "bad\npath")).contents("recorder")
    monkeypatch.setattr("sitrails.autostart.sys.platform", "unsupported")
    manager = LoginStartup(settings)
    assert not manager.report()["supported"]
    with pytest.raises(ValueError, match="Linux, macOS, and Windows"):
        manager.save(LoginSettings(enabled=True))


def test_startup_configuration_roundtrip_and_validation(settings):
    path = settings.home / "startup.json"
    assert load_startup(path, settings) == settings
    desired = StartupSettings.from_settings(replace(settings, port=8123, max_body_bytes=4096))
    saved = save_startup(path, desired, settings)
    assert load_startup(path, settings) == saved
    assert saved.port == 8123
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    for changes in (
        {"upstream": "http://example.invalid/v1"}, {"upstream": "https://user:pass@example.invalid"},
        {"port": 1234}, {"home": "/"},
    ):
        invalid = desired.model_copy(update=changes)
        with pytest.raises(ValueError):
            save_startup(path, invalid, settings)
        assert load_startup(path, settings) == saved


async def test_login_startup_api(settings, tmp_path, monkeypatch):
    import httpx

    from sitrails.app import create_app

    monkeypatch.setattr("sitrails.autostart.sys.platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "login-config"))
    monkeypatch.setattr("sitrails.autostart.find_spec", lambda name: object())
    app = create_app(settings)
    async with app.router.lifespan_context(app), httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
    ) as http:
        report = await http.get("/api/login-startup")
        assert report.status_code == 200
        assert not report.json()["enabled"]
        assert (await http.put("/api/login-startup", json={
            "enabled": "true", "tray": False,
        })).status_code == 422
        assert (await http.put("/api/login-startup", json={
            "enabled": False, "tray": True,
        })).status_code == 422
        assert (await http.put("/api/login-startup", json={
            "enabled": True,
        }, headers={"origin": "https://example.invalid"})).status_code == 403
        saved = await http.put("/api/login-startup", json={"enabled": True, "tray": True})
        assert saved.status_code == 200
        assert saved.json()["enabled"] and saved.json()["tray"]
        assert (tmp_path / "login-config/autostart/sitrails.desktop").exists()
        assert load_startup(settings.home / "startup.json", settings) == settings
        assert not (await http.get("/api/settings")).json()["startup"]["restart_required"]
        removed = await http.put("/api/login-startup", json={"enabled": False})
        assert removed.status_code == 200
        assert not removed.json()["enabled"] and not removed.json()["tray"]


def test_cli_tray_uses_saved_login_configuration(settings, tmp_path, monkeypatch):
    import sys

    from sitrails.cli import main

    home = tmp_path / "custom home"
    configured = replace(settings, home=home, port=8765)
    save_startup(home / "startup.json", StartupSettings.from_settings(configured), configured)
    calls = []
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda: settings)
    monkeypatch.setattr(
        "sitrails.tray.run_tray", lambda base, **kwargs: calls.append((base, kwargs))
    )
    monkeypatch.setattr(sys, "argv", ["sitrails", "tray", "--home", str(home)])
    main()
    assert calls == [("http://127.0.0.1:8765", {"state_directory": home})]


@pytest.mark.parametrize("width", [1440, 390])
@pytest.mark.parametrize("platform", ["linux", "win32"])
def test_login_startup_browser(settings, request, tmp_path, monkeypatch, width, platform):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from network import serve
    from playwright.sync_api import expect, sync_playwright

    from sitrails.app import create_app

    config = tmp_path / "login-config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    monkeypatch.setenv("APPDATA", str(config))
    monkeypatch.setattr("sitrails.autostart.sys.platform", platform)
    monkeypatch.setattr("sitrails.autostart.find_spec", lambda name: object())
    if platform == "win32":
        directory = config / "Microsoft/Windows/Start Menu/Programs/Startup"
        recorder_path = directory / "Sitrails.vbs"
        tray_path = directory / "Sitrails-tray.vbs"
    else:
        directory = config / "autostart"
        recorder_path = directory / "sitrails.desktop"
        tray_path = directory / "sitrails-tray.desktop"
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 1000})
                failures = []
                page.on("pageerror", lambda failure: failures.append(str(failure)))
                page.goto(base + "/#settings")
                page.get_by_role("tab", name="Login", exact=True).click()
                enabled = page.get_by_label("Start Sitrails at login", exact=True)
                tray = page.get_by_label("Start tray icon at login", exact=True)
                save = page.get_by_role("button", name="Save login settings", exact=True)
                expect(enabled).to_be_enabled()
                expect(enabled).not_to_be_checked()
                expect(tray).to_be_disabled()
                assert not directory.exists()
                enabled.check()
                tray.check()
                page.route("**/api/login-startup", lambda route: route.fulfill(
                    status=503, json={"detail": "Login settings temporarily unavailable"}
                ) if route.request.method == "PUT" else route.continue_())
                save.click()
                expect(page.locator("#login-error")).to_contain_text("temporarily unavailable")
                expect(save).to_be_enabled()
                assert not directory.exists()
                page.unroute("**/api/login-startup")
                save.click()
                expect(page.locator("#login-status")).to_have_text("Saved. Applies at next login.")
                assert recorder_path.exists()
                assert tray_path.exists()
                page.reload()
                page.get_by_role("tab", name="Login", exact=True).click()
                expect(enabled).to_be_checked()
                expect(tray).to_be_checked()
                page.locator("#login-startup-form").scroll_into_view_if_needed()
                page.locator("#login-startup-form").screenshot(
                    path=str(tmp_path / f"login-startup-{platform}-{width}.png")
                )
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                enabled.uncheck()
                expect(tray).not_to_be_checked()
                expect(tray).to_be_disabled()
                save.click()
                expect(page.locator("#login-status")).to_have_text("Saved. Applies at next login.")
                assert not recorder_path.exists()
                assert not tray_path.exists()
                page.route("**/api/login-startup", lambda route: route.fulfill(json={
                    "supported": True, "enabled": False, "tray": False, "tray_available": False,
                }))
                page.reload()
                page.get_by_role("tab", name="Login", exact=True).click()
                expect(enabled).to_be_enabled()
                enabled.check()
                expect(tray).to_be_disabled()
                expect(save).to_be_enabled()
                expect(page.locator("#login-status")).to_contain_text("dependencies")
                assert not failures
            finally:
                browser.close()


def test_startup_rejects_symlink(settings, tmp_path):
    target = tmp_path / "outside.json"
    target.write_text("unchanged")
    settings.home.mkdir()
    path = settings.home / "startup.json"
    path.symlink_to(target)
    with pytest.raises(OSError):
        save_startup(path, StartupSettings.from_settings(settings), settings)
    with pytest.raises(OSError):
        load_startup(path, settings)
    assert target.read_text() == "unchanged"


def test_s3_startup_roundtrip_and_legacy_configuration(settings):
    path = settings.home / "startup.json"
    configured = replace(
        settings, s3_bucket="audit-test-bucket", s3_prefix="audit/workstation",
        s3_region="us-east-1", s3_profile="audit",
    )
    desired = StartupSettings.from_settings(configured)
    save_startup(path, desired, settings)
    assert load_startup(path, settings) == configured
    legacy = desired.model_dump(exclude={"s3_bucket", "s3_prefix", "s3_region", "s3_profile"})
    assert StartupSettings.model_validate(legacy).apply(configured) == configured
    with pytest.raises(ValueError, match="bucket"):
        save_startup(path, desired.model_copy(update={"s3_bucket": "s3://invalid"}), settings)
    assert load_startup(path, settings) == configured


async def test_startup_api_pending_validation_and_restart(settings, monkeypatch):
    import httpx

    from sitrails.app import create_app

    monkeypatch.setattr("sitrails.s3_forwarding.S3Forwarder.require_dependencies", lambda: None)

    settings = replace(settings, capture_content=False)
    startup = StartupManager(settings, locked={"capture_content": False})
    called = []
    startup.restart = lambda: called.append(True)
    app = create_app(settings, startup=startup)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
    ) as client:
        response = await client.get("/api/settings")
        assert not response.json()["startup"]["restart_required"]
        options = StartupSettings.from_settings(settings).model_dump(mode="json")
        options.update(capture_content=False, max_body_bytes=4096)
        saved = await client.put("/api/startup-settings", json=options)
        assert saved.status_code == 200
        assert saved.json()["restart_required"]
        assert saved.json()["active"]["max_body_bytes"] == settings.max_body_bytes
        assert saved.json()["pending"]["max_body_bytes"] == 4096
        forwarding = {
            **options, "s3_bucket": "audit-test-bucket", "s3_prefix": "audit/test",
            "s3_region": "us-east-1", "s3_profile": "audit",
        }
        forwarded = await client.put("/api/startup-settings", json=forwarding)
        assert forwarded.status_code == 200
        assert forwarded.json()["pending"]["s3_bucket"] == "audit-test-bucket"
        assert forwarded.json()["active"]["s3_bucket"] == ""
        assert (await client.put("/api/startup-settings", json={
            **forwarding, "s3_bucket": "s3://invalid",
        })).status_code == 422
        invalid = {**options, "upstream": "http://example.invalid"}
        assert (await client.put("/api/startup-settings", json=invalid)).status_code == 422
        assert (await client.put("/api/startup-settings", json={
            **options, "capture_content": True,
        })).status_code == 422
        assert (await client.put("/api/startup-settings", content=b"x" * 16385)).status_code == 413
        assert (await client.post("/api/restart", headers={
            "origin": "https://example.invalid",
        })).status_code == 403
        app.state.recorder.active = 1
        assert (await client.post("/api/restart")).status_code == 409
        app.state.recorder.active = 0
        assert (await client.post("/api/restart")).status_code == 200
        assert called == [True]
        assert (await client.post("/api/restart")).status_code == 409
        assert app.state.recorder.configuration_transition
    await app.state.recorder.client.aclose()


async def test_embedded_launch_does_not_claim_restart_support(client):
    http, _ = client
    assert not (await http.get("/api/settings")).json()["startup"]["restart_supported"]
    assert (await http.post("/api/restart")).status_code == 409
    assert (await http.post("/api/shutdown")).status_code == 409


async def test_shutdown_api_is_local_idle_only_and_preserves_evidence(settings):
    import httpx
    from test_core import event

    from sitrails.app import create_app

    startup = StartupManager(settings)
    stopped = []
    startup.shutdown = lambda: stopped.append(True)
    app = create_app(settings, startup=startup)
    app.state.store.append(event(), {"content": "Synthetic evidence preserved on quit"})
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as http:
            assert (await http.get("/api/shutdown")).status_code == 405
            assert (await http.post("/api/shutdown", headers={
                "origin": "https://example.invalid",
            })).status_code == 403
            app.state.recorder.active = 1
            assert (await http.post("/api/shutdown")).status_code == 409
            assert not stopped
            app.state.recorder.active = 0
            startup.restarting = True
            assert (await http.post("/api/shutdown")).status_code == 409
            startup.restarting = False
            assert (await http.post("/api/shutdown")).json() == {"shutting_down": True}
            assert stopped == [True]
            assert startup.shutting_down
            assert app.state.recorder.configuration_transition
            assert app.state.store.trails()["total"] == 1
            assert (await http.post("/api/shutdown")).status_code == 409
            with pytest.raises(ValueError, match="shutdown"):
                startup.save(StartupSettings.from_settings(settings))
            with pytest.raises(ValueError, match="shutdown"):
                startup.prepare_restart()
    finally:
        await app.state.recorder.client.aclose()


def test_managed_restart_reloads_configuration(settings, monkeypatch):
    from sitrails.runtime import run_recorder

    monkeypatch.setattr("sitrails.s3_forwarding.S3Forwarder.require_dependencies", lambda: None)

    launched = []
    managers = []

    def factory(configured, startup):
        launched.append(configured)
        managers.append(startup)
        return object()

    class Server:
        def __init__(self, config):
            self.should_exit = False

        def run(self):
            if len(launched) == 1:
                desired = StartupSettings.from_settings(replace(
                    managers[-1].active, max_body_bytes=4096,
                    s3_bucket="audit-test-bucket", s3_region="us-east-1", s3_profile="audit",
                ))
                managers[-1].save(desired)
                managers[-1].prepare_restart()
                managers[-1].restart()
                assert self.should_exit

    monkeypatch.setattr("sitrails.runtime.create_app", factory)
    monkeypatch.setattr("sitrails.runtime.uvicorn.Server", Server)
    run_recorder(settings, {"capture_content": False})
    assert len(launched) == 2
    assert launched[1].max_body_bytes == 4096
    assert launched[1].s3_bucket == "audit-test-bucket"
    assert launched[1].s3_profile == "audit"
    assert not launched[1].capture_content


def test_restart_rejects_occupied_port_and_existing_data(settings, tmp_path):
    import socket

    manager = StartupManager(settings)
    manager.restart = lambda: None
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        occupied = listener.getsockname()[1]
        manager.save(StartupSettings.from_settings(replace(settings, port=occupied)))
        with pytest.raises(ValueError, match="port is unavailable"):
            manager.prepare_restart()
        assert not manager.restarting
    existing = tmp_path / "existing"
    existing.mkdir()
    (existing / "keep.txt").write_text("do not move")
    manager.save(StartupSettings.from_settings(replace(settings, home=existing)))
    with pytest.raises(ValueError, match="empty data directory"):
        manager.prepare_restart()
    assert (existing / "keep.txt").read_text() == "do not move"


def test_cli_purge_follows_saved_storage_location(settings, tmp_path, monkeypatch):
    import sys

    from sitrails.cli import main

    destination = tmp_path / "new-data"
    desired = StartupSettings.from_settings(replace(settings, home=destination))
    save_startup(settings.home / "startup.json", desired, settings)
    purged = []

    class Store:
        def __init__(self, home):
            self.home = home

        def purge_evidence(self):
            purged.append(self.home)
            return {}

    monkeypatch.setattr("sitrails.storage.Store", Store)
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda: settings)
    monkeypatch.setattr(sys, "argv", ["sitrails", "purge", "--confirm"])
    main()
    assert purged == [destination]


def test_cli_reset_alerts_follows_saved_storage_location(settings, tmp_path, monkeypatch):
    import sys

    from sitrails.cli import main

    destination = tmp_path / "new-data"
    destination.mkdir()
    (destination / "sitrails.db").touch()
    desired = StartupSettings.from_settings(replace(settings, home=destination))
    save_startup(settings.home / "startup.json", desired, settings)
    reset = []

    class Store:
        @classmethod
        def reset_threat_alerts_offline(cls, home):
            reset.append(home)
            return {}

    monkeypatch.setattr("sitrails.storage.Store", Store)
    monkeypatch.setattr("sitrails.cli.Settings.from_env", lambda: settings)
    monkeypatch.setattr(sys, "argv", ["sitrails", "reset-alerts", "--confirm"])
    main()
    assert reset == [destination]


@pytest.mark.parametrize("width", [1440, 390])
def test_startup_tabs_share_edits_and_reveal_invalid_fields(settings, request, width, monkeypatch):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from unittest.mock import Mock

    from network import serve
    from playwright.sync_api import expect, sync_playwright

    from sitrails.app import create_app

    monkeypatch.setattr("sitrails.s3_forwarding.S3Forwarder.require_dependencies", lambda: None)
    backend = Mock()
    backend.get_password.return_value = None
    monkeypatch.setattr("sitrails.s3_credentials.native_backend", lambda: backend)

    def factory(port):
        configured = replace(settings, port=port)
        manager = StartupManager(configured)
        manager.restart = lambda: None
        return create_app(configured, startup=manager)

    with serve(factory) as (_, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 1000})
            writes = []
            page.on("request", lambda req: writes.append(req.url)
                    if req.method == "PUT" and req.url.endswith("/api/startup-settings") else None)
            page.goto(base + "/#settings")
            original = page.request.get(base + "/api/settings").json()["startup"]["pending"]
            forwarding = page.get_by_role("tab", name="Forwarding", exact=True)
            service = page.get_by_role("tab", name="Service", exact=True)
            forwarding.click()
            page.locator("#startup-s3_bucket").fill("audit-test-bucket")
            service.click()
            page.locator("#startup-max_body_bytes").fill("4096")
            page.locator("#startup-port").fill("")
            forwarding.click()
            expect(page.locator("#startup-s3_bucket")).to_have_value("audit-test-bucket")
            assert not writes
            assert page.request.get(base + "/api/settings").json()["startup"]["pending"] == original

            for button in ("#startup-save", "#startup-restart"):
                page.locator(button).click()
                expect(service).to_have_attribute("aria-selected", "true")
                expect(page.locator("#startup-port")).to_be_focused()
                expect(page.locator("#startup-max_body_bytes")).to_have_value("4096")
                assert not writes
                forwarding.click()

            service.click()
            page.locator("#startup-port").fill(str(original["port"]))
            forwarding.click()
            page.locator("#startup-save").click()
            expect(page.locator("#startup-status")).to_contain_text("pending a restart")
            pending = page.request.get(base + "/api/settings").json()["startup"]["pending"]
            assert pending["s3_bucket"] == "audit-test-bucket"
            assert pending["max_body_bytes"] == 4096
            assert len(writes) == 1
            service.click()
            expect(page.locator("#startup-max_body_bytes")).to_have_value("4096")
            page.locator("#startup-discard").click()
            expect(page.locator("#startup-max_body_bytes")).to_have_value(
                str(original["max_body_bytes"])
            )
            forwarding.click()
            expect(page.locator("#startup-s3_bucket")).to_have_value(original["s3_bucket"])
            for field in ("s3-access-key-id", "s3-secret-access-key", "s3-session-token"):
                page.locator(f"#{field}").fill("synthetic-unsaved-value")
            service.click()
            page.locator("#settings-close").click()
            for field in ("s3-access-key-id", "s3-secret-access-key", "s3-session-token"):
                expect(page.locator(f"#{field}")).to_have_value("")
        finally:
            browser.close()


@pytest.mark.parametrize(
    "viewport",
    [
        {"width": 1440, "height": 900},
        {"width": 390, "height": 900},
        {"width": 320, "height": 480},
    ],
    ids=["desktop", "mobile", "compact-mobile"],
)
@pytest.mark.parametrize("action", ["restart", "purge"])
@pytest.mark.parametrize("switch_during_reconnect", [False, True])
def test_restart_and_purge_errors_remain_accessible(
    settings, request, viewport, action, switch_during_reconnect,
):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from network import serve
    from playwright.sync_api import expect, sync_playwright

    from sitrails.app import create_app

    def factory(port):
        configured = replace(settings, port=port)
        manager = StartupManager(configured)
        manager.restart = lambda: None
        return create_app(configured, startup=manager)

    with serve(factory) as (_, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport=viewport)
            page.clock.install()
            state = {"fail_action": True, "reconnecting": False}

            def action_route(route):
                if state["fail_action"]:
                    route.fulfill(status=409, json={"detail": "Synthetic restart failure"})
                else:
                    state["reconnecting"] = True
                    route.fulfill(json={"url": base})

            def settings_route(route):
                if state["reconnecting"] and route.request.method == "GET":
                    route.fulfill(status=503, json={"detail": "Synthetic reconnect failure"})
                else:
                    route.continue_()

            page.route(f"**/api/{action}", action_route)
            page.route("**/api/settings", settings_route)
            page.goto(base + "/#settings")
            page.get_by_role(
                "tab", name="Service" if action == "restart" else "Storage", exact=True,
            ).click()
            page.locator("#startup-restart" if action == "restart" else "#purge-open").click()
            dialog = page.locator(f"#{action}-confirm-dialog")
            expect(dialog).to_be_visible()
            page.locator(f"#{action}-confirm").click()
            alert = dialog.locator(f"#{action}-error")
            expect(alert).to_have_attribute("role", "alert")
            expect(alert).to_be_visible()
            expect(alert).to_contain_text("Synthetic restart failure")
            expect(page.locator(f"#{action}-confirm")).to_be_enabled()

            state["fail_action"] = False
            page.locator(f"#{action}-confirm").click()
            expect(dialog).to_be_hidden()
            link = page.locator("#startup-reconnect")
            expect(link).to_have_attribute("href", base + "/#settings")
            expect(link).to_have_text("Open restarted recorder")
            if switch_during_reconnect:
                page.get_by_role("tab", name="Display", exact=True).click()
            page.clock.fast_forward(121000 if action == "purge" else 31000)
            error = page.locator("#startup-error")
            expect(error).to_have_attribute("role", "alert")
            expect(error).to_contain_text("Automatic reconnect timed out", timeout=10000)
            expect(error).to_be_in_viewport()
            expect(link).to_be_in_viewport()
            selected_tab = "Display" if switch_during_reconnect else (
                "Service" if action == "restart" else "Storage"
            )
            expect(page.get_by_role("tab", name=selected_tab, exact=True)).to_have_attribute(
                "aria-selected", "true",
            )
            visible_on_current_tab = {
                "timeout alert": error.is_visible(), "reconnect link": link.is_visible(),
            }
            page.get_by_role("tab", name="Service", exact=True).click()
            expect(error).to_be_visible()
            expect(link).to_be_visible()
            assert visible_on_current_tab == {
                "timeout alert": True, "reconnect link": True,
            }
        finally:
            browser.close()


def test_startup_settings_browser(settings, request, tmp_path, monkeypatch):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from dataclasses import replace
    from unittest.mock import Mock

    from network import serve
    from playwright.sync_api import expect, sync_playwright

    from sitrails.app import create_app

    vault = {}
    backend = Mock()
    backend.get_password.side_effect = lambda service, username: vault.get(username)
    backend.set_password.side_effect = (
        lambda service, username, value: vault.update({username: value})
    )
    backend.delete_password.side_effect = lambda service, username: vault.pop(username)
    monkeypatch.setattr("sitrails.s3_credentials.native_backend", lambda: backend)
    monkeypatch.setattr("sitrails.s3_forwarding.S3Forwarder.require_dependencies", lambda: None)

    def factory(port):
        configured = replace(settings, port=port, capture_content=False)
        manager = StartupManager(configured, locked={"capture_content": False})
        manager.restart = lambda: None
        return create_app(configured, startup=manager)

    with serve(factory) as (app, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 1000})
                failures = []
                page.on("pageerror", lambda error: failures.append(str(error)))
                page.goto(base)
                page.locator("#settings-open").click()
                page.get_by_role("tab", name="Service", exact=True).click()
                expect(page.locator("#startup-capture_content")).to_be_disabled()
                expect(page.locator("#startup-restart")).to_be_enabled()
                page.get_by_role("tab", name="Forwarding", exact=True).click()
                expect(page.locator("#s3-keyring-status")).to_have_text(
                    "No credentials stored in the system keyring."
                )
                for credential_id in (
                    "s3-access-key-id", "s3-secret-access-key", "s3-session-token",
                ):
                    expect(page.locator(f"#{credential_id}")).to_have_attribute("type", "password")
                page.locator("#s3-access-key-id").fill("synthetic-browser-id")
                page.locator("#s3-secret-access-key").fill("synthetic-browser-secret")
                page.locator("#s3-session-token").fill("synthetic-browser-token")
                with page.expect_response(lambda response: (
                    response.request.method == "PUT" and "/api/s3-credentials" in response.url
                )) as saved_credentials:
                    page.locator("#s3-credentials-save").click()
                assert saved_credentials.value.status == 200
                expect(page.locator("#s3-keyring-status")).to_have_text(
                    "Credentials stored in the system keyring."
                )
                expect(page.locator("#s3-secret-access-key")).to_have_value("")
                expect(page.locator("#s3-access-key-id")).to_have_value("")
                expect(page.locator("#s3-session-token")).to_have_value("")
                expect(page.locator("#startup-restart")).to_be_enabled()
                assert "synthetic-browser-secret" not in page.request.get(
                    base + "/api/settings"
                ).text()
                assert "synthetic-browser-secret" not in page.evaluate(
                    "JSON.stringify(localStorage) + JSON.stringify(sessionStorage)"
                )
                expect(page.locator("#forwarding-status")).to_have_text("Forwarding is disabled.")
                page.locator("#startup-s3_bucket").fill("audit-test-bucket")
                page.locator("#startup-s3_prefix").fill("audit/test")
                page.locator("#startup-s3_region").fill("us-east-1")
                page.locator("#startup-s3_profile").fill("audit")
                page.locator("#startup-s3_use_keyring").check()
                page.get_by_role("tab", name="Service", exact=True).click()
                page.locator("#startup-max_body_bytes").fill("4096")
                page.locator("#startup-save").click()
                expect(page.locator("#startup-save")).to_be_enabled()
                expect(page.locator("#startup-status")).to_contain_text("pending a restart")
                expect(page.locator("#startup-restart")).to_be_enabled()
                assert page.request.get(base + "/api/settings").json()["startup"][
                    "pending"
                ]["s3_bucket"] == "audit-test-bucket"
                page.locator("#startup-restart").click()
                expect(page.locator("#restart-changes")).to_contain_text("max_body_bytes")
                app.state.recorder.active = 1
                page.locator("#restart-confirm").click()
                expect(page.locator("#restart-error")).to_contain_text("active proxy requests")
                app.state.recorder.active = 0
                page.locator("#restart-cancel").click()
                page.locator("#startup-discard").click()
                expect(page.locator("#startup-status")).to_contain_text("pending a restart")
                page.get_by_role("tab", name="Forwarding", exact=True).click()
                expect(page.locator("#startup-s3_bucket")).to_have_value("")
                expect(page.locator("#startup-s3_use_keyring")).not_to_be_checked()
                page.get_by_role("tab", name="Service", exact=True).click()
                expect(page.locator("#startup-max_body_bytes")).to_have_value(
                    str(settings.max_body_bytes)
                )
                page.locator("#startup-max_body_bytes").fill("4096")
                page.locator("#startup-save").click()
                page.screenshot(path=str(tmp_path / "startup-desktop.png"), full_page=True)
                page.set_viewport_size({"width": 390, "height": 844})
                page.locator("#startup-save").scroll_into_view_if_needed()
                expect(page.locator("#startup-restart")).to_be_visible()
                assert page.locator("#settings-section").evaluate(
                    "element => element.scrollWidth <= element.clientWidth + 1"
                )
                page.screenshot(path=str(tmp_path / "startup-mobile.png"), full_page=True)
                page.get_by_role("tab", name="Forwarding", exact=True).click()
                page.once("dialog", lambda dialog: dialog.accept())
                page.locator("#s3-credentials-remove").click()
                expect(page.locator("#s3-keyring-status")).to_have_text(
                    "No credentials stored in the system keyring."
                )
                assert not vault
                page.locator("#s3-secret-access-key").fill("discard-on-close")
                page.locator("#settings-close").click()
                expect(page.locator("#s3-secret-access-key")).to_have_value("")
                assert not failures
            finally:
                browser.close()


def test_real_cli_restart_changes_port_and_keeps_process(tmp_path, request):
    import os
    import socket
    import subprocess
    import sys

    import httpx
    from network import eventually
    from test_core import event

    from sitrails.storage import Store

    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        old_port, new_port = first.getsockname()[1], second.getsockname()[1]
    home = tmp_path / "data"
    store = Store(home)
    store.append(event(), {"content": "Synthetic evidence preserved after restart and quit"})
    environment = {
        **os.environ, "SITRAILS_HOME": str(home), "SITRAILS_PORT": str(old_port),
        "SITRAILS_UPSTREAM": "http://127.0.0.1:1234/v1", "SITRAILS_PROXY_ENABLED": "false",
        "SITRAILS_COPILOT_SESSIONS": "", "SITRAILS_COPILOT_AUTO_DISCOVER": "false",
        "SITRAILS_CAPTURE_EVA": "false", "SITRAILS_CAPTURE_LMSTUDIO": "false",
        "SITRAILS_OTEL_ENABLED": "true", "SITRAILS_CAPTURE_CONTENT": "true",
    }
    process = subprocess.Popen(
        [sys.executable, "-c", "from sitrails.cli import main; main()", "start"],
        env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        with httpx.Client(trust_env=False, timeout=2) as client:
            old_url = f"http://127.0.0.1:{old_port}"
            new_url = f"http://127.0.0.1:{new_port}"

            def ready(url):
                try:
                    return client.get(url + "/api/settings").status_code == 200
                except httpx.HTTPError:
                    return False

            eventually(lambda: ready(old_url), timeout=10)
            response = client.get(old_url + "/api/settings")
            desired = response.json()["startup"]["active"]
            desired.update(port=new_port, max_body_bytes=4096, capture_content=False)
            assert client.put(old_url + "/api/startup-settings", json=desired).status_code == 200
            if request.config.getoption("--browser-tests"):
                from playwright.sync_api import expect, sync_playwright

                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch()
                    try:
                        page = browser.new_page()
                        page.goto(old_url)
                        page.locator("#settings-open").click()
                        page.get_by_role("tab", name="Service", exact=True).click()
                        page.locator("#startup-restart").click()
                        page.locator("#restart-confirm").click()
                        page.wait_for_url(new_url + "/#settings", timeout=15000)
                        page.locator("#settings-open").click()
                        page.get_by_role("tab", name="Service", exact=True).click()
                        expect(page.locator("#startup-status")).to_contain_text("No pending")
                        expect(page.locator("#startup-port")).to_have_value(str(new_port))
                    finally:
                        browser.close()
            else:
                restarted = client.post(old_url + "/api/restart")
                assert restarted.status_code == 200
                assert restarted.json()["url"] == new_url
            eventually(lambda: ready(new_url), timeout=10)
            report = client.get(new_url + "/api/settings").json()
            assert report["fixed"]["port"] == new_port
            assert report["fixed"]["max_body_bytes"] == 4096
            assert not report["preferences"]["capture_content"]
            assert not report["startup"]["restart_required"]
            assert process.poll() is None
            assert not ready(old_url)
            assert client.post(new_url + "/api/shutdown").status_code == 200
            output, _ = process.communicate(timeout=10)
            assert process.returncode == 0, output
            assert "KeyboardInterrupt" not in output
            assert "CancelledError" not in output
            assert not ready(new_url)
            assert store.trails()["total"] == 1
            store.acquire()
            store.release()
    finally:
        process.terminate()
        try:
            process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)