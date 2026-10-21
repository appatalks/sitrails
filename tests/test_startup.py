from __future__ import annotations

from dataclasses import replace

import pytest

from sitrails.startup import StartupManager, StartupSettings, load_startup, save_startup


def test_startup_configuration_roundtrip_and_validation(settings):
    path = settings.home / "startup.json"
    assert load_startup(path, settings) == settings
    desired = StartupSettings.from_settings(replace(settings, port=8123, max_body_bytes=4096))
    saved = save_startup(path, desired, settings)
    assert load_startup(path, settings) == saved
    assert saved.port == 8123
    assert path.stat().st_mode & 0o777 == 0o600
    for changes in (
        {"upstream": "http://example.invalid/v1"}, {"upstream": "https://user:pass@example.invalid"},
        {"port": 1234}, {"home": "/"},
    ):
        invalid = desired.model_copy(update=changes)
        with pytest.raises(ValueError):
            save_startup(path, invalid, settings)
        assert load_startup(path, settings) == saved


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


async def test_startup_api_pending_validation_and_restart(settings):
    import httpx

    from sitrails.app import create_app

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


def test_managed_restart_reloads_configuration(settings, monkeypatch):
    from sitrails.runtime import run_recorder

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


def test_startup_settings_browser(settings, request, tmp_path):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from dataclasses import replace

    from network import serve
    from playwright.sync_api import expect, sync_playwright

    from sitrails.app import create_app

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
                expect(page.locator("#startup-capture_content")).to_be_disabled()
                expect(page.locator("#startup-restart")).to_be_disabled()
                page.locator("#startup-max_body_bytes").fill("4096")
                page.locator("#startup-save").click()
                expect(page.locator("#startup-status")).to_contain_text("pending a restart")
                expect(page.locator("#startup-restart")).to_be_enabled()
                page.locator("#startup-restart").click()
                expect(page.locator("#restart-changes")).to_contain_text("max_body_bytes")
                app.state.recorder.active = 1
                page.locator("#restart-confirm").click()
                expect(page.locator("#restart-error")).to_contain_text("active proxy requests")
                app.state.recorder.active = 0
                page.locator("#restart-cancel").click()
                page.locator("#startup-discard").click()
                expect(page.locator("#startup-status")).to_contain_text("No pending")
                expect(page.locator("#startup-max_body_bytes")).to_have_value(
                    str(settings.max_body_bytes)
                )
                page.locator("#startup-max_body_bytes").fill("4096")
                page.locator("#startup-save").click()
                page.screenshot(path=str(tmp_path / "startup-desktop.png"), full_page=True)
                page.set_viewport_size({"width": 390, "height": 844})
                page.locator("#startup-save").scroll_into_view_if_needed()
                expect(page.locator("#startup-restart")).to_be_visible()
                assert page.locator("#settings-dialog").evaluate(
                    "element => element.scrollWidth <= element.clientWidth + 1"
                )
                page.screenshot(path=str(tmp_path / "startup-mobile.png"), full_page=True)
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

    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        old_port, new_port = first.getsockname()[1], second.getsockname()[1]
    home = tmp_path / "data"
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
                        page.locator("#startup-restart").click()
                        page.locator("#restart-confirm").click()
                        page.wait_for_url(new_url + "/", timeout=15000)
                        page.locator("#settings-open").click()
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
    finally:
        process.terminate()
        try:
            process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)