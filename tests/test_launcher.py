from __future__ import annotations

import socket
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from types import ModuleType, SimpleNamespace

import httpx
import pytest
import uvicorn

from sitrails.app import create_app
from sitrails.launcher import launch
from sitrails.storage import acquire_file_lock


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def serve_on(port: int, app):
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
            access_log=False,
            timeout_graceful_shutdown=2,
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.01)
    if not server.started:
        raise RuntimeError("Test server failed to start")
    try:
        yield server
    finally:
        server.should_exit = True
        thread.join(5)
        if thread.is_alive():
            server.force_exit = True
            thread.join(3)


def eventually(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("Expected condition did not become true")


class FakeWindow:
    def __init__(self, title: str, url: str, options: dict):
        self.title = title
        self.url = url
        self.options = options
        self.current = url
        self.destroyed = threading.Event()
        self.destroy_calls = 0

    def get_current_url(self) -> str:
        return self.current

    def destroy(self) -> None:
        self.destroy_calls += 1
        self.destroyed.set()


@pytest.fixture
def fake_webview(monkeypatch):
    module = ModuleType("webview")
    module.settings = {"ALLOW_DOWNLOADS": False, "OPEN_EXTERNAL_LINKS_IN_BROWSER": True}
    state = SimpleNamespace(windows=[], started=threading.Event(), closed=threading.Event())

    def create_window(title, url, **options):
        window = FakeWindow(title, url, options)
        state.windows.append(window)
        return window

    def start(*args, **kwargs):
        # Simulate the GUI loop: block until every window is closed or the test
        # releases it, mirroring how pywebview.start() owns the launcher thread.
        state.started.set()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if state.closed.is_set():
                return
            if state.windows and all(window.destroyed.is_set() for window in state.windows):
                return
            time.sleep(0.01)

    module.create_window = create_window
    module.start = start
    monkeypatch.setitem(sys.modules, "webview", module)
    return state


def configure(monkeypatch, settings, port):
    configured = replace(settings, port=port)
    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: configured)
    # Skip the tray spawn; these tests exercise the window host only.
    monkeypatch.setattr("sitrails.launcher.find_spec", lambda name: None)
    opened = []
    monkeypatch.setattr(
        "sitrails.launcher.webbrowser.open", lambda url: opened.append(url) or True
    )
    return configured, opened


def start_launch(home, **options) -> tuple[threading.Thread, dict]:
    result: dict = {}

    def run():
        result["value"] = launch(str(home), **options)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    return worker, result


def test_launch_prefers_window_and_closing_it_keeps_recorder_running(
    settings, monkeypatch, fake_webview
):
    port = free_port()
    configured, opened = configure(monkeypatch, settings, port)
    base = f"http://127.0.0.1:{port}"
    with serve_on(port, create_app(configured)):
        worker, result = start_launch(configured.home)
        assert fake_webview.started.wait(5), "Desktop window was not created"
        assert len(fake_webview.windows) == 1
        window = fake_webview.windows[0]
        assert window.title == "Sitrails"
        assert window.url == base
        assert window.options["width"] >= 1024 and window.options["min_size"][0] >= 800
        # Downloads are enabled so the engines show native save dialogs.
        assert sys.modules["webview"].settings["ALLOW_DOWNLOADS"] is True
        # Closing the window ends the launcher process path; the recorder and
        # tray keep running in the background, as they do for a browser tab.
        window.destroy()
        worker.join(10)
        assert not worker.is_alive()
        assert result["value"] is None
        assert opened == []
        with httpx.Client(base_url=base, timeout=2, trust_env=False) as client:
            status = client.get("/api/ready").json()
        assert status["service"] == "sitrails" and status["ready"] is True


def test_launch_falls_back_to_browser_without_pywebview(settings, monkeypatch):
    port = free_port()
    configured, opened = configure(monkeypatch, settings, port)
    monkeypatch.setitem(sys.modules, "webview", None)
    base = f"http://127.0.0.1:{port}"
    with serve_on(port, create_app(configured)):
        launch(str(configured.home))
    assert opened == [base]
    log = (configured.home / "launcher.log").read_text()
    assert "desktop window unavailable" in log
    assert "sitrails[desktop-qt]" in log and "PyGObject" in log


def test_launch_engine_failure_falls_back_to_browser(settings, monkeypatch, fake_webview):
    port = free_port()
    configured, opened = configure(monkeypatch, settings, port)

    def broken_start(*args, **kwargs):
        raise RuntimeError("Synthetic engine failure")

    sys.modules["webview"].start = broken_start
    base = f"http://127.0.0.1:{port}"
    with serve_on(port, create_app(configured)):
        launch(str(configured.home))
    assert opened == [base]
    log = (configured.home / "launcher.log").read_text()
    assert "Synthetic engine failure" in log
    assert "sitrails[desktop-qt]" in log and "PyGObject" in log


def test_native_only_alert_launch_uses_webview_without_browser(
    settings, monkeypatch, fake_webview,
):
    port = free_port()
    configured, opened = configure(monkeypatch, settings, port)
    base = f"http://127.0.0.1:{port}"
    with serve_on(port, create_app(configured)):
        worker, result = start_launch(
            configured.home, section="alerts", native_only=True,
        )
        assert fake_webview.started.wait(5), "Desktop window was not created"
        assert len(fake_webview.windows) == 1
        window = fake_webview.windows[0]
        assert window.url == base + "/#alerts"
        window.destroy()
        worker.join(10)
        assert not worker.is_alive()
        assert result["value"] is None
    assert opened == []


def test_native_only_launch_never_falls_back_to_browser(settings, monkeypatch):
    port = free_port()
    configured, opened = configure(monkeypatch, settings, port)
    monkeypatch.setitem(sys.modules, "webview", None)
    with serve_on(port, create_app(configured)):
        launch(str(configured.home), native_only=True)
    assert opened == []


def test_launch_browser_flag_skips_the_window(settings, monkeypatch, fake_webview):
    port = free_port()
    configured, opened = configure(monkeypatch, settings, port)
    base = f"http://127.0.0.1:{port}"
    with serve_on(port, create_app(configured)):
        launch(str(configured.home), browser=True)
    assert fake_webview.windows == []
    assert opened == [base]


def test_tray_shutdown_closes_the_window(settings, monkeypatch, fake_webview):
    port = free_port()
    configured, opened = configure(monkeypatch, settings, port)
    monkeypatch.setattr("sitrails.launcher.WINDOW_POLL_SECONDS", 0.05)
    monkeypatch.setattr("sitrails.launcher.WINDOW_CLOSE_AFTER_FAILURES", 3)
    with serve_on(port, create_app(configured)) as server:
        worker, result = start_launch(configured.home)
        assert fake_webview.started.wait(5), "Desktop window was not created"
        window = fake_webview.windows[0]
        # Tray "Quit Sitrails" stops the recorder; the window host notices and
        # closes the window instead of lingering.
        server.should_exit = True
        eventually(lambda: window.destroy_calls >= 1, timeout=10)
        assert window.destroy_calls >= 1
        worker.join(10)
        assert not worker.is_alive()
        assert result["value"] is None
        assert opened == []
        assert window.destroyed.is_set()


def test_second_launch_exits_quietly_while_a_window_is_open(settings, monkeypatch, fake_webview):
    port = free_port()
    configured, opened = configure(monkeypatch, settings, port)
    with serve_on(port, create_app(configured)):
        handle = acquire_file_lock(configured.home / "window.lock")
        with handle:
            launch(str(configured.home))
        assert fake_webview.windows == []
        assert opened == []
        # Once the first window host releases the lock, a new window can be made.
        worker, result = start_launch(configured.home)
        assert fake_webview.started.wait(5), "Desktop window was not created"
        assert len(fake_webview.windows) == 1
        fake_webview.windows[0].destroy()
        worker.join(10)
        assert not worker.is_alive()
        assert result["value"] is None
        assert opened == []