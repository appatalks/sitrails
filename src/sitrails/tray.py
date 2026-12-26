from __future__ import annotations

import hashlib
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

import httpx

from sitrails.storage import FileLockContentionError, acquire_file_lock, private_dir


@dataclass(frozen=True)
class TrayStatus:
    color: str
    title: str


UNAVAILABLE = TrayStatus("gray", "Sitrails: recorder unavailable")


def alert_status(client: httpx.Client) -> TrayStatus:
    try:
        for severity, color in (("high", "red"), ("medium", "yellow")):
            response = client.get(
                "/api/alerts", params={
                    "status": "open", "severity": severity, "limit": 1,
                    "include_sources": "false",
                },
            )
            response.raise_for_status()
            total = response.json()["total"]
            if type(total) is not int or total < 0:
                return UNAVAILABLE
            if total:
                return TrayStatus(color, f"Sitrails: {total} open {severity}-severity alerts")
        return TrayStatus("green", "Sitrails: no unacknowledged alerts")
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return UNAVAILABLE


def run_tray(base: str, *, state_directory: Path | None = None) -> None:
    directory = state_directory or Path.home() / ".sitrails"
    private_dir(directory)
    identity = hashlib.sha256(base.encode()).hexdigest()[:16]
    try:
        handle = acquire_file_lock(directory / f"tray-{identity}.lock")
    except FileLockContentionError:
        return
    with handle:
        _run_tray(base, directory)


def _open_native_window(home: Path, section: str | None = None) -> None:
    code = (
        "from sitrails.launcher import launch; "
        f"launch({str(home)!r}, section={section!r}, native_only=True)"
    )
    executable = Path(sys.executable)
    options: dict[str, Any] = {}
    if sys.platform == "win32":
        windowless = executable.with_name("pythonw.exe")
        if windowless.is_file():
            executable = windowless
        options["creationflags"] = 0x08000000
    else:
        options["start_new_session"] = True
    subprocess.Popen(
        [str(executable), "-c", code], stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **options,
    )


def _run_tray(base: str, directory: Path) -> None:
    try:
        import pystray
        from PIL import Image, ImageDraw
    except ImportError as exc:
        raise ValueError("tray dependencies missing; install 'sitrails[tray]'") from exc
    except Exception as exc:
        raise ValueError(
            "tray backend unavailable; run inside a graphical desktop session"
        ) from exc
    if not pystray.Icon.HAS_MENU:
        raise ValueError(
            "tray menus unavailable; install a GTK/AppIndicator backend for pystray "
            "and enable desktop tray support"
        )

    images = {}
    for color, fill in (
        ("green", "#16803c"), ("yellow", "#b88300"),
        ("red", "#dc2626"), ("gray", "#737373"),
    ):
        image = Image.new("RGBA", (64, 64))
        draw = ImageDraw.Draw(image)
        draw.ellipse((4, 4, 60, 60), fill=fill, outline="#ffffff", width=3)
        if color == "green":
            draw.line((18, 32, 28, 42, 46, 22), fill="white", width=6)
        elif color == "gray":
            draw.line((20, 32, 44, 32), fill="white", width=6)
        else:
            draw.line((32, 17, 32, 35), fill="white", width=6)
            draw.ellipse((29, 42, 35, 48), fill="white")
        images[color] = image

    stopped = threading.Event()
    quit_failed = threading.Event()
    quitting = threading.Event()
    shutdown_worker: threading.Thread | None = None

    def dispatch(action: Callable[[], None]) -> None:
        if sys.platform == "darwin":
            from PyObjCTools.AppHelper import callAfter

            callAfter(action)
        else:
            action()

    def display(status: TrayStatus) -> None:
        if not stopped.is_set():
            icon.icon = images[status.color]
            icon.title = status.title

    def display_polled(status: TrayStatus) -> None:
        if not quit_failed.is_set() and not quitting.is_set():
            display(status)

    def open_alerts() -> None:
        _open_native_window(directory, "alerts")

    def open_app() -> None:
        _open_native_window(directory)

    def quit_tray() -> None:
        stopped.set()
        icon.stop()

    def show_quit_failure() -> None:
        if stopped.is_set():
            return
        quit_failed.set()
        quitting.clear()
        display(TrayStatus(
            "gray", "Sitrails: quit failed; recorder is busy or unavailable. Try again.",
        ))

    def request_shutdown() -> None:
        try:
            with httpx.Client(
                base_url=base, timeout=3, trust_env=False, follow_redirects=False,
            ) as client:
                client.post("/api/shutdown").raise_for_status()
        except httpx.ConnectError:
            dispatch(quit_tray)
            return
        except httpx.HTTPError:
            dispatch(show_quit_failure)
            return
        dispatch(quit_tray)

    def quit_sitrails() -> None:
        nonlocal shutdown_worker
        if stopped.is_set() or quitting.is_set():
            return
        quitting.set()
        quit_failed.clear()
        dispatch(lambda: display(TrayStatus("gray", "Sitrails: quitting...")))
        shutdown_worker = threading.Thread(
            target=request_shutdown, name="sitrails-tray-shutdown", daemon=True,
        )
        shutdown_worker.start()

    icon = pystray.Icon(
        "sitrails", images["gray"], UNAVAILABLE.title,
        menu=pystray.Menu(
            pystray.MenuItem("Open alerts", open_alerts, default=True),
            pystray.MenuItem("Open Sitrails", open_app),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit Sitrails", quit_sitrails),
        ),
    )

    def poll() -> None:
        with httpx.Client(
            base_url=base, timeout=3, trust_env=False, follow_redirects=False
        ) as client:
            previous = None
            while not stopped.is_set():
                status = alert_status(client)
                if stopped.is_set():
                    break
                if status != previous and not quit_failed.is_set():
                    dispatch(partial(display_polled, status))
                    previous = status
                if stopped.wait(5):
                    break

    worker = threading.Thread(target=poll, name="sitrails-tray", daemon=True)

    def setup(_icon: object) -> None:
        def show() -> None:
            if not stopped.is_set():
                icon.visible = True
                worker.start()

        dispatch(show)

    try:
        icon.run(setup=setup)
    except KeyboardInterrupt:
        icon.stop()
    finally:
        stopped.set()
        if worker.ident is not None:
            worker.join(timeout=7)
        if shutdown_worker is not None and shutdown_worker.ident is not None:
            shutdown_worker.join(timeout=4)