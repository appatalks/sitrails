from __future__ import annotations

import json
import os
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from configparser import ConfigParser
from dataclasses import replace
from importlib import import_module
from importlib.resources import files
from importlib.util import find_spec
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from sitrails import __version__
from sitrails.config import Settings
from sitrails.startup import StartupSettings, load_startup, save_startup
from sitrails.storage import (
    FileLockContentionError,
    acquire_file_lock,
    is_linked_path,
    private_dir,
    secure_file,
)


def install_launcher(
    settings: Settings, applications: Path | None = None, *, register: bool = True,
) -> Path:
    if sys.platform == "linux":
        return _install_linux_launcher(settings, applications)
    if sys.platform == "win32":
        return _install_windows_launcher(settings, applications)
    if sys.platform != "darwin":
        raise ValueError("Application launchers are available on Linux, macOS, and Windows")
    configuration = settings.home / "startup.json"
    bundle = (applications or Path.home() / "Applications") / "Sitrails.app"
    contents = bundle / "Contents"
    executable = contents / "MacOS" / "sitrails"
    metadata = contents / "Info.plist"
    icon = contents / "Resources" / "sitrails.icns"
    targets = [bundle.parent, bundle, contents, executable.parent, icon.parent,
               executable, metadata, icon]
    if any(target.is_symlink() for target in targets):
        raise ValueError("Symlinked application bundles are not permitted")
    if configuration.is_symlink():
        raise ValueError("Symlinked startup configuration is not permitted")
    if bundle.exists():
        try:
            existing = plistlib.loads(metadata.read_bytes()) if metadata.is_file() else {}
        except (plistlib.InvalidFileException, ValueError):
            existing = {}
        if (
            not isinstance(existing, dict)
            or existing.get("CFBundleIdentifier") != "org.sitrails.app"
        ):
            raise ValueError(
                "An unrelated Sitrails.app already exists; choose a different location"
            )
    if any(ord(character) < 32 for character in str(settings.home) + sys.executable):
        raise ValueError("Launcher paths cannot contain control characters")
    icon_data = files("sitrails").joinpath("assets/sitrails.icns").read_bytes()
    if not configuration.exists():
        save_startup(configuration, StartupSettings.from_settings(settings), settings)
    code = f"from sitrails.launcher import launch; launch({str(settings.home.absolute())!r})"
    script = f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -c {shlex.quote(code)}\n"
    payloads = {
        executable: script.encode(),
        icon: icon_data,
        metadata: plistlib.dumps({
            "CFBundleIdentifier": "org.sitrails.app", "CFBundleName": "Sitrails",
            "CFBundleDisplayName": "Sitrails", "CFBundlePackageType": "APPL",
            "CFBundleExecutable": "sitrails", "CFBundleIconFile": "sitrails.icns",
            "CFBundleVersion": __version__, "CFBundleShortVersionString": __version__,
            # LSUIElement keeps the installed bundle agent-style while the
            # dashboard runs in a pywebview window; a frozen windowed bundle is
            # a later milestone.
            "LSUIElement": True, "NSHighResolutionCapable": True,
        }),
    }
    for target, payload in payloads.items():
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=".sitrails-")
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
            os.chmod(temporary, 0o755 if target == executable else 0o644)
            os.replace(temporary, target)
        finally:
            Path(temporary).unlink(missing_ok=True)
    if register:
        registration = Path(
            "/System/Library/Frameworks/CoreServices.framework/Frameworks/"
            "LaunchServices.framework/Support/lsregister"
        )
        if registration.is_file():
            subprocess.run([str(registration), "-f", str(bundle)], check=False)
        subprocess.run(["/usr/bin/mdimport", str(bundle)], check=False)
    return bundle


def windows_script(command: list[str]) -> bytes:
    if any(any(ord(character) < 32 for character in argument) for argument in command):
        raise ValueError("Launcher paths cannot contain control characters")
    executable = Path(command[0])
    windowless = executable.with_name("pythonw.exe")
    if windowless.is_file():
        command = [str(windowless), *command[1:]]
    executable_path = command[0].replace('"', '""')
    quoted = subprocess.list2cmdline(command[1:]).replace('"', '""')
    return (
        "' Sitrails managed launcher\r\n"
        'Set shell = CreateObject("Shell.Application")\r\n'
        f'shell.ShellExecute "{executable_path}", "{quoted}", "", "open", 0\r\n'
    ).encode("utf-16")


def _install_windows_launcher(settings: Settings, applications: Path | None) -> Path:
    roaming = Path(os.environ.get("APPDATA") or Path.home() / "AppData/Roaming")
    directory = applications or roaming / "Microsoft/Windows/Start Menu/Programs"
    launcher = directory / "Sitrails.lnk"
    legacy = directory / "Sitrails.vbs"
    icon = settings.home / "sitrails.ico"
    configuration = settings.home / "startup.json"
    if any(
        is_linked_path(path)
        for path in (settings.home, directory, launcher, legacy, icon, configuration)
    ):
        raise ValueError("Symlinked or reparse-point application launchers are not permitted")
    code = f"from sitrails.launcher import launch; launch({str(settings.home.absolute())!r})"
    if any(ord(character) < 32 for character in sys.executable + str(settings.home)):
        raise ValueError("Launcher paths cannot contain control characters")
    executable = Path(sys.executable)
    windowless = executable.with_name("pythonw.exe")
    if windowless.is_file():
        executable = windowless
    if not configuration.exists():
        save_startup(configuration, StartupSettings.from_settings(settings), settings)
    descriptor, temporary_icon = tempfile.mkstemp(dir=settings.home, prefix=".sitrails-icon-")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(files("sitrails").joinpath("assets/sitrails.ico").read_bytes())
        os.replace(temporary_icon, icon)
    finally:
        Path(temporary_icon).unlink(missing_ok=True)
    directory.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=".sitrails-", suffix=".lnk")
    os.close(descriptor)
    Path(temporary).unlink()
    command = (
        "$ErrorActionPreference = 'Stop'; "
        "$data = ConvertFrom-Json $env:SITRAILS_SHORTCUT_DATA; "
        "$shell = New-Object -ComObject WScript.Shell; "
        "if (Test-Path -LiteralPath $data.existing) { "
        "try { $old = $shell.CreateShortcut($data.existing); "
        "if ($old.Description -ne 'Sitrails managed application launcher') { exit 3 } "
        "} catch { exit 3 } }; "
        "$shortcut = $shell.CreateShortcut($data.temporary); "
        "$shortcut.TargetPath = $data.executable; "
        "$shortcut.Arguments = $data.arguments; "
        "$shortcut.WorkingDirectory = $data.directory; "
        "$shortcut.IconLocation = $data.icon; "
        "$shortcut.Description = 'Sitrails managed application launcher'; "
        "$shortcut.WindowStyle = 7; $shortcut.Save()"
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            env=dict(os.environ, SITRAILS_SHORTCUT_DATA=json.dumps({
                "existing": str(launcher), "temporary": temporary,
                "executable": str(executable), "arguments": subprocess.list2cmdline(["-c", code]),
                "directory": str(Path.home()),
                "icon": str(icon) + ",0",
            })),
            capture_output=True, text=True, check=False,
        )
        if result.returncode == 3:
            raise ValueError("An unrelated Sitrails.lnk already exists")
        if result.returncode != 0:
            raise ValueError("Windows shortcut registration failed")
        os.replace(temporary, launcher)
    finally:
        Path(temporary).unlink(missing_ok=True)
    if legacy.is_file():
        try:
            owned = legacy.read_text(encoding="utf-16").startswith(
                "' Sitrails managed launcher\n",
            )
        except (UnicodeError, OSError):
            owned = False
        if owned:
            legacy.unlink()
    return launcher


def _install_linux_launcher(settings: Settings, applications: Path | None) -> Path:
    data = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share")))
    directory = applications or data / "applications"
    icon = data / "icons/hicolor/256x256/apps/sitrails.png"
    launcher = directory / "sitrails.desktop"
    if any(path.is_symlink() for path in (directory, launcher, icon.parent, icon)):
        raise ValueError("Symlinked application launchers are not permitted")
    configuration = settings.home / "startup.json"
    if configuration.is_symlink():
        raise ValueError("Symlinked startup configuration is not permitted")
    if any(ord(character) < 32 for character in str(settings.home) + sys.executable + str(icon)):
        raise ValueError("Launcher paths cannot contain control characters")
    if launcher.exists():
        metadata = ConfigParser(interpolation=None)
        metadata.read(launcher)
        if metadata.get("Desktop Entry", "Name", fallback=None) != "Sitrails":
            raise ValueError("An unrelated sitrails.desktop already exists")
    directory.mkdir(parents=True, exist_ok=True)
    icon.parent.mkdir(parents=True, exist_ok=True)
    icon_data = files("sitrails").joinpath("assets/sitrails.png").read_bytes()
    if not configuration.exists():
        save_startup(configuration, StartupSettings.from_settings(settings), settings)

    def argument(value: str) -> str:
        for character in ("\\", '"', "`", "$"):
            value = value.replace(character, "\\" + character)
        return '"' + value.replace("%", "%%").replace("\\", "\\\\") + '"'

    code = f"from sitrails.launcher import launch; launch({str(settings.home.absolute())!r})"
    command = " ".join(argument(value) for value in (sys.executable, "-c", code))
    icon_path = str(icon).replace("\\", "\\\\")
    content = (
        "[Desktop Entry]\nType=Application\nName=Sitrails\n"
        "Comment=Local-first provenance for AI systems\n"
        f"Exec={command}\nIcon={icon_path}\nTerminal=false\n"
        "Categories=Development;\nKeywords=AI;Recorder;Alerts;\nStartupNotify=false\n"
    )
    for target, payload in ((icon, icon_data), (launcher, content.encode())):
        descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=".sitrails-")
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
            os.chmod(temporary, 0o644)
            os.replace(temporary, target)
        finally:
            Path(temporary).unlink(missing_ok=True)
    if updater := shutil.which("update-desktop-database"):
        subprocess.run([updater, str(directory)], check=False)
    return launcher


LAUNCHER_LOG_ROTATION_BYTES = 1024 * 1024


def rotate_launcher_log(path: Path) -> None:
    """Keep launcher.log bounded by rotating an oversized log to '<name>.1'."""
    try:
        if path.is_symlink() or not path.is_file():
            return
        if path.stat().st_size <= LAUNCHER_LOG_ROTATION_BYTES:
            return
        os.replace(path, Path(str(path) + ".1"))
    except OSError:
        return


WINDOW_POLL_SECONDS = 2.0
# pywebview needs PyGObject or a Qt binding in its own environment; the
# desktop-qt extra bundles one so the window works on a stock install.
WINDOW_REMEDY = (
    "install sitrails[desktop-qt] (or a system PyGObject/Qt binding) "
    "for the native window; opening the browser instead"
)
# The dashboard tolerates recorder restarts for up to ~30 seconds (see
# web/startup-settings.js), so only close the window after a comparable stretch
# of unreachable recorder. Tray "Quit Sitrails" therefore closes the window
# within roughly half a minute; longer purge restarts may outlive it.
WINDOW_CLOSE_AFTER_FAILURES = 15


def _log_launcher(home: Path, message: str) -> None:
    try:
        private_dir(home)
        descriptor = secure_file(home / "launcher.log")
        with os.fdopen(descriptor, "a") as log:
            log.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {message}\n")
    except OSError:
        pass


def _open_desktop_window(base: str, home: Path) -> bool | None:
    """Host the dashboard in a native window inside this process.

    Returns None when the window cannot be created so the caller falls back to
    the system browser, False when another window host already owns this data
    directory, and True while this process hosts the window. Closing the window
    ends the process; the detached recorder and tray keep running, matching the
    browser-tab behavior. The installed macOS bundle stays LSUIElement; a
    frozen windowed bundle is a later milestone.
    """
    try:
        import webview
    except ImportError:
        _log_launcher(home, f"desktop window unavailable: {WINDOW_REMEDY}")
        return None
    except Exception as exc:  # any engine-independent import failure
        _log_launcher(home, f"desktop window unavailable: {exc}; {WINDOW_REMEDY}")
        return None
    private_dir(home)
    try:
        handle = acquire_file_lock(home / "window.lock")
    except FileLockContentionError:
        # Another sitrails launch already hosts a window for this data directory.
        return False
    with handle:
        # Engine defaults keep downloads off. The UI exports Trails, alert rules,
        # and agent-glass logs through anchor downloads, so enable the engines'
        # native save dialogs. External target="_blank" links already open in the
        # system browser via pywebview's OPEN_EXTERNAL_LINKS_IN_BROWSER default.
        webview.settings["ALLOW_DOWNLOADS"] = True
        closing = threading.Event()
        try:
            window = webview.create_window(
                "Sitrails", base, width=1280, height=860, min_size=(940, 620),
            )
            if window is None:
                raise RuntimeError("Desktop window creation failed")

            def close_when_recorder_stops() -> None:
                failures = 0
                with httpx.Client(timeout=2, trust_env=False, follow_redirects=False) as client:
                    while not closing.wait(WINDOW_POLL_SECONDS):
                        target = base
                        try:
                            # Follow recorder restarts and port changes the same
                            # way the dashboard does: poll wherever the window is
                            # now, not only the address we launched with.
                            current = window.get_current_url()
                            parts = urlsplit(current or base)
                            if parts.scheme and parts.netloc:
                                target = f"{parts.scheme}://{parts.netloc}"
                        except Exception:  # the window may be shutting down
                            continue
                        try:
                            client.get(target + "/api/ready")
                            failures = 0
                        except httpx.HTTPError:
                            failures += 1
                            if failures >= WINDOW_CLOSE_AFTER_FAILURES:
                                try:
                                    window.destroy()
                                except Exception as exc:
                                    _log_launcher(home, f"window close failed: {exc}")
                                return

            watcher = threading.Thread(
                target=close_when_recorder_stops, name="sitrails-window-watch",
                daemon=True,
            )
            watcher.start()
            webview.start()
        except Exception as exc:  # engine creation failures fall back to browser
            closing.set()
            _log_launcher(home, f"desktop window failed: {exc}; {WINDOW_REMEDY}")
            return None
        closing.set()
        return True


def launch(
    configuration_home: str, *, browser: bool = False,
    section: str | None = None, native_only: bool = False,
) -> None:
    try:
        if section not in {None, "alerts"}:
            raise ValueError("Unsupported Sitrails desktop section")
        if browser and native_only:
            raise ValueError("Native-only launch cannot request browser mode")
        home = Path(configuration_home)
        settings = load_startup(home / "startup.json", replace(Settings.from_env(), home=home))
        base = f"http://127.0.0.1:{settings.port}"
        target = base if section is None else f"{base}/#{section}"

        def start_background(command: str) -> subprocess.Popen[bytes]:
            private_dir(settings.home)
            log_path = settings.home / "launcher.log"
            rotate_launcher_log(log_path)
            descriptor = secure_file(log_path)
            with os.fdopen(descriptor, "ab") as log:
                return subprocess.Popen(
                    [sys.executable, "-c", "from sitrails.cli import main; main()",
                     command, "--home", str(home)],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    start_new_session=os.name != "nt",
                    creationflags=0x08000000 if os.name == "nt" else 0,
                    cwd=Path.home(),
                )

        with httpx.Client(
            base_url=base, timeout=1, trust_env=False, follow_redirects=False,
        ) as client:
            def ready() -> bool:
                try:
                    response = client.get("/api/ready")
                    if response.status_code != 404:
                        response.raise_for_status()
                        status = response.json()
                        if isinstance(status, dict) and status.get("service") == "sitrails":
                            return status.get("ready") is True and isinstance(
                                status.get("version"), str,
                            )
                        if not isinstance(status, dict) or not {
                            "version", "recording",
                        }.issubset(status):
                            return False
                    response = client.get("/api/status")
                    response.raise_for_status()
                    status = response.json()
                    return (
                        isinstance(status, dict) and "version" in status and "recording" in status
                    )
                except (httpx.HTTPError, ValueError):
                    return False

            if not ready():
                process = start_background("start")
                deadline = time.monotonic() + 15
                while not ready():
                    if process.poll() is not None:
                        raise RuntimeError(
                            "Recorder startup failed: process exited; "
                            "check launcher.log in the data directory"
                        )
                    if time.monotonic() >= deadline:
                        raise RuntimeError(
                            "Recorder is still starting. Try opening Sitrails again in a moment; "
                            "the background process has been left running. "
                            "Check launcher.log if it does not become ready."
                        )
                    threading.Event().wait(0.1)
        if all(find_spec(name) is not None for name in ("pystray", "PIL")):
            start_background("tray")
        # Prefer a native window; hosted is None when the window is unavailable
        # (browser fallback), False when another window already hosts this data
        # directory (exit quietly), and True while this process hosts the window.
        hosted = None if browser else _open_desktop_window(target, settings.home)
        if hosted is None:
            if native_only:
                raise RuntimeError(
                    "The native Sitrails window is unavailable; install the desktop-qt extra"
                )
            if not webbrowser.open(target):
                raise RuntimeError(f"Open {target} in your browser")
    except (OSError, ValueError, RuntimeError) as exc:
        if sys.platform == "win32":
            ctypes = import_module("ctypes")
            ctypes.windll.user32.MessageBoxW(
                None, str(exc), "Sitrails could not open", 0x10,
            )
        elif sys.platform == "darwin":
            subprocess.run(
                ["/usr/bin/osascript", "-e",
                 'on run argv\ndisplay alert "Sitrails could not open" '
                 'message (item 1 of argv)\nend run',
                 str(exc)], check=False,
            )
        else:
            print(f"Sitrails could not open: {exc}", file=sys.stderr)
            if notifier := shutil.which("notify-send"):
                subprocess.run([notifier, "Sitrails could not open", str(exc)], check=False)