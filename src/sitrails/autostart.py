from __future__ import annotations

import os
import plistlib
import sys
import tempfile
from importlib.util import find_spec
from pathlib import Path
from threading import RLock

from pydantic import Field, JsonValue

from sitrails.config import Settings
from sitrails.models import StrictModel
from sitrails.startup import StartupSettings, save_startup

_LOGIN_LOCK = RLock()


class LoginSettings(StrictModel):
    enabled: bool = Field(strict=True)
    tray: bool = Field(default=False, strict=True)


class LoginStartup:
    def __init__(
        self, settings: Settings, locked: dict[str, bool] | None = None,
        path: Path | None = None,
    ):
        self.settings = settings
        self.locked = locked or {}
        self.path = path or settings.home / "startup.json"
        self.platform = sys.platform
        if self.platform == "darwin":
            self.directory = Path.home() / "Library" / "LaunchAgents"
            self.paths = {
                role: self.directory / f"org.sitrails.{role}.plist"
                for role in ("recorder", "tray")
            }
        elif self.platform == "win32":
            roaming = Path(os.environ.get("APPDATA") or Path.home() / "AppData/Roaming")
            self.directory = roaming / "Microsoft/Windows/Start Menu/Programs/Startup"
            self.paths = {
                "recorder": self.directory / "Sitrails.vbs",
                "tray": self.directory / "Sitrails-tray.vbs",
            }
        else:
            config = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
            if not config.is_absolute():
                config = Path.home() / ".config"
            self.directory = config / "autostart"
            self.paths = {
                "recorder": self.directory / "sitrails.desktop",
                "tray": self.directory / "sitrails-tray.desktop",
            }

    def report(self) -> dict[str, JsonValue]:
        with _LOGIN_LOCK:
            return self._report()

    def _report(self) -> dict[str, JsonValue]:
        supported = self.platform in {"linux", "darwin", "win32"}
        tray_available = all(find_spec(name) is not None for name in ("pystray", "PIL"))
        if self.platform == "linux":
            tray_available = tray_available and find_spec("gi") is not None
        return {
            "supported": supported,
            "enabled": supported and self.paths["recorder"].is_file(),
            "tray": supported and self.paths["tray"].is_file(),
            "tray_available": tray_available,
        }

    def command(self, role: str) -> list[str]:
        command = [
            sys.executable, "-c", "from sitrails.cli import main; main()",
            "start" if role == "recorder" else "tray",
            "--home", str(self.path.parent.absolute()),
        ]
        if role == "recorder":
            for field, flag in (
                ("capture_content", "--metadata-only"), ("proxy_enabled", "--passive-only"),
                ("otel_enabled", "--no-otel"), ("copilot_auto_discover", "--no-discovery"),
                ("eva_enabled", "--no-eva"), ("lmstudio_enabled", "--no-lmstudio"),
            ):
                if self.locked.get(field) is False:
                    command.append(flag)
        return command

    def contents(self, role: str) -> bytes:
        command = self.command(role)
        if any(any(ord(character) < 32 for character in argument) for argument in command):
            raise ValueError("Login startup paths cannot contain control characters")
        if self.platform == "win32":
            from sitrails.launcher import windows_script

            return windows_script(command)
        if self.platform == "darwin":
            return plistlib.dumps({
                "Label": f"org.sitrails.{role}", "ProgramArguments": command,
                "RunAtLoad": True, "KeepAlive": False,
            })
        quoted = []
        for argument in command:
            argument = argument.replace("%", "%%")
            for character in ("\\", '"', "`", "$"):
                argument = argument.replace(character, "\\" + character)
            quoted.append('"' + argument + '"')
        executable = " ".join(quoted).replace("\\", "\\\\")
        name = "Sitrails" if role == "recorder" else "Sitrails tray"
        return (
            f"[Desktop Entry]\nType=Application\nName={name}\nExec={executable}\n"
            "Terminal=false\nX-GNOME-Autostart-enabled=true\n"
        ).encode()

    def save(self, desired: LoginSettings) -> dict[str, JsonValue]:
        with _LOGIN_LOCK:
            return self._save(desired)

    def _save(self, desired: LoginSettings) -> dict[str, JsonValue]:
        report = self.report()
        if not report["supported"]:
            raise ValueError("Login startup is supported on Linux, macOS, and Windows")
        if desired.tray and not desired.enabled:
            raise ValueError("Enable recorder login startup before enabling its tray")
        if desired.tray and not report["tray_available"]:
            raise ValueError("Install tray and desktop bindings in this Python environment first")
        payloads = {
            role: self.contents(role) if enabled else None
            for role, enabled in (("recorder", desired.enabled), ("tray", desired.tray))
        }
        if self.directory.is_symlink() or any(path.is_symlink() for path in self.paths.values()):
            raise ValueError("Symlinked login startup entries are not permitted")
        if self.platform == "win32":
            for path in self.paths.values():
                if path.exists():
                    try:
                        owned = path.read_text(encoding="utf-16").startswith(
                            "' Sitrails managed launcher\n",
                        )
                    except UnicodeError:
                        owned = False
                    if not owned:
                        raise ValueError("An unrelated Windows startup entry already exists")
        if desired.enabled:
            if not self.path.exists():
                save_startup(self.path, StartupSettings.from_settings(self.settings), self.settings)
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        previous = {
            role: path.read_bytes() if path.exists() else None
            for role, path in self.paths.items()
        }
        try:
            for role, payload in payloads.items():
                self.write(self.paths[role], payload)
        except OSError:
            for role, payload in previous.items():
                self.write(self.paths[role], payload)
            raise
        return self.report()

    def write(self, path: Path, payload: bytes | None) -> None:
        if payload is None:
            path.unlink(missing_ok=True)
            return
        descriptor, temporary = tempfile.mkstemp(dir=self.directory, prefix=".sitrails-")
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
            os.replace(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)