from __future__ import annotations

import os
import socket
import tempfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from pydantic import Field, JsonValue

from sitrails.config import Settings
from sitrails.models import StrictModel
from sitrails.storage import private_dir


class StartupSettings(StrictModel):
    home: str = Field(min_length=1, max_length=1000)
    upstream: str = Field(min_length=1, max_length=1000)
    port: int = Field(ge=1, le=65535, strict=True)
    max_body_bytes: int = Field(ge=1024, le=67108864, strict=True)
    timeout_seconds: float = Field(ge=1, le=3600, allow_inf_nan=False)
    max_concurrent: int = Field(ge=1, le=256, strict=True)
    capture_content: bool = Field(strict=True)
    proxy_enabled: bool = Field(strict=True)
    otel_enabled: bool = Field(strict=True)
    copilot_sessions: str = Field(default="", max_length=1000)
    copilot_auto_discover: bool = Field(strict=True)
    eva_enabled: bool = Field(strict=True)
    eva_db: str = Field(min_length=1, max_length=1000)
    lmstudio_enabled: bool = Field(strict=True)
    lmstudio_port: int = Field(ge=1, le=65535, strict=True)
    s3_bucket: str = Field(default="", max_length=63)
    s3_prefix: str = Field(default="sitrails", max_length=800)
    s3_region: str = Field(default="", max_length=100)
    s3_profile: str = Field(default="", max_length=200)
    s3_use_keyring: bool = Field(default=False, strict=True)

    @classmethod
    def from_settings(cls, settings: Settings) -> StartupSettings:
        return cls.model_validate({
            key: str(value.resolve()) if isinstance(value, Path) else "" if value is None else value
            for key in cls.model_fields
            for value in [getattr(settings, key)]
        })

    def apply(self, base: Settings) -> Settings:
        return replace(
            base, home=Path(self.home).expanduser(), upstream=self.upstream, port=self.port,
            max_body_bytes=self.max_body_bytes, timeout_seconds=self.timeout_seconds,
            max_concurrent=self.max_concurrent, capture_content=self.capture_content,
            proxy_enabled=self.proxy_enabled, otel_enabled=self.otel_enabled,
            copilot_sessions=Path(self.copilot_sessions).expanduser()
            if self.copilot_sessions else None,
            copilot_auto_discover=self.copilot_auto_discover,
            eva_enabled=self.eva_enabled, eva_db=Path(self.eva_db).expanduser(),
            lmstudio_enabled=self.lmstudio_enabled, lmstudio_port=self.lmstudio_port,
            **{
                key: getattr(self, key) if key in self.model_fields_set else getattr(base, key)
                for key in ("s3_bucket", "s3_prefix", "s3_region", "s3_profile", "s3_use_keyring")
            },
        )


def load_startup(path: Path, base: Settings) -> Settings:
    if not path.exists() and not path.is_symlink():
        return base
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as handle:
        data = handle.read(16385)
    if len(data) > 16384:
        raise ValueError("Saved startup settings exceed 16 KiB")
    return StartupSettings.model_validate_json(data).apply(base)


def save_startup(path: Path, desired: StartupSettings, base: Settings) -> Settings:
    configured = desired.apply(base)
    normalized = StartupSettings.from_settings(configured).model_dump_json().encode()
    if len(normalized) > 16384:
        raise ValueError("Startup settings exceed 16 KiB")
    private_dir(path.parent)
    if path.is_symlink():
        raise OSError("Symlinked startup configuration is not permitted")
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".startup-")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(normalized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return configured


class StartupManager:
    def __init__(
        self, active: Settings, path: Path | None = None,
        locked: dict[str, bool] | None = None,
    ):
        self.active = active
        self.path = path or active.home / "startup.json"
        self.locked = locked or {}
        self.restart: Callable[[], None] | None = None
        self.shutdown: Callable[[], None] | None = None
        self.restarting = False
        self.shutting_down = False
        self.credentials_changed = False
        self.purge_requested = False
        self.purge_operation_id: str | None = None
        self.purge_recovery_blocked = False
        self.stage = "starting"
        self.purge_result: dict[str, JsonValue] | None = None

    def pending(self) -> Settings:
        saved = load_startup(self.path, self.active)
        if not self.locked:
            return saved
        options = StartupSettings.from_settings(saved).model_dump()
        options.update(self.locked)
        return StartupSettings.model_validate(options).apply(self.active)

    def report(self) -> dict[str, JsonValue]:
        pending = self.pending()
        active = StartupSettings.from_settings(self.active).model_dump(mode="json")
        desired = StartupSettings.from_settings(pending).model_dump(mode="json")
        return {
            "active": active, "pending": desired,
            "restart_required": active != desired or self.credentials_changed,
            "credentials_changed": self.credentials_changed,
            "purge_result": self.purge_result,
            "purge_recovery_blocked": self.purge_recovery_blocked,
            "stage": self.stage,
            "restart_supported": self.restart is not None, "restarting": self.restarting,
            "locked": list(self.locked), "config_path": str(self.path),
            "next_url": f"http://127.0.0.1:{pending.port}",
        }

    def save(self, desired: StartupSettings) -> None:
        if self.shutting_down:
            raise ValueError("Recorder shutdown is already in progress")
        if self.restarting:
            raise ValueError("A restart is already in progress")
        for key, value in self.locked.items():
            if getattr(desired, key) != value:
                raise ValueError(f"{key} is restricted by launch options; relaunch without them")
        if desired.s3_bucket:
            from sitrails.s3_forwarding import S3Forwarder

            S3Forwarder.require_dependencies()
        save_startup(self.path, desired, self.active)

    def prepare_restart(self) -> str:
        if self.shutting_down:
            raise ValueError("Recorder shutdown is already in progress")
        if self.restart is None:
            raise ValueError(
                "This launch cannot restart itself; stop and start the service manually"
            )
        if self.restarting:
            raise ValueError("A restart is already in progress")
        pending = self.pending()
        if pending.s3_bucket:
            from sitrails.s3_forwarding import S3Forwarder

            S3Forwarder.require_dependencies()
        if pending.home != self.active.home and pending.home.exists():
            if pending.home.is_symlink() or not pending.home.is_dir():
                raise ValueError("The new data directory is not a regular directory")
            if any(pending.home.iterdir()):
                raise ValueError("Choose an empty data directory; existing evidence is not moved")
        if pending.home != self.active.home:
            private_dir(pending.home)
        if pending.port != self.active.port:
            try:
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", pending.port))
            except OSError:
                raise ValueError("The requested recorder port is unavailable") from None
        self.restarting = True
        return f"http://127.0.0.1:{pending.port}"