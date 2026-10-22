from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit


def upstream_url(value: str) -> str:
    url = urlsplit(value)
    try:
        port = url.port
    except ValueError as exc:
        raise ValueError("Upstream has an invalid port") from exc
    if (
        url.scheme not in {"http", "https"}
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
        or len(value) > 1000
        or "\\" in value
        or any(ord(c) < 33 for c in value)
        or any(part in {".", ".."} for part in unquote(url.path).split("/"))
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError("Upstream must be an HTTP(S) base URL without credentials or traversal")
    if url.scheme == "http":
        try:
            loopback = ipaddress.ip_address(url.hostname).is_loopback
        except ValueError:
            loopback = url.hostname == "localhost"
        if not loopback:
            raise ValueError("Remote upstreams require HTTPS; HTTP is loopback-only")
    return value.rstrip("/")


@dataclass(frozen=True)
class Settings:
    home: Path = Path.home() / ".sitrails"
    upstream: str = "http://127.0.0.1:1234/v1"
    port: int = 8000
    max_body_bytes: int = 2 * 1024 * 1024
    otel_max_body_bytes: int = 16 * 1024 * 1024
    timeout_seconds: float = 120
    max_concurrent: int = 16
    capture_content: bool = True
    proxy_enabled: bool = False
    otel_enabled: bool = True
    copilot_sessions: Path | None = None
    copilot_auto_discover: bool = True
    eva_enabled: bool = True
    eva_db: Path = Path.home() / ".eva/memory.db"
    lmstudio_enabled: bool = True
    lmstudio_port: int = 1234
    s3_bucket: str = ""
    s3_prefix: str = "sitrails"
    s3_region: str = ""
    s3_profile: str = ""
    s3_use_keyring: bool = False

    def __post_init__(self) -> None:
        if self.s3_bucket and (
            not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", self.s3_bucket)
            or ".." in self.s3_bucket
            or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", self.s3_bucket)
        ):
            raise ValueError("S3 bucket must be a valid bucket name, not a URL or ARN")
        if (
            len(self.s3_prefix.encode()) > 800
            or any(ord(character) < 32 for character in self.s3_prefix)
            or "\\" in self.s3_prefix
            or any(part in {".", ".."} for part in self.s3_prefix.split("/"))
        ):
            raise ValueError("Invalid S3 object prefix")
        object.__setattr__(self, "upstream", upstream_url(self.upstream))
        if not 1 <= self.port <= 65535:
            raise ValueError("Port must be between 1 and 65535")
        if not 1 <= self.lmstudio_port <= 65535 or self.lmstudio_port == self.port:
            raise ValueError("LM Studio port must be valid and different from the recorder port")
        if not 1024 <= self.max_body_bytes <= 64 * 1024 * 1024:
            raise ValueError("Body limit must be between 1 KiB and 64 MiB")
        if not 1024 <= self.otel_max_body_bytes <= 64 * 1024 * 1024:
            raise ValueError("OTLP body limit must be between 1 KiB and 64 MiB")
        if not 1 <= self.timeout_seconds <= 3600:
            raise ValueError("Timeout must be between 1 and 3600 seconds")
        if not 1 <= self.max_concurrent <= 256:
            raise ValueError("Concurrency must be between 1 and 256")
        home = self.home.resolve()
        if home == Path(home.anchor) or home == Path.home():
            raise ValueError("Use a dedicated data directory, not a filesystem root or home")
        url = urlsplit(self.upstream)
        if url.hostname in {"localhost", "127.0.0.1"} and url.port == self.port:
            raise ValueError("Upstream cannot point back to the recorder's own port")
        if self.copilot_sessions is not None:
            from sitrails.collector import validate_directory

            directory = validate_directory(self.copilot_sessions)
            if directory == self.home.resolve() or self.home.resolve().is_relative_to(directory):
                raise ValueError("Recorder storage must be outside the collected directory")
            object.__setattr__(self, "copilot_sessions", directory)
        if (
            not self.proxy_enabled
            and self.copilot_sessions is None
            and not self.copilot_auto_discover
            and not self.eva_enabled
            and not self.lmstudio_enabled
            and not self.otel_enabled
        ):
            raise ValueError(
                "Recorder requires a capture source: OTLP, discovery, a session directory, "
                "EVA, LM Studio, or a proxy"
            )

    @classmethod
    def from_env(cls, *, otel_enabled: bool | None = None) -> Settings:
        capture = os.getenv("SITRAILS_CAPTURE_CONTENT", "true").lower()
        if capture not in {"true", "false"}:
            raise ValueError("SITRAILS_CAPTURE_CONTENT must be true or false")
        proxy = os.getenv(
            "SITRAILS_PROXY_ENABLED",
            "true" if os.getenv("SITRAILS_UPSTREAM") else "false",
        ).lower()
        if proxy not in {"true", "false"}:
            raise ValueError("SITRAILS_PROXY_ENABLED must be true or false")
        discovery = os.getenv("SITRAILS_COPILOT_AUTO_DISCOVER", "true").lower()
        if discovery not in {"true", "false"}:
            raise ValueError("SITRAILS_COPILOT_AUTO_DISCOVER must be true or false")
        eva = os.getenv("SITRAILS_CAPTURE_EVA", "true").lower()
        lmstudio = os.getenv("SITRAILS_CAPTURE_LMSTUDIO", "true").lower()
        otel = os.getenv("SITRAILS_OTEL_ENABLED", "true").lower()
        if (
            eva not in {"true", "false"}
            or lmstudio not in {"true", "false"}
            or otel not in {"true", "false"}
        ):
            raise ValueError(
                "SITRAILS_CAPTURE_EVA, SITRAILS_CAPTURE_LMSTUDIO, and "
                "SITRAILS_OTEL_ENABLED must be true or false"
            )
        try:
            port = int(os.getenv("SITRAILS_PORT", "8000"))
            body_limit = int(os.getenv("SITRAILS_MAX_BODY_BYTES", str(2 * 1024 * 1024)))
            otel_body_limit = int(
                os.getenv("SITRAILS_OTEL_MAX_BODY_BYTES", str(16 * 1024 * 1024))
            )
            timeout = float(os.getenv("SITRAILS_TIMEOUT_SECONDS", "120"))
            concurrent = int(os.getenv("SITRAILS_MAX_CONCURRENT", "16"))
            lmstudio_port = int(os.getenv("SITRAILS_LMSTUDIO_PORT", "1234"))
        except ValueError:
            raise ValueError("Invalid numeric Sitrails environment setting") from None
        return cls(
            home=Path(os.getenv("SITRAILS_HOME", str(Path.home() / ".sitrails"))).expanduser(),
            upstream=os.getenv("SITRAILS_UPSTREAM", "http://127.0.0.1:1234/v1"),
            port=port,
            max_body_bytes=body_limit,
            otel_max_body_bytes=otel_body_limit,
            timeout_seconds=timeout,
            max_concurrent=concurrent,
            capture_content=capture == "true",
            proxy_enabled=proxy == "true",
            copilot_auto_discover=discovery == "true",
            eva_enabled=eva == "true",
            eva_db=Path(
                os.getenv(
                    "SITRAILS_EVA_DB",
                    os.getenv("EVA_MEMORY_DB", str(Path.home() / ".eva/memory.db")),
                )
            ).expanduser(),
            lmstudio_enabled=lmstudio == "true",
            otel_enabled=otel == "true" if otel_enabled is None else otel_enabled,
            lmstudio_port=lmstudio_port,
            s3_bucket=os.getenv("SITRAILS_S3_BUCKET", ""),
            s3_prefix=os.getenv("SITRAILS_S3_PREFIX", "sitrails"),
            s3_region=os.getenv("SITRAILS_S3_REGION", ""),
            copilot_sessions=Path(os.environ["SITRAILS_COPILOT_SESSIONS"]).expanduser()
            if os.getenv("SITRAILS_COPILOT_SESSIONS")
            else None,
        )

    def endpoint(self, path: str) -> str:
        base = self.upstream
        if base.endswith("/v1"):
            base = base[:-3]
        return base + path
