from __future__ import annotations

import hashlib
from contextlib import closing
from pathlib import Path
from typing import Protocol, cast

from pydantic import Field, SecretStr

from sitrails.models import StrictModel


class KeyringUnavailable(Exception):
    pass


class S3Credentials(StrictModel):
    access_key_id: SecretStr = Field(min_length=1, max_length=256)
    secret_access_key: SecretStr = Field(min_length=1, max_length=4096)
    session_token: SecretStr = Field(default=SecretStr(""), max_length=8192)


class CredentialBackend(Protocol):
    def get_password(self, service: str, username: str) -> str | None: ...
    def set_password(self, service: str, username: str, password: str) -> None: ...
    def delete_password(self, service: str, username: str) -> None: ...


def native_backend() -> CredentialBackend:
    import keyring

    backend = keyring.get_keyring()
    identity = (type(backend).__module__, type(backend).__name__)
    if identity not in {
        ("keyring.backends.SecretService", "Keyring"),
        ("keyring.backends.macOS", "Keyring"),
        ("keyring.backends.Windows", "WinVaultKeyring"),
    } or backend.priority <= 0:
        raise KeyringUnavailable("A native system keyring is required")
    if identity == ("keyring.backends.SecretService", "Keyring"):
        import secretstorage

        with closing(secretstorage.dbus_init()) as connection:
            collection = secretstorage.Collection(
                connection,
                getattr(
                    backend, "preferred_collection", "/org/freedesktop/secrets/aliases/default",
                ),
            )
            if collection.is_locked():
                raise KeyringUnavailable("Unlock the system keyring using the desktop")
    return cast(CredentialBackend, backend)


class S3CredentialStore:
    service = "sitrails.s3-forwarding"

    def __init__(self, home: Path):
        self.username = hashlib.sha256(str(home.resolve()).encode()).hexdigest()

    def load(self) -> S3Credentials | None:
        try:
            value = native_backend().get_password(self.service, self.username)
            return S3Credentials.model_validate_json(value) if value is not None else None
        except Exception:
            raise KeyringUnavailable("System keyring is unavailable or locked") from None

    def save(self, credentials: S3Credentials) -> None:
        import json

        try:
            native_backend().set_password(self.service, self.username, json.dumps({
                key: getattr(credentials, key).get_secret_value()
                for key in S3Credentials.model_fields
            }))
        except Exception:
            raise KeyringUnavailable("System keyring is unavailable or locked") from None

    def remove(self) -> None:
        try:
            backend = native_backend()
            if backend.get_password(self.service, self.username) is not None:
                backend.delete_password(self.service, self.username)
        except Exception:
            raise KeyringUnavailable("System keyring is unavailable or locked") from None

    def report(self) -> dict[str, bool]:
        try:
            stored = self.load() is not None
        except KeyringUnavailable:
            return {"available": False, "stored": False}
        return {"available": True, "stored": stored}