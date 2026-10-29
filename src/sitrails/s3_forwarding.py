from __future__ import annotations

import asyncio
import hashlib
import logging
from importlib import import_module
from typing import Protocol

import anyio
from pydantic import JsonValue

from sitrails.config import Settings
from sitrails.redaction import sanitize
from sitrails.s3_credentials import KeyringUnavailable, S3CredentialStore
from sitrails.storage import Store, canonical

logger = logging.getLogger("sitrails")


class S3Client(Protocol):
    def put_object(
        self, *, Bucket: str, Key: str, Body: bytes, ContentType: str,
        ServerSideEncryption: str,
    ) -> object: ...

    def close(self) -> None: ...


class S3DependencyUnavailable(ValueError):
    pass


class S3Forwarder:
    def __init__(self, store: Store, settings: Settings, client: S3Client | None = None):
        if not settings.s3_bucket:
            raise ValueError("S3 forwarding requires a bucket")
        self.store = store
        self.client = client
        self.bucket = settings.s3_bucket
        self.prefix = settings.s3_prefix.strip("/")
        self.region = settings.s3_region
        self.profile = settings.s3_profile
        self.credential_store = (
            S3CredentialStore(settings.home) if settings.s3_use_keyring else None
        )
        destination = canonical([self.bucket, self.prefix, settings.s3_region])
        self.checkpoint_key = "s3-forwarding:" + hashlib.sha256(destination).hexdigest()
        self.last_error: str | None = None

    @classmethod
    def create(cls, store: Store, settings: Settings) -> S3Forwarder:
        cls.require_dependencies()
        return cls(store, settings)

    @staticmethod
    def require_dependencies() -> None:
        try:
            import_module("boto3")
            import_module("botocore.config")
        except ImportError:
            raise S3DependencyUnavailable(
                "S3 forwarding requires the optional dependency: install sitrails[s3] "
                "before saving or restarting with a destination."
            ) from None

    def connect(self) -> S3Client:
        import boto3
        from botocore.config import Config

        if self.credential_store is not None:
            credentials = self.credential_store.load()
            if credentials is None:
                raise KeyringUnavailable("No S3 credentials are stored in the system keyring")
            session = boto3.Session(
                aws_access_key_id=credentials.access_key_id.get_secret_value(),
                aws_secret_access_key=credentials.secret_access_key.get_secret_value(),
                aws_session_token=credentials.session_token.get_secret_value() or None,
            )
        else:
            session = boto3.Session(profile_name=self.profile or None)
        client: S3Client = session.client(
            "s3", region_name=self.region or None,
            config=Config(
                connect_timeout=5, read_timeout=10,
                retries={"mode": "standard", "total_max_attempts": 2},
                ignore_configured_endpoint_urls=True,
            ),
        )
        return client

    def forward_once(self, stop: asyncio.Event | None = None) -> int:
        checkpoint = self.store.preferences(self.checkpoint_key)
        after = (
            checkpoint if isinstance(checkpoint, int) and not isinstance(checkpoint, bool) else 0
        )
        uploaded = 0
        for sequence, event in self.store.forwarding_batch(after):
            if stop is not None and stop.is_set():
                break
            payload = self.store.objects.get(event.payload_ref) if event.payload_ref else None
            payload = sanitize(payload, omit_reasoning=False).value
            document = sanitize(event.model_dump(mode="json", exclude={"redactions"}),
                                omit_reasoning=False).value
            assert isinstance(document, dict)
            document["redactions"] = {
                str(sanitize(key).value): value for key, value in event.redactions.items()
            }
            document["payload_ref"] = (
                hashlib.sha256(canonical(payload)).hexdigest() if payload is not None else None
            )
            body = canonical({
                "schema_version": 1,
                "event": document,
                "payload": payload,
            })
            key = "/".join(filter(None, (
                self.prefix, "events", str(event.trail_id), f"{event.event_id}.json",
            )))
            if self.client is None:
                self.client = self.connect()
            self.client.put_object(
                Bucket=self.bucket, Key=key, Body=body, ContentType="application/json",
                ServerSideEncryption="AES256",
            )
            self.store.save_preferences(sequence, self.checkpoint_key)
            uploaded += 1
        return uploaded

    def disclosure(self) -> dict[str, JsonValue]:
        checkpoint = self.store.preferences(self.checkpoint_key)
        after = checkpoint if type(checkpoint) is int else 0
        with self.store.connection() as db:
            pending = db.execute("SELECT count(*) FROM events WHERE seq>?", (after,)).fetchone()[0]
        return {
            "enabled": True, "bucket": self.bucket, "prefix": self.prefix,
            "redaction_enabled": True,
            "pending_events": pending, "last_error": self.last_error,
        }

    def close(self) -> None:
        if self.client is not None:
            self.client.close()

    async def watch(self, stop: asyncio.Event) -> None:
        delay = 0.0
        while not stop.is_set():
            if delay:
                try:
                    await asyncio.wait_for(stop.wait(), timeout=delay)
                    return
                except TimeoutError:
                    pass
            try:
                uploaded = await anyio.to_thread.run_sync(self.forward_once, stop)
                self.last_error = None
                delay = 0.0 if uploaded == 100 else 2.0
            except Exception as exc:
                self.last_error = type(exc).__name__
                logger.warning(
                    "S3 forwarding delayed (%s); local evidence retained", self.last_error,
                )
                delay = 30.0