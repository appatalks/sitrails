from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from uuid import uuid4

import httpx
import pytest

from sitrails.app import create_app
from sitrails.models import Actor, Event, Source
from sitrails.s3_forwarding import S3Forwarder
from sitrails.storage import Store


class FakeS3:
    def __init__(self):
        self.uploads = []
        self.fail = False

    def put_object(self, **kwargs):
        if self.fail:
            raise OSError("synthetic-upload-secret")
        self.uploads.append(kwargs)

    def close(self):
        pass


def captured(store, source="fixture", payload=None):
    event = Event(
        trail_id=uuid4(), source=Source(type=source, name="Fixture", instance="local"),
        actor=Actor(type="system", name="Fixture"), kind="fixture.event",
        subject="Authorization: Bearer synthetic-envelope-secret",
    )
    store.append(event, payload)
    return event


def test_forwarding_redaction_and_restart(settings):
    store = Store(settings.home)
    client = FakeS3()
    settings = replace(settings, s3_bucket="test-bucket")
    original = captured(store, payload={"password": "synthetic-payload-secret", "text": "hello"})
    forwarder = S3Forwarder(store, settings, client)
    assert forwarder.forward_once() == 1
    upload = client.uploads[0]
    assert upload["Key"] == f"sitrails/events/{original.trail_id}/{original.event_id}.json"
    assert upload["ServerSideEncryption"] == "AES256"
    assert b"synthetic-envelope-secret" not in upload["Body"]
    assert b"synthetic-payload-secret" not in upload["Body"]
    assert json.loads(upload["Body"])["payload"]["text"] == "hello"
    assert S3Forwarder(Store(settings.home), settings, client).forward_once() == 0


def test_failure_retries_without_losing_local_evidence(settings):
    store = Store(settings.home)
    captured(store)
    client = FakeS3()
    forwarder = S3Forwarder(store, replace(settings, s3_bucket="test-bucket"), client)
    client.fail = True
    with pytest.raises(OSError):
        forwarder.forward_once()
    assert store.preferences(forwarder.checkpoint_key) is None
    assert len(store.forwarding_batch(0)) == 1
    client.fail = False
    assert forwarder.forward_once() == 1
    assert json.loads(client.uploads[0]["Body"])["payload"] is None


def test_batch_boundary_destination_change_and_purge(settings):
    store = Store(settings.home)
    client = FakeS3()
    settings = replace(settings, s3_bucket="test-bucket", s3_prefix="archive/")
    for _ in range(101):
        captured(store)
    forwarder = S3Forwarder(store, settings, client)
    assert forwarder.forward_once() == 100
    assert forwarder.forward_once() == 1
    assert forwarder.forward_once() == 0
    other = S3Forwarder(store, replace(settings, s3_bucket="other-bucket"), client)
    assert other.forward_once() == 100
    store.purge_evidence()
    captured(store)
    assert forwarder.forward_once() == 1


@pytest.mark.parametrize("bucket", ["s3://test-bucket", "ab", "UPPERCASE", "127.0.0.1", "a..b"])
def test_invalid_bucket(settings, bucket):
    with pytest.raises(ValueError, match="bucket"):
        replace(settings, s3_bucket=bucket)


def test_environment_opt_in(settings, monkeypatch):
    assert settings.s3_bucket == ""
    monkeypatch.setenv("SITRAILS_S3_BUCKET", "test-bucket")
    monkeypatch.setenv("SITRAILS_S3_PREFIX", "logs")
    monkeypatch.setenv("SITRAILS_S3_REGION", "us-east-1")
    configured = settings.from_env()
    assert configured.s3_bucket == "test-bucket"
    assert configured.s3_prefix == "logs"
    assert configured.s3_region == "us-east-1"


def test_checkpoint_failure_replays_identical_object(settings, monkeypatch):
    store = Store(settings.home)
    captured(store)
    client = FakeS3()
    forwarder = S3Forwarder(store, replace(settings, s3_bucket="test-bucket"), client)
    original = store.save_preferences

    def fail_checkpoint(*args):
        raise OSError("synthetic-checkpoint-failure")

    monkeypatch.setattr(store, "save_preferences", fail_checkpoint)
    with pytest.raises(OSError):
        forwarder.forward_once()
    monkeypatch.setattr(store, "save_preferences", original)
    assert forwarder.forward_once() == 1
    assert client.uploads[0] == client.uploads[1]


def test_corrupt_payload_does_not_advance_checkpoint(settings):
    store = Store(settings.home)
    captured(store, payload={"text": "fixture"})
    _, event = store.forwarding_batch(0)[0]
    (store.objects.path / event.payload_ref).write_bytes(b"invalid")
    client = FakeS3()
    forwarder = S3Forwarder(store, replace(settings, s3_bucket="test-bucket"), client)
    with pytest.raises(ValueError, match="integrity"):
        forwarder.forward_once()
    assert not client.uploads
    assert store.preferences(forwarder.checkpoint_key) is None


def test_sdk_permission_failure_and_retry(settings, monkeypatch):
    pytest.importorskip("boto3")
    stub = pytest.importorskip("botocore.stub")
    errors = pytest.importorskip("botocore.exceptions")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "synthetic-test-access")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic-test-secret")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://example.invalid")
    store = Store(settings.home)
    captured(store)
    forwarder = S3Forwarder.create(
        store, replace(settings, s3_bucket="test-bucket", s3_region="us-east-1"),
    )
    forwarder.client = forwarder.connect()
    assert "example.invalid" not in forwarder.client.meta.endpoint_url
    expected = {
        "Bucket": "test-bucket", "Key": stub.ANY, "Body": stub.ANY,
        "ContentType": "application/json", "ServerSideEncryption": "AES256",
    }
    with stub.Stubber(forwarder.client) as requests:
        requests.add_client_error("put_object", "AccessDenied", expected_params=expected)
        with pytest.raises(errors.ClientError):
            forwarder.forward_once()
        assert forwarder.store.preferences(forwarder.checkpoint_key) is None
        requests.add_response("put_object", {}, expected)
        assert forwarder.forward_once() == 1
        requests.assert_no_pending_responses()
    forwarder.close()


@pytest.mark.parametrize("prefix", ["../logs", "logs/./events", "logs\\events", "x" * 801])
def test_invalid_prefix(settings, prefix):
    with pytest.raises(ValueError, match="prefix"):
        replace(settings, s3_prefix=prefix)


def test_stop_leaves_backlog(settings):
    store = Store(settings.home)
    captured(store)
    client = FakeS3()
    forwarder = S3Forwarder(store, replace(settings, s3_bucket="test-bucket"), client)
    stop = asyncio.Event()
    stop.set()
    assert forwarder.forward_once(stop) == 0
    assert forwarder.disclosure()["pending_events"] == 1
    assert not client.uploads


async def test_worker_failure_is_reported_and_stop_is_prompt(settings, caplog):
    store = Store(settings.home)
    captured(store)
    client = FakeS3()
    client.fail = True
    forwarder = S3Forwarder(store, replace(settings, s3_bucket="test-bucket"), client)
    stop = asyncio.Event()
    original = forwarder.forward_once

    def attempt(stop):
        try:
            return original(stop)
        finally:
            stop.set()

    forwarder.forward_once = attempt
    await asyncio.wait_for(forwarder.watch(stop), timeout=5)
    assert forwarder.disclosure()["last_error"] == "OSError"
    assert forwarder.disclosure()["pending_events"] == 1
    assert "synthetic-upload-secret" not in caplog.text


async def test_app_worker_uploads_proxy_events_and_reports_status(settings, monkeypatch):
    client = FakeS3()
    delivered = asyncio.Event()
    loop = asyncio.get_running_loop()
    original = S3Forwarder.forward_once

    def forward(self, stop=None):
        uploaded = original(self, stop)
        if uploaded:
            loop.call_soon_threadsafe(delivered.set)
        return uploaded

    monkeypatch.setattr(S3Forwarder, "forward_once", forward)
    monkeypatch.setattr(
        S3Forwarder, "create",
        classmethod(lambda cls, store, settings: cls(store, settings, client)),
    )

    async def upstream(request):
        return httpx.Response(200, json={
            "id": "fixture", "model": "fixture", "choices": [
                {"index": 0, "message": {"role": "assistant", "content": "hello"}},
            ],
        })

    app = create_app(replace(settings, s3_bucket="test-bucket"), httpx.MockTransport(upstream))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as api:
            response = await api.post("/v1/chat/completions", json={
                "model": "fixture", "messages": [{"role": "user", "content": "hello"}],
            })
            assert response.status_code == 200
            await asyncio.wait_for(delivered.wait(), timeout=5)
            status = (await api.get("/api/status")).json()
            assert status["recording"] is True
            assert status["s3_forwarding"]["enabled"] is True
            assert status["s3_forwarding"]["pending_events"] == 0
            assert len(client.uploads) == len(app.state.store.forwarding_batch(0))


async def test_local_cleanup_runs_if_s3_close_fails(settings, monkeypatch):
    class BrokenClose(FakeS3):
        def close(self):
            raise OSError("synthetic-close-failure")

    monkeypatch.setattr(
        S3Forwarder, "create",
        classmethod(lambda cls, store, settings: cls(store, settings, BrokenClose())),
    )
    app = create_app(replace(settings, s3_bucket="test-bucket"))
    with pytest.raises(OSError, match="synthetic-close-failure"):
        async with app.router.lifespan_context(app):
            pass
    store = Store(settings.home)
    store.acquire()
    store.release()