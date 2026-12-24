from __future__ import annotations

import asyncio
import json
import sys
import time
from types import SimpleNamespace

import httpx
import pytest

from sitrails.lmstudio import LMStudioCollector, normalize_diagnostic
from sitrails.storage import Store


def diagnostic(kind="input", text="Hello"):
    return {
        "timestamp": 1791130000000,
        "data": {
            "type": f"llm.prediction.{kind}",
            kind: text,
            "modelIdentifier": "lm-fixture",
            **({"stats": {"predictedTokensCount": 4}} if kind == "output" else {}),
        },
    }


def test_lmstudio_diagnostic_model_io_and_grouping():
    one, body = normalize_diagnostic(diagnostic(), "http://127.0.0.1:1234", True, 1024)
    two, output = normalize_diagnostic(
        diagnostic("output", "Hello back"),
        "http://127.0.0.1:1234",
        True,
        1024,
    )
    assert one.trail_id == two.trail_id
    assert one.evidence.type == "reported"
    assert body == {"input": "Hello"} and output == {"output": "Hello back"}
    assert one.attributes["request_identity"] == "not_provided"
    assert not one.attributes["token_stream"]
    metadata, body = normalize_diagnostic(diagnostic(), "http://127.0.0.1:1234", False, 1024)
    assert body is None and metadata.attributes["capture"] == "metadata_only"


async def test_temporary_lmstudio_events_extend_saved_group_without_double_counting(settings):
    from sitrails.models import now

    store = Store(settings.home)
    timestamp = int((now().timestamp() + 5) * 1000)
    transport = httpx.MockTransport(lambda request: httpx.Response(200))
    async with httpx.AsyncClient(transport=transport) as client:
        collector = LMStudioCollector(store, client, 1234, True, settings.max_body_bytes)
        first = diagnostic("input", "Saved synthetic input")
        first["timestamp"] = timestamp
        collector.record(json.dumps(first).encode())
        store.save_preferences({"audit_trails_enabled": False})
        second = diagnostic("input", "Temporary synthetic input")
        second["timestamp"] = timestamp
        collector.record(json.dumps(second).encode())
        trail = store.trails()["items"][0]
        assert trail["request_count"] == 2
        assert trail["event_count"] == 2
        assert trail["retention"] == "mixed"
        with store.connection() as db:
            assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 1
        store.save_preferences({"audit_trails_enabled": True})
        third = diagnostic("input", "New saved synthetic input")
        third["timestamp"] = timestamp
        collector.record(json.dumps(third).encode())
        assert store.trails()["items"][0]["request_count"] == 3
        with store.connection() as db:
            assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 2


async def test_lmstudio_not_running_detects_uncaptured_server(settings):
    def upstream(request):
        if request.url.port == 8080 and request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "strata-fixture"}]})
        raise httpx.ConnectError("no server")

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        collector = LMStudioCollector(Store(settings.home), client, 1234, True, 1024)
        await collector.tick()
        assert collector.status == "not_running" and collector.process is None
        endpoint = collector.disclosure()["detected_endpoints"][0]
        assert endpoint["endpoint"] == "http://127.0.0.1:8080"
        assert not endpoint["capturing"] and endpoint["coverage"] == "not_captured"


@pytest.mark.parametrize(
    "failure", [httpx.ConnectTimeout, httpx.ReadTimeout, httpx.RemoteProtocolError],
)
async def test_optional_probe_failure_is_not_monitoring(settings, failure):
    def upstream(request):
        raise failure("synthetic discovery failure")

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        collector = LMStudioCollector(Store(settings.home), client, 1234, True, 1024)
        await collector.tick()
        assert collector.status == "not_monitoring"
        assert collector.process is None
        assert collector.disclosure()["capturing"] is False
        assert len(collector.endpoints) == 3
        assert all(endpoint["status"] == "probe_failed" for endpoint in collector.endpoints)
        assert not any(endpoint["capturing"] for endpoint in collector.endpoints)
        assert "synthetic discovery failure" not in json.dumps(collector.disclosure())


@pytest.mark.parametrize("failure", [httpx.ConnectError, httpx.ConnectTimeout])
async def test_subscribed_endpoint_failure_remains_degraded(settings, failure):
    def upstream(request):
        raise failure("synthetic subscription failure")

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        collector = LMStudioCollector(Store(settings.home), client, 1234, True, 1024)
        collector.process = SimpleNamespace(returncode=1)
        collector.status = "subscribed"
        await collector.tick()
        assert collector.status == "degraded"
        assert collector.errors
        assert collector.process is None
        assert not any(endpoint["capturing"] for endpoint in collector.endpoints)


@pytest.mark.parametrize("capture_content", [True, False])
async def test_optional_discovery_api_health_and_settings(settings, capture_content):
    from dataclasses import replace

    from network import wait_for_catch_up

    from sitrails.app import create_app

    def upstream(request):
        raise httpx.ConnectTimeout("synthetic discovery timeout")

    app = create_app(
        replace(settings, lmstudio_enabled=True, capture_content=capture_content),
        httpx.MockTransport(upstream),
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=f"http://127.0.0.1:{settings.port}",
        ) as client,
    ):
        await wait_for_catch_up(client)
        status = (await client.get("/api/status")).json()
        assert status["degraded"] is False
        assert status["lmstudio"]["status"] == "not_monitoring"
        assert status["lmstudio"]["capturing"] is False
        assert not any("LM Studio" in item for item in status["observing"])

        app.state.lmstudio.process = SimpleNamespace(returncode=1)
        app.state.lmstudio.status = "subscribed"
        await app.state.lmstudio.tick()
        status = (await client.get("/api/status")).json()
        assert status["degraded"] is True
        assert status["lmstudio"]["capturing"] is False
        assert not any("LM Studio" in item for item in status["observing"])

        preferences = (await client.get("/api/settings")).json()["preferences"]
        response = await client.put(
            "/api/settings", json={**preferences, "lmstudio_enabled": False},
        )
        assert response.status_code == 200
        status = (await client.get("/api/status")).json()
        assert status["degraded"] is False
        assert status["lmstudio"] == {"enabled": False}


async def test_endpoint_capture_requires_active_diagnostic_reader(settings):
    def upstream(request):
        if request.url.port == 1234:
            return httpx.Response(200, json={"data": [{"id": "synthetic-model"}]})
        raise httpx.ConnectError("synthetic absent server")

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        collector = LMStudioCollector(Store(settings.home), client, 1234, True, 1024)
        collector.process = SimpleNamespace(returncode=None)
        collector.reader = SimpleNamespace(done=lambda: False)
        await collector.discover_endpoints()
        assert collector.disclosure()["capturing"] is True
        assert collector.endpoints[0]["capturing"] is True
        collector.reader = SimpleNamespace(done=lambda: True)
        await collector.discover_endpoints()
        assert collector.disclosure()["capturing"] is False
        assert collector.endpoints[0]["capturing"] is False


async def test_real_diagnostic_child_is_read_and_stopped(settings, tmp_path, monkeypatch):
    if sys.platform == "win32":
        pytest.skip("Executable fixture uses a POSIX shebang")
    script = tmp_path / "lms-fixture"
    lines = [
        diagnostic("input", "password=synthetic-lm-secret"),
        diagnostic("output", "<think>synthetic-thought</think>Visible output."),
    ]
    script.write_text(
        f"#!{sys.executable}\nimport json,time\n"
        + "records="
        + repr(lines)
        + "\n"
        + "for record in records: print(json.dumps(record),flush=True)\n"
        + "time.sleep(3600)\n"
    )
    script.chmod(0o700)
    monkeypatch.setattr("sitrails.lmstudio.shutil.which", lambda name: str(script))

    def upstream(request):
        if request.url.port == 1234:
            return httpx.Response(
                200,
                json={"lmstudio": True}
                if request.url.path == "/lmstudio-greeting"
                else {"data": [{"id": "lm-fixture"}]},
            )
        raise httpx.ConnectError("not installed")

    store = Store(settings.home)
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        collector = LMStudioCollector(store, client, 1234, True, 1024)
        try:
            await collector.tick()
            for _ in range(100):
                if collector.imported_events == 2:
                    break
                await asyncio.sleep(0.01)
            assert collector.imported_events == 2
            assert collector.process is not None and collector.process.returncode is None
            batch = store.trails()["items"][0]
            from uuid import UUID

            exported = store.export(UUID(batch["trail_id"]))
            encoded = json.dumps(exported)
            assert "Visible output." in encoded
            assert "synthetic-thought" not in encoded and "synthetic-lm-secret" not in encoded
            assert batch["capture_mode"] == "session" and batch["request_count"] == 1
        finally:
            child = collector.process
            await collector.close()
        assert child is not None and child.returncode is not None


async def test_diagnostic_fragmentation_limits_and_errors(settings):
    async with httpx.AsyncClient() as client:
        collector = LMStudioCollector(Store(settings.home), client, 1234, True, 1024)
        reader = asyncio.StreamReader()
        collector.process = SimpleNamespace(stdout=reader, returncode=None)
        raw = (json.dumps(diagnostic()) + "\n").encode()
        for part in (raw[:9], raw[9:20], raw[20:]):
            reader.feed_data(part)
        reader.feed_data(b"malformed synthetic-private-body\n")
        reader.feed_data(b"x" * (collector.line_limit + 1) + b"\n")
        reader.feed_data(b'{"incomplete":')
        reader.feed_eof()
        await collector.read_stream()
        assert collector.imported_events == 1 and collector.dropped_records == 3
        assert collector.status == "degraded"
        assert "synthetic-private-body" not in json.dumps(collector.disclosure())


async def test_missing_cli_is_not_successful_capture(settings, monkeypatch):
    monkeypatch.setattr("sitrails.lmstudio.shutil.which", lambda name: None)

    def upstream(request):
        return httpx.Response(
            200,
            json={"lmstudio": True} if request.url.path == "/lmstudio-greeting" else {"data": []},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        collector = LMStudioCollector(Store(settings.home), client, 1234, True, 1024)
        await collector.tick()
        assert collector.status == "missing_cli" and collector.errors
        assert not any(endpoint["capturing"] for endpoint in collector.endpoints)


def test_lmstudio_probe_backoff_schedule_and_reset(tmp_path):
    from sitrails.lmstudio import PROBE_BASE_SECONDS, PROBE_MAX_SECONDS

    store = Store(tmp_path / "data")
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={}))
    )
    collector = LMStudioCollector(store, client, 1234, True, 1024)
    assert collector.probe_failures == 0
    assert collector.probe_wait == 0.0
    expected = [
        PROBE_BASE_SECONDS,
        PROBE_BASE_SECONDS * 2,
        PROBE_BASE_SECONDS * 4,
        PROBE_MAX_SECONDS,
        PROBE_MAX_SECONDS,
    ]
    for delay in expected:
        collector._back_off_probe()
        assert collector.probe_wait - time.monotonic() == pytest.approx(delay, abs=1.0)
    collector.reset_probe_backoff()
    assert collector.probe_failures == 0
    assert collector.probe_wait == 0.0


async def test_lmstudio_probe_backs_off_while_endpoint_is_absent(tmp_path, monkeypatch):
    monkeypatch.setattr("sitrails.lmstudio.shutil.which", lambda name: None)
    state = {"available": False}
    probes: list[str] = []

    def handle(request):
        probes.append(request.url.path)
        if state["available"] and request.url.path.endswith("/lmstudio-greeting"):
            return httpx.Response(200, json={"lmstudio": True})
        raise httpx.ConnectError("Synthetic LM Studio absence")

    store = Store(tmp_path / "data")
    client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    collector = LMStudioCollector(store, client, 1234, True, 1024)

    def greeting_probes():
        return sum(1 for path in probes if path.endswith("/lmstudio-greeting"))

    await collector.tick()
    assert greeting_probes() == 1
    assert collector.probe_failures == 1
    collector.probe_wait = time.monotonic() + 30
    await collector.tick()
    assert greeting_probes() == 1
    collector.probe_wait = time.monotonic() - 1
    await collector.tick()
    assert greeting_probes() == 2
    assert collector.probe_failures == 2
    collector.probe_wait = time.monotonic() - 1
    state["available"] = True
    await collector.tick()
    assert greeting_probes() == 3
    assert collector.probe_failures == 0
    assert collector.probe_wait == 0.0
    await client.aclose()
