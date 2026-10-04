from __future__ import annotations

import asyncio
import json
import sys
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
        collector.process = SimpleNamespace(stdout=reader)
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
