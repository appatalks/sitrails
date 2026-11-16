from __future__ import annotations

import json
from dataclasses import replace
from uuid import UUID, uuid4

import httpx
import pytest
from conftest import Chunks, sse

from sitrails.app import create_app

BODY = {"model": "local-model", "messages": [{"role": "user", "content": "Hello"}]}


async def test_clear_completed_glass_survives_reload_without_deleting_evidence(client):
    from sitrails.models import Actor, Event, Source

    http, app = client
    assert (await http.post("/v1/chat/completions", json=BODY)).is_success
    before = (await http.get("/api/agent-glass")).json()
    completed_id = before["sessions"][0]["session_id"]
    live = Event(
        trail_id=uuid4(), kind="model.request", subject="Live stream",
        actor=Actor(type="model", name="fixture"),
        source=Source(type="openai_proxy", name="Fixture", instance="local"),
    )
    app.state.agent_glass.start(live, BODY, group_key="active-clear-fixture")
    trails_before = app.state.store.trails()["total"]
    assert (await http.post("/api/agent-glass/clear-completed", headers={
        "origin": "https://example.invalid",
    })).status_code == 403
    response = await http.post("/api/agent-glass/clear-completed")
    assert response.json() == {"cleared": [completed_id]}
    reloaded = (await http.get("/api/agent-glass")).json()
    assert [session["session_id"] for session in reloaded["sessions"]] == [str(live.event_id)]
    assert reloaded["cursor"] >= before["cursor"]
    assert app.state.store.trails()["total"] == trails_before
    assert (await http.post("/api/agent-glass/clear-completed")).json() == {"cleared": []}
    assert (await http.post("/v1/chat/completions", json=BODY)).is_success
    assert len((await http.get("/api/agent-glass")).json()["sessions"]) == 2


async def test_agent_glass_title_uses_first_sanitized_user_request(client):
    http, _ = client
    body = {
        "model": "local-model",
        "messages": [
            {"role": "system", "content": "System instructions must not name the terminal"},
            {
                "role": "user",
                "content": [
                    {
                        "type": "text",
                        "text": "<current_datetime>2026-10-13</current_datetime>\n"
                        "# Inspect auth sk-syntheticCredential123456789\nMore detail",
                    }
                ],
            },
        ],
    }
    assert (await http.post("/v1/chat/completions", json=body)).is_success
    snapshot = (await http.get("/api/agent-glass")).json()
    session = snapshot["sessions"][0]
    assert session["title"] == "Inspect auth [REDACTED]"
    assert (await http.post("/v1/chat/completions", json=BODY)).is_success
    updated = (await http.get("/api/agent-glass")).json()["sessions"][0]
    assert updated["session_id"] == session["session_id"]
    assert updated["title"] == session["title"]
    log = await http.get(f"/api/agent-glass/{session['session_id']}/log")
    assert json.loads(log.text.splitlines()[0])["title"] == session["title"]


async def test_agent_glass_prefers_explicit_agent_labels_and_bounds_titles(client):
    http, _ = client
    named = await http.post(
        "/v1/chat/completions", json=BODY, headers={"x-sitrails-agent": "Code reviewer"}
    )
    assert named.is_success
    snapshot = (await http.get("/api/agent-glass")).json()
    assert snapshot["sessions"][0]["title"] == "Code reviewer"
    assert (
        await http.post(
            "/v1/chat/completions",
            json={"model": "other-model", "messages": [{"role": "user", "content": "x" * 200}]},
        )
    ).is_success
    snapshot = (await http.get("/api/agent-glass")).json()
    assert snapshot["sessions"][1]["title"] == "x" * 61 + "..."


async def test_agent_glass_does_not_create_content_titles_in_metadata_mode(client):
    http, _ = client
    preferences = (await http.get("/api/settings")).json()["preferences"]
    preferences["capture_content"] = False
    assert (await http.put("/api/settings", json=preferences)).is_success
    assert (await http.post("/v1/chat/completions", json=BODY)).is_success
    session = (await http.get("/api/agent-glass")).json()["sessions"][0]
    assert session["title"] is None


async def use_app(settings, transport, callback):
    app = create_app(settings, transport)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=f"http://127.0.0.1:{settings.port}"
        ) as client:
            return await callback(client, app)


async def test_roundtrip_api_search_export_and_security(client):
    http, app = client
    response = await http.post("/v1/chat/completions", json=BODY)
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == "Hello."
    trail = response.headers["x-sitrails-trail-id"]
    summary = (await http.get(f"/api/trails/{trail}")).json()
    assert summary["tokens"] == 10 and summary["event_count"] == 2
    assert summary["status"] == "ok"
    events = (await http.get(f"/api/trails/{trail}/events")).json()
    assert events["items"][0]["kind"] == "model.request"
    assert events["items"][1]["attributes"]["http_status"] == 200
    assert (await http.get("/api/trails?q=model:local-model")).json()["total"] == 1
    assert (await http.get("/api/trails?q=status:nope")).status_code == 400
    assert (await http.get(f"/api/trails/{uuid4()}/events")).status_code == 404
    assert (await http.get("/api/objects/invalid")).status_code == 404
    export = await http.get(f"/api/trails/{trail}/export")
    assert "attachment" in export.headers["content-disposition"]
    assert len(export.json()["payloads"]) == 2
    for headers in [
        {"host": "evil.example"},
        {"origin": "https://evil.example"},
        {"sec-fetch-site": "cross-site"},
    ]:
        assert (await http.get("/api/status", headers=headers)).status_code == 403
    assert (await http.get("/api/status", headers={"origin": "http://127.0.0.1:8000"})).is_success
    page = await http.get("/")
    assert "Sitrails" in page.text
    assert "script-src 'self'" in page.headers["content-security-policy"]
    assert (await http.get("/assets/nope")).status_code == 404
    assert (await http.get("/api/trails?limit=99999")).status_code == 422
    assert app.state.recorder.active == 0


async def test_cross_site_dashboard_navigation_preserves_api_boundary(client):
    http, _ = client
    navigation = {
        "sec-fetch-site": "cross-site",
        "sec-fetch-mode": "navigate",
        "sec-fetch-dest": "document",
    }
    page = await http.get("/", headers=navigation)
    assert page.status_code == 200
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    for path, headers in [
        ("/api/status", navigation),
        ("/assets/app.js", navigation),
        ("/", {**navigation, "sec-fetch-dest": "iframe"}),
        ("/", {**navigation, "sec-fetch-mode": "cors"}),
        ("/", {**navigation, "origin": "https://example.invalid"}),
    ]:
        assert (await http.get(path, headers=headers)).status_code == 403
    assert (await http.post("/", headers=navigation)).status_code == 403


async def test_stream_bytes_passthrough_secrets_usage_and_tools(settings):
    raw = b"".join(
        [
            b": heartbeat\n\n",
            sse(
                {
                    "id": "stream-one",
                    "model": "local-model",
                    "choices": [
                        {"index": 0, "delta": {"role": "assistant", "content": "sk-synthetic"}}
                    ],
                }
            ),
            sse(
                {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "content": "Credential123456789",
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {
                                            "name": "read_file",
                                            "arguments": '{"password":"synthetic-stream-secret"}',
                                        },
                                    }
                                ],
                            },
                        }
                    ]
                }
            ),
            sse(
                {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"reasoning_content": "synthetic-private-thought"},
                            "finish_reason": "tool_calls",
                        }
                    ]
                }
            ),
            sse(
                {
                    "choices": [],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                }
            ),
            b"data: [DONE]\n\n",
        ]
    )
    upstream_stream = Chunks([raw[i : i + 7] for i in range(0, len(raw), 7)])
    seen = {}

    async def upstream(request):
        seen["body"] = request.content
        seen["auth"] = request.headers["authorization"]
        assert "cookie" not in request.headers
        assert "x-sitrails-trail-id" not in request.headers
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream", "set-cookie": "synthetic-cookie"},
            stream=upstream_stream,
        )

    async def callback(client, app):
        body = {**BODY, "stream": True}
        response = await client.post(
            "/v1/chat/completions",
            json=body,
            headers={
                "authorization": "Bearer synthetic-header-secret",
                "cookie": "secret=synthetic-cookie",
            },
        )
        assert response.content == raw
        assert response.headers["content-type"] == "text/event-stream"
        assert "set-cookie" not in response.headers
        assert seen["auth"] == "Bearer synthetic-header-secret"
        assert json.loads(seen["body"]) == body
        trail = UUID(response.headers["x-sitrails-trail-id"])
        export = app.state.store.export(trail)
        encoded = json.dumps(export)
        for secret in (
            "sk-syntheticCredential123456789",
            "synthetic-stream-secret",
            "synthetic-private-thought",
            "synthetic-header-secret",
            "synthetic-cookie",
        ):
            assert secret not in encoded
            for path in settings.home.rglob("*"):
                if path.is_file() and path.name != "recorder.lock":
                    assert secret.encode() not in path.read_bytes()
        assert export["trail"]["tokens"] == 15
        declared = export["events"][2]
        assert declared["kind"] == "tool.declared" and declared["attributes"]["executed"] is False
        assert export["events"][1]["attributes"]["time_to_first_token_ms"] >= 0
        assert len(export["relationships"]) == 2
        assert upstream_stream.closed
        glass = (await client.get("/api/agent-glass")).json()
        assert glass["capture_content"] is True
        assert glass["cursor"] >= 4
        assert len(glass["sessions"]) == 1
        session = glass["sessions"][0]
        assert session["agent"] == "Unidentified client"
        assert session["model"] == "local-model"
        assert session["status"] == "ok"
        live = json.dumps(session)
        assert "synthetic-private-thought" in live
        assert "synthetic-stream-secret" not in live
        log = await client.get(f"/api/agent-glass/{session['session_id']}/log")
        assert log.status_code == 200
        assert log.headers["content-type"].startswith("application/x-ndjson")
        assert "attachment" in log.headers["content-disposition"]
        assert "synthetic-private-thought" in log.text
        assert "synthetic-stream-secret" not in log.text
        assert not (
            await client.get("/api/agent-glass", params={"since": glass["cursor"]})
        ).json()["sessions"]

    await use_app(settings, httpx.MockTransport(upstream), callback)


async def test_agent_glass_reuses_pane_for_sequential_requests(settings):
    async def upstream(request):
        return httpx.Response(
            200,
            json={
                "model": "local-model",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}],
            },
        )

    async def callback(client, app):
        first = await client.post("/v1/chat/completions", json=BODY)
        second = await client.post("/v1/chat/completions", json=BODY)
        assert first.is_success and second.is_success
        glass = (await client.get("/api/agent-glass")).json()
        assert len(glass["sessions"]) == 1
        items = glass["sessions"][0]["items"]
        assert [item["kind"] for item in items].count("request") == 2
        assert [item["kind"] for item in items].count("complete") == 2

    await use_app(settings, httpx.MockTransport(upstream), callback)


@pytest.mark.parametrize("pressure", ["session", "request"])
async def test_retired_active_proxy_preview_does_not_interrupt_capture(
    settings, monkeypatch, pressure,
):
    from sitrails.models import Actor, Event, Source

    if pressure == "session":
        monkeypatch.setattr("sitrails.agent_glass.MAX_GLASS_SESSIONS", 1)
    else:
        monkeypatch.setattr("sitrails.agent_glass.MAX_PREVIEW_ACTIVE_REQUESTS", 1)
    app_ref = {}
    first = sse({"choices": [{"index": 0, "delta": {"content": "first part"}}]})
    second = sse({"choices": [{"index": 0, "delta": {"content": "second part"}}]})

    class RetiringStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield first
            glass = app_ref["app"].state.agent_glass
            competing = Event(
                trail_id=uuid4(), kind="model.request", subject="Synthetic pressure",
                actor=Actor(type="model", name="fixture"),
                source=Source(type="test", name="Fixture", instance="local"),
            )
            group_key = "synthetic-pressure" if pressure == "session" else "agent:fixture"
            glass.start(competing, BODY, group_key=group_key)
            yield second
            yield b"data: [DONE]\n\n"

    async def upstream(request):
        if json.loads(request.content).get("stream"):
            return httpx.Response(
                200, headers={"content-type": "text/event-stream"}, stream=RetiringStream(),
            )
        return httpx.Response(200, json={
            "model": "local-model",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "later"}}],
        })

    async def callback(client, app):
        app_ref["app"] = app
        headers = {"x-sitrails-agent": "fixture"}
        response = await client.post(
            "/v1/chat/completions", json={**BODY, "stream": True}, headers=headers,
        )
        assert response.content == first + second + b"data: [DONE]\n\n"
        trail_id = UUID(response.headers["x-sitrails-trail-id"])
        evidence = json.dumps(app.state.store.export(trail_id))
        assert "first part" in evidence and "second part" in evidence
        glass = app.state.agent_glass
        assert glass.retired_active_session_count == 1
        assert len(glass.sessions) == 1
        assert len(glass.request_sessions) == 1

        assert (await client.post("/v1/chat/completions", json=BODY, headers=headers)).is_success
        assert json.dumps(app.state.store.export(trail_id)) == evidence
        snapshot = glass.snapshot()
        assert snapshot["retired_active_session_count"] == 2
        assert snapshot["retired_active_request_limit_count"] == (2 if pressure == "request" else 0)
        assert snapshot["preview_coverage_incomplete"] is True
        assert len(snapshot["sessions"]) == 1
        assert snapshot["sessions"][0]["status"] == "ok"

    await use_app(settings, httpx.MockTransport(upstream), callback)


@pytest.mark.parametrize("code", [400, 401, 429, 500])
async def test_upstream_http_errors_unchanged(settings, code):
    raw = b'{"error":{"message":"rate limited","password":"synthetic-error-secret"}}'

    async def upstream(request):
        return httpx.Response(
            code, content=raw, headers={"content-type": "application/json", "retry-after": "2"}
        )

    async def callback(client, app):
        response = await client.post("/v1/chat/completions", json=BODY)
        assert response.status_code == code and response.content == raw
        assert response.headers["retry-after"] == "2"
        trail = UUID(response.headers["x-sitrails-trail-id"])
        assert app.state.store.trail(trail)["status"] == "error"
        assert "synthetic-error-secret" not in json.dumps(app.state.store.export(trail))

    await use_app(settings, httpx.MockTransport(upstream), callback)


@pytest.mark.parametrize(
    "exception,status",
    [
        (httpx.ConnectError("synthetic-secret"), 502),
        (httpx.ReadTimeout("synthetic-secret"), 504),
    ],
)
async def test_transport_failures(settings, exception, status):
    async def upstream(request):
        raise exception

    async def callback(client, app):
        response = await client.post("/v1/chat/completions", json=BODY)
        assert response.status_code == status
        assert "synthetic-secret" not in response.text
        assert app.state.store.trails()["items"][0]["status"] == "error"
        assert app.state.recorder.active == 0

    await use_app(settings, httpx.MockTransport(upstream), callback)


async def test_malformed_requests_and_explicit_trail_grouping(client):
    http, app = client
    for raw in ("{no", "[]", '{"model":42}', '{"model":"test","stream":"yes"}', '{"model":NaN}'):
        assert (await http.post("/v1/chat/completions", content=raw)).status_code == 400
    assert (
        await http.post(
            "/v1/chat/completions", json=BODY, headers={"x-sitrails-trail-id": "../../db"}
        )
    ).status_code == 400
    assert app.state.store.trails()["total"] == 0
    trail = str(uuid4())
    for _ in range(2):
        result = await http.post(
            "/v1/chat/completions",
            json=BODY,
            headers={"x-sitrails-trail-id": trail, "x-sitrails-agent": "agent"},
        )
        assert result.headers["x-sitrails-trail-id"] == trail
    summary = (await http.get(f"/api/trails/{trail}")).json()
    assert summary["request_count"] == 2 and summary["event_count"] == 4


async def test_caps_metadata_only_and_models(settings):
    raw = json.dumps({"choices": [], "content": "synthetic-large-secret" * 1000}).encode()

    async def upstream(request):
        return httpx.Response(200, content=raw, headers={"content-type": "application/json"})

    async def callback(client, app):
        oversized = await client.post("/v1/chat/completions", content=b"x" * 1025)
        assert oversized.status_code == 413
        result = await client.post("/v1/chat/completions", json=BODY)
        assert result.content == raw
        trail = UUID(result.headers["x-sitrails-trail-id"])
        event = app.state.store.events(trail)["items"][1]
        assert event["payload_ref"] is None and event["attributes"]["capture"] == "oversized"
        assert (await client.get("/v1/models")).status_code == 502

    await use_app(replace(settings, max_body_bytes=1024), httpx.MockTransport(upstream), callback)

    async def metadata(client, app):
        result = await client.post("/v1/chat/completions", json=BODY)
        exported = app.state.store.export(UUID(result.headers["x-sitrails-trail-id"]))
        assert not exported["payloads"]
        assert all(e["payload_ref"] is None for e in exported["events"])
        assert (await client.get("/api/status")).json()["capture_content"] is False
        glass = (await client.get("/api/agent-glass")).json()
        assert glass["capture_content"] is False
        assert all(
            item["payload"] is None
            for session in glass["sessions"]
            for item in session["items"]
        )

    await use_app(
        replace(settings, home=settings.home / "metadata", capture_content=False),
        httpx.MockTransport(upstream),
        metadata,
    )


@pytest.mark.parametrize(
    "raw,omission",
    [
        (b"not JSON", "invalid_json"),
        (sse({"choices": []}), "incomplete"),
        (b"data: nope\n\ndata: [DONE]\n\n", "invalid_json"),
    ],
)
async def test_invalid_upstream_capture_is_explicit(settings, raw, omission):
    async def upstream(request):
        return httpx.Response(
            200,
            content=raw,
            headers={
                "content-type": "application/json" if raw == b"not JSON" else "text/event-stream"
            },
        )

    async def callback(client, app):
        response = await client.post("/v1/chat/completions", json=BODY)
        assert response.content == raw
        event = app.state.store.events(UUID(response.headers["x-sitrails-trail-id"]))["items"][1]
        assert event["payload_ref"] is None
        assert event["attributes"]["capture"] == omission

    await use_app(settings, httpx.MockTransport(upstream), callback)


async def test_cancellation_closes_stream_and_records(settings):
    upstream_stream = Chunks([b"data: one\n\n", b"data: two\n\n"])
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        recorder = app.state.recorder
        request = recorder.adapter.request(uuid4(), BODY, "/v1/chat/completions", "test", None)
        app.state.store.begin(request, None)
        recorder.active = 1
        import time

        response = httpx.Response(
            200, stream=upstream_stream, headers={"content-type": "text/event-stream"}
        )
        generator = recorder.forward(response, request, time.monotonic())
        assert await anext(generator) == b"data: one\n\n"
        await generator.aclose()
        assert upstream_stream.closed
        assert recorder.active == 0
        assert app.state.store.trail(request.trail_id)["status"] == "cancelled"
        assert app.state.store.events(request.trail_id)["items"][1]["payload_ref"] is None


async def test_storage_failure_blocks_forwarding_and_degrades(settings, monkeypatch):
    calls = []

    async def upstream(request):
        calls.append(request)
        return httpx.Response(200, json={})

    async def callback(client, app):
        def fail(*args):
            raise OSError("synthetic-secret-path")

        monkeypatch.setattr(app.state.store, "begin", fail)
        result = await client.post("/v1/chat/completions", json=BODY)
        assert result.status_code == 503 and not calls
        assert (await client.get("/api/status")).json()["degraded"] is True
        assert (await client.post("/v1/chat/completions", json=BODY)).status_code == 503

    await use_app(settings, httpx.MockTransport(upstream), callback)


async def test_terminal_storage_failure_is_visible(settings, monkeypatch):
    async def upstream(request):
        return httpx.Response(200, json={"choices": []})

    async def callback(client, app):
        def fail(*args):
            raise OSError("synthetic-secret")

        monkeypatch.setattr(app.state.store, "finish", fail)
        result = await client.post("/v1/chat/completions", json=BODY)
        assert result.status_code == 200
        assert (await client.get("/api/status")).json()["degraded"] is True

    await use_app(settings, httpx.MockTransport(upstream), callback)


async def test_deep_input_is_invalid_not_storage_failure(client):
    http, app = client
    nested = {}
    for _ in range(70):
        nested = {"child": nested}
    response = await http.post("/v1/chat/completions", json={**BODY, "extra": nested})
    assert response.status_code == 400
    assert not app.state.recorder.degraded
    assert app.state.store.trails()["total"] == 0


async def test_models_passes_auth_without_recording(settings):
    async def upstream(request):
        assert request.url.path == "/v1/models"
        assert request.headers["authorization"] == "Bearer synthetic-models-secret"
        return httpx.Response(200, json={"object": "list", "data": [{"id": "local"}]})

    async def callback(client, app):
        response = await client.get(
            "/v1/models",
            headers={
                "authorization": "Bearer synthetic-models-secret",
            },
        )
        assert response.json()["data"][0]["id"] == "local"
        assert app.state.store.trails()["total"] == 0

    await use_app(settings, httpx.MockTransport(upstream), callback)


async def test_stream_failure_records_error_and_closes(settings):
    class BrokenStream(Chunks):
        async def __aiter__(self):
            yield sse({"choices": [{"index": 0, "delta": {"content": "start"}}]})
            raise httpx.ReadError("synthetic-transport-secret")

    stream = BrokenStream([])
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        recorder = app.state.recorder
        request = recorder.adapter.request(uuid4(), BODY, "/v1/chat/completions", "test", None)
        app.state.store.begin(request, None)
        recorder.active = 1
        import time

        response = httpx.Response(200, stream=stream, headers={"content-type": "text/event-stream"})
        iterator = recorder.forward(response, request, time.monotonic())
        await anext(iterator)
        with pytest.raises(httpx.ReadError):
            await anext(iterator)
        assert stream.closed
        assert app.state.store.trail(request.trail_id)["status"] == "error"
        text = json.dumps(app.state.store.export(request.trail_id))
        assert "synthetic-transport-secret" not in text
        assert "upstream_stream_failed" in text


async def test_disconnect_before_capture_iterator_starts(settings):
    import time

    from starlette.requests import ClientDisconnect

    from sitrails.proxy import CapturedResponse

    app = create_app(settings)
    stream = Chunks([b"never sent"])
    async with app.router.lifespan_context(app):
        recorder = app.state.recorder
        request = recorder.adapter.request(uuid4(), BODY, "/v1/chat/completions", "test", None)
        app.state.store.begin(request, None)
        recorder.active = 1
        response = CapturedResponse(
            recorder, httpx.Response(200, stream=stream), request, time.monotonic(), {}
        )

        async def receive():
            return {"type": "http.disconnect"}

        async def send(message):
            raise OSError("Client connection closed")

        with pytest.raises(ClientDisconnect):
            await response({"type": "http", "asgi": {"spec_version": "2.4"}}, receive, send)
        assert stream.closed
        assert recorder.active == 0
        assert app.state.store.trail(request.trail_id)["status"] == "cancelled"
