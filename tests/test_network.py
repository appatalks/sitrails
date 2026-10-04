from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import replace
from uuid import UUID

import httpx
import pytest
from conftest import sse
from fastapi import FastAPI
from network import eventually, serve
from starlette.responses import StreamingResponse

from sitrails.app import create_app


def test_real_http_streaming_latency_and_cancellation(settings):
    closed = threading.Event()
    upstream = FastAPI()

    @upstream.post("/v1/chat/completions")
    async def chat():
        async def chunks():
            try:
                yield sse(
                    {
                        "model": "fixture",
                        "choices": [{"index": 0, "delta": {"content": "First token"}}],
                    }
                )
                await asyncio.sleep(1)
                yield b"data: [DONE]\n\n"
            finally:
                closed.set()

        return StreamingResponse(chunks(), media_type="text/event-stream")

    with serve(lambda port: upstream) as (_, upstream_base):
        with serve(
            lambda port: create_app(
                replace(
                    settings,
                    port=port,
                    upstream=upstream_base + "/v1",
                )
            )
        ) as (app, base):
            started = time.monotonic()
            with httpx.Client(timeout=5, trust_env=False) as client:
                with client.stream(
                    "POST",
                    base + "/v1/chat/completions",
                    json={
                        "model": "fixture",
                        "messages": [],
                        "stream": True,
                    },
                ) as response:
                    trail = UUID(response.headers["x-sitrails-trail-id"])
                    first = next(response.iter_lines())
                    assert "First token" in first
                    assert time.monotonic() - started < 0.8
                eventually(lambda: closed.is_set())
                eventually(lambda: app.state.store.trail(trail)["status"] == "cancelled")
                assert app.state.store.events(trail)["items"][1]["payload_ref"] is None


def test_disconnect_before_upstream_headers(settings):
    cancelled = threading.Event()

    async def upstream(request):
        try:
            await asyncio.sleep(10)
            return httpx.Response(200, json={})
        finally:
            cancelled.set()

    with serve(
        lambda port: create_app(
            replace(settings, port=port),
            httpx.MockTransport(upstream),
        )
    ) as (app, base):
        with httpx.Client(timeout=0.2, trust_env=False) as client:
            with pytest.raises(httpx.ReadTimeout):
                client.post(base + "/v1/chat/completions", json={"model": "fixture"})
        eventually(lambda: cancelled.is_set())
        eventually(lambda: app.state.store.trails()["items"][0]["status"] == "cancelled")
        assert app.state.recorder.active == 0


def test_real_concurrency_limit(settings):
    async def upstream(request):
        await asyncio.sleep(0.3)
        return httpx.Response(200, json={"choices": []})

    with serve(
        lambda port: create_app(
            replace(settings, port=port, max_concurrent=1),
            httpx.MockTransport(upstream),
        )
    ) as (app, base):
        first = []

        def send():
            with httpx.Client(trust_env=False) as client:
                first.append(client.post(base + "/v1/chat/completions", json={"model": "fixture"}))

        thread = threading.Thread(target=send)
        thread.start()
        try:
            eventually(lambda: app.state.recorder.active == 1)
            with httpx.Client(trust_env=False) as client:
                assert (
                    client.post(
                        base + "/v1/chat/completions", json={"model": "fixture"}
                    ).status_code
                    == 429
                )
        finally:
            thread.join(5)
        assert first[0].status_code == 200
