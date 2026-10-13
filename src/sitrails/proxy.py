from __future__ import annotations

import asyncio
import logging
import sqlite3
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from functools import partial
from uuid import UUID, uuid4

import anyio
import httpx
from fastapi import HTTPException, Request
from pydantic import JsonValue, ValidationError
from starlette.requests import ClientDisconnect
from starlette.responses import Response, StreamingResponse
from starlette.types import Receive, Scope, Send

from sitrails.adapters import OpenAIAdapter, normalize_sse, usage_attributes
from sitrails.agent_glass import AgentGlass, SSEFrames
from sitrails.config import Settings
from sitrails.models import Event, Status
from sitrails.redaction import parse_json, sanitize
from sitrails.storage import Store

logger = logging.getLogger("sitrails")
PERSISTENCE_ERRORS = (OSError, sqlite3.Error, ValueError)


@dataclass
class CaptureState:
    finalized: bool = False


class CapturedResponse(StreamingResponse):
    def __init__(
        self,
        recorder: Recorder,
        upstream: httpx.Response,
        event: Event,
        started: float,
        headers: dict[str, str],
    ) -> None:
        self.recorder = recorder
        self.upstream = upstream
        self.event = event
        self.started = started
        self.capture_state = CaptureState()
        super().__init__(
            recorder.forward(upstream, event, started, self.capture_state),
            status_code=upstream.status_code,
            headers=headers,
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            if not self.capture_state.finalized:
                # Header-send failure can prevent the capture iterator from starting.
                self.capture_state.finalized = True
                self.recorder.active -= 1
                with anyio.CancelScope(shield=True):
                    try:
                        await self.upstream.aclose()
                    except httpx.HTTPError:
                        logger.warning("Upstream response could not be closed cleanly")
                    finally:
                        await self.recorder.finish(
                            self.event,
                            None,
                            {"capture": "incomplete"},
                            "cancelled",
                            self.started,
                        )


class Recorder:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        client: httpx.AsyncClient,
        agent_glass: AgentGlass,
    ):
        self.settings = settings
        self.store = store
        self.client = client
        self.agent_glass = agent_glass
        self.adapter = OpenAIAdapter(settings.upstream)
        self.active = 0
        self.degraded = False
        self.configuration_transition = False

    async def finish(
        self,
        event: Event,
        payload: JsonValue,
        attributes: dict[str, JsonValue],
        status: Status,
        started: float,
    ) -> None:
        metadata, tokens = usage_attributes(payload)
        events, relations = self.adapter.response(
            event,
            payload,
            {**attributes, **metadata},
            status,
            (time.monotonic() - started) * 1000,
        )
        with anyio.CancelScope(shield=True):
            try:
                await anyio.to_thread.run_sync(
                    partial(self.store.finish, events, relations, status, tokens)
                )
            except PERSISTENCE_ERRORS as exc:
                self.degraded = True
                logger.error(
                    "Terminal recording failed (%s); capture is degraded", type(exc).__name__
                )
            finally:
                self.agent_glass.complete(
                    event.event_id,
                    status,
                    payload,
                    bool(event.attributes.get("stream", False)),
                )

    async def send(self, request: Request, outbound: httpx.Request) -> httpx.Response:
        async def disconnected() -> None:
            while True:
                if (await request.receive())["type"] == "http.disconnect":
                    return

        sending = asyncio.create_task(self.client.send(outbound, stream=True))
        watching = asyncio.create_task(disconnected())
        try:
            done, _ = await asyncio.wait({sending, watching}, return_when=asyncio.FIRST_COMPLETED)
            if sending in done:
                return await sending
            raise ClientDisconnect()
        finally:
            watching.cancel()
            if not sending.done():
                sending.cancel()
            await asyncio.gather(watching, sending, return_exceptions=True)

    async def proxy(self, request: Request) -> Response:
        if self.configuration_transition:
            raise HTTPException(503, "Capture settings are changing; retry this request")
        if self.degraded:
            raise HTTPException(503, "Recording is degraded; restart after fixing storage")
        if self.active >= self.settings.max_concurrent:
            raise HTTPException(429, "Proxy concurrency limit reached")
        self.active += 1
        started = time.monotonic()
        event: Event | None = None
        upstream: httpx.Response | None = None
        handed_off = False
        try:
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > self.settings.max_body_bytes:
                    raise HTTPException(413, "Request body exceeds configured limit")
            try:
                parsed = parse_json(body.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError("Request body must be a JSON object")
                trail_id = UUID(request.headers.get("x-sitrails-trail-id", str(uuid4())))
                agent = request.headers.get("x-sitrails-agent", "Unidentified client")
                if len(agent) > 200:
                    raise ValueError("Agent name is limited to 200 characters")
                event = self.adapter.request(
                    trail_id, parsed, request.url.path, agent, request.headers.get("traceparent")
                )
                if self.settings.capture_content:
                    sanitize(parsed)
            except (ValueError, UnicodeError, RecursionError, ValidationError) as exc:
                logger.warning("Rejected malformed model request (%s)", type(exc).__name__)
                raise HTTPException(
                    400, "Invalid JSON, model, stream flag, Trail ID or trace context"
                ) from None
            payload: JsonValue = parsed if self.settings.capture_content else None
            if not self.settings.capture_content:
                event = event.model_copy(
                    update={"attributes": {**event.attributes, "capture": "metadata_only"}}
                )
            try:
                await anyio.to_thread.run_sync(partial(self.store.begin, event, payload))
            except PERSISTENCE_ERRORS as exc:
                self.degraded = True
                logger.error("Request recording failed (%s)", type(exc).__name__)
                event = None
                raise HTTPException(503, "Unable to persist request; not forwarded") from None
            agent_header = request.headers.get("x-sitrails-agent")
            trail_header = request.headers.get("x-sitrails-trail-id")
            group_key = (
                f"agent:{agent_header}"
                if agent_header
                else f"trail:{trail_id}"
                if trail_header
                else None
            )
            self.agent_glass.start(event, parsed, group_key)
            headers = {"content-type": "application/json", "accept-encoding": "identity"}
            for name in (
                "authorization",
                "api-key",
                "x-api-key",
                "openai-organization",
                "openai-project",
                "traceparent",
                "accept",
            ):
                if name in request.headers:
                    headers[name] = request.headers[name]
            outbound = self.client.build_request(
                "POST",
                self.settings.endpoint(request.url.path),
                content=bytes(body),
                headers=headers,
            )
            try:
                upstream = await self.send(request, outbound)
            except httpx.TimeoutException:
                await self.finish(event, None, {"error": "upstream_timeout"}, "error", started)
                event = None
                raise HTTPException(504, "Upstream timed out") from None
            except httpx.HTTPError:
                await self.finish(event, None, {"error": "upstream_unavailable"}, "error", started)
                event = None
                raise HTTPException(502, "Unable to reach upstream") from None
            except (ClientDisconnect, asyncio.CancelledError) as exc:
                await self.finish(event, None, {"capture": "incomplete"}, "cancelled", started)
                event = None
                if isinstance(exc, ClientDisconnect):
                    return Response(status_code=499)
                raise
            response_headers = {
                "x-sitrails-trail-id": str(event.trail_id),
                "cache-control": "no-store",
            }
            for name in ("content-type", "retry-after", "x-request-id"):
                if name in upstream.headers:
                    response_headers[name] = upstream.headers[name]
            if "text/event-stream" in upstream.headers.get("content-type", ""):
                response_headers["x-accel-buffering"] = "no"
            handed_off = True
            return CapturedResponse(self, upstream, event, started, response_headers)
        finally:
            if not handed_off:
                self.active -= 1
                if upstream is not None:
                    with anyio.CancelScope(shield=True):
                        await upstream.aclose()

    async def forward(
        self,
        upstream: httpx.Response,
        event: Event,
        started: float,
        capture_state: CaptureState | None = None,
    ) -> AsyncIterator[bytes]:
        capture = bytearray()
        oversized = False
        finished = False
        status: Status = "ok" if upstream.status_code < 400 else "error"
        attributes: dict[str, JsonValue] = {"http_status": upstream.status_code}
        is_sse = "text/event-stream" in upstream.headers.get("content-type", "")
        first = True
        token_probe = bytearray()
        glass_frames = SSEFrames(self.settings.max_body_bytes) if is_sse else None
        payload: JsonValue = None
        try:
            async for chunk in upstream.aiter_bytes():
                if glass_frames is not None:
                    for glass_frame in glass_frames.feed(chunk):
                        self.agent_glass.delta(event.event_id, glass_frame)
                if first and chunk:
                    first = False
                    attributes["time_to_first_chunk_ms"] = (time.monotonic() - started) * 1000
                if is_sse and "time_to_first_token_ms" not in attributes:
                    if len(token_probe) + len(chunk) <= self.settings.max_body_bytes:
                        token_probe.extend(chunk)
                        frames = bytes(token_probe).replace(b"\r\n", b"\n").split(b"\n\n")
                        token_probe = bytearray(frames.pop())
                        for frame in frames:
                            data = b"\n".join(
                                line[5:].lstrip(b" ")
                                for line in frame.split(b"\n")
                                if line.startswith(b"data:")
                            )
                            try:
                                piece = parse_json(data) if data else None
                            except (ValueError, UnicodeError, RecursionError):
                                continue
                            if isinstance(piece, dict) and isinstance(piece.get("choices"), list):
                                choices = piece["choices"]
                                assert isinstance(choices, list)
                                for choice in choices:
                                    if isinstance(choice, dict):
                                        delta = choice.get("delta")
                                        if choice.get("text") or (
                                            isinstance(delta, dict)
                                            and (
                                                delta.get("content")
                                                or delta.get("tool_calls")
                                                or delta.get("function_call")
                                            )
                                        ):
                                            attributes["time_to_first_token_ms"] = (
                                                time.monotonic() - started
                                            ) * 1000
                                            token_probe.clear()
                                            break
                    else:
                        token_probe.clear()
                if self.settings.capture_content and not oversized:
                    if len(capture) + len(chunk) > self.settings.max_body_bytes:
                        capture.clear()
                        oversized = True
                    else:
                        capture.extend(chunk)
                yield chunk
            finished = True
            if not self.settings.capture_content:
                attributes["capture"] = "metadata_only"
            elif oversized:
                attributes["capture"] = "oversized"
            elif is_sse:
                normalized = normalize_sse(bytes(capture))
                payload = normalized.payload
                if normalized.omission:
                    attributes["capture"] = normalized.omission
                if normalized.failed:
                    status = "error"
            else:
                try:
                    payload = parse_json(bytes(capture))
                except (ValueError, UnicodeError, RecursionError):
                    attributes["capture"] = "invalid_json"
                    logger.warning("Upstream returned a non-JSON body; body capture omitted")
        except httpx.HTTPError:
            status = "error"
            attributes["error"] = "upstream_stream_failed"
            logger.warning("Upstream stream failed; closing downstream response")
            raise
        finally:
            if not finished:
                if status != "error":
                    status = "cancelled"
                attributes["capture"] = "incomplete"
                payload = None
            self.active -= 1
            if capture_state is not None:
                capture_state.finalized = True
            with anyio.CancelScope(shield=True):
                try:
                    await upstream.aclose()
                except httpx.HTTPError:
                    attributes["close_error"] = "upstream_close_failed"
                    logger.warning("Upstream response could not be closed cleanly")
                finally:
                    await self.finish(event, payload, attributes, status, started)
