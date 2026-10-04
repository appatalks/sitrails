from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID, uuid4

from pydantic import JsonValue

from sitrails.models import Actor, Event, Evidence, Relationship, Source, Status
from sitrails.redaction import parse_json

TRACE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")


class CaptureAdapter(Protocol):
    def request(
        self,
        trail_id: UUID,
        body: dict[str, JsonValue],
        path: str,
        agent: str,
        traceparent: str | None,
    ) -> Event: ...

    def response(
        self,
        request: Event,
        payload: JsonValue,
        attributes: dict[str, JsonValue],
        status: Status,
        duration_ms: float,
    ) -> tuple[list[tuple[Event, JsonValue]], list[Relationship]]: ...


@dataclass(frozen=True)
class StreamCapture:
    payload: JsonValue = None
    omission: str | None = None
    failed: bool = False


def normalize_sse(raw: bytes) -> StreamCapture:
    try:
        text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        chunks: list[dict[str, JsonValue]] = []
        done = False
        failed = False
        for frame in text.split("\n\n"):
            data = "\n".join(
                line[5:].lstrip(" ") for line in frame.split("\n") if line.startswith("data:")
            )
            if not data:
                continue
            if data.strip() == "[DONE]":
                done = True
                continue
            item = parse_json(data)
            if not isinstance(item, dict):
                raise ValueError("SSE data must be an object")
            failed |= "error" in item
            chunks.append(item)
        if not done and not failed:
            return StreamCapture(omission="incomplete", failed=True)
        if not chunks:
            return StreamCapture(omission="invalid_json", failed=True)
        output: dict[str, JsonValue] = {}
        choices: dict[int, dict[str, JsonValue]] = {}
        tools: dict[tuple[int, int], dict[str, JsonValue]] = {}
        for chunk in chunks:
            if "choices" not in chunk and "error" not in chunk:
                raise ValueError("Unknown SSE schema")
            for key in ("id", "model", "created", "object", "usage", "error"):
                if key in chunk:
                    output[key] = chunk[key]
            entries = chunk.get("choices", [])
            if not isinstance(entries, list):
                raise ValueError("Invalid choices")
            for entry in entries:
                if not isinstance(entry, dict) or not isinstance(entry.get("index"), int):
                    raise ValueError("Invalid choice")
                index = entry["index"]
                assert isinstance(index, int)
                choice = choices.setdefault(index, {"index": index})
                if entry.get("finish_reason") is not None:
                    choice["finish_reason"] = entry["finish_reason"]
                if isinstance(entry.get("text"), str):
                    choice["text"] = str(choice.get("text", "")) + str(entry["text"])
                delta = entry.get("delta", {})
                if not isinstance(delta, dict):
                    raise ValueError("Invalid delta")
                message = choice.setdefault("message", {})
                assert isinstance(message, dict)
                for key, value in delta.items():
                    if key == "tool_calls":
                        if not isinstance(value, list):
                            raise ValueError("Invalid tool deltas")
                        for tool in value:
                            if not isinstance(tool, dict) or not isinstance(tool.get("index"), int):
                                raise ValueError("Invalid tool index")
                            tool_index = tool["index"]
                            assert isinstance(tool_index, int)
                            merged = tools.setdefault((index, tool_index), {"function": {}})
                            for name in ("id", "type"):
                                if name in tool:
                                    merged[name] = tool[name]
                            function = tool.get("function", {})
                            target = merged["function"]
                            if not isinstance(function, dict) or not isinstance(target, dict):
                                raise ValueError("Invalid function")
                            for name in ("name", "arguments"):
                                if name in function:
                                    if not isinstance(function[name], str):
                                        raise ValueError("Invalid function fragment")
                                    target[name] = str(target.get(name, "")) + str(function[name])
                    elif key == "function_call":
                        if not isinstance(value, dict):
                            raise ValueError("Invalid legacy function call")
                        target = message.setdefault(key, {})
                        assert isinstance(target, dict)
                        for name, part in value.items():
                            if not isinstance(part, str):
                                raise ValueError("Invalid function fragment")
                            target[name] = str(target.get(name, "")) + part
                    elif isinstance(value, str) and key != "role":
                        message[key] = str(message.get(key, "")) + value
                    elif value is not None:
                        message[key] = value
        for index, choice in choices.items():
            message = choice.get("message")
            if isinstance(message, dict):
                calls: list[JsonValue] = [
                    tool for (ci, _), tool in sorted(tools.items()) if ci == index
                ]
                if calls:
                    message["tool_calls"] = calls
        output["choices"] = [choices[index] for index in sorted(choices)]
        return StreamCapture(payload=output, failed=failed)
    except (ValueError, UnicodeError, RecursionError):
        return StreamCapture(omission="invalid_json", failed=True)


class OpenAIAdapter:
    def __init__(self, upstream: str):
        self.source = Source(type="openai_proxy", name="OpenAI-compatible proxy", instance=upstream)

    def request(
        self,
        trail_id: UUID,
        body: dict[str, JsonValue],
        path: str,
        agent: str,
        traceparent: str | None,
    ) -> Event:
        model = body.get("model")
        if not isinstance(model, str) or not model or len(model) > 200:
            raise ValueError("model must be a nonempty string of at most 200 characters")
        if not isinstance(body.get("stream", False), bool):
            raise ValueError("stream must be a boolean")
        context: dict[str, str | None] = {}
        if traceparent:
            match = TRACE.fullmatch(traceparent)
            if match is None or int(match[1], 16) == 0 or int(match[2], 16) == 0:
                raise ValueError("Invalid version-00 traceparent")
            context = {
                "trace_id": match[1],
                "parent_span_id": match[2],
                "span_id": uuid4().hex[:16],
            }
        return Event(
            trail_id=trail_id,
            source=self.source,
            actor=Actor(type="model", name=model),
            kind="model.request",
            subject=f"Request to {model}",
            status="active",
            attributes={
                "model": model,
                "agent": agent,
                "path": path,
                "stream": body.get("stream", False),
                "service_tier": body.get("service_tier", "default"),
            },
            trace_id=context.get("trace_id"),
            span_id=context.get("span_id"),
            parent_span_id=context.get("parent_span_id"),
        )

    def response(
        self,
        request: Event,
        payload: JsonValue,
        attributes: dict[str, JsonValue],
        status: Status,
        duration_ms: float,
    ) -> tuple[list[tuple[Event, JsonValue]], list[Relationship]]:
        response = Event(
            trail_id=request.trail_id,
            source=self.source,
            actor=request.actor,
            kind="model.response" if status == "ok" else f"model.{status}",
            subject={
                "ok": "Model response",
                "error": "Model request failed",
                "cancelled": "Client disconnected",
                "active": "Model active",
            }[status],
            attributes={**request.attributes, **attributes},
            status=status,
            duration_ms=duration_ms,
            trace_id=request.trace_id,
            span_id=request.span_id,
            parent_span_id=request.parent_span_id,
        )
        events: list[tuple[Event, JsonValue]] = [(response, payload)]
        relations = [
            Relationship(
                source_event_id=response.event_id,
                target_event_id=request.event_id,
                kind="caused_by",
            )
        ]
        if not isinstance(payload, dict):
            return events, relations
        choices = payload.get("choices", [])
        if not isinstance(choices, list):
            return events, relations
        for choice in choices:
            if not isinstance(choice, dict) or not isinstance(choice.get("message"), dict):
                continue
            message = choice["message"]
            assert isinstance(message, dict)
            calls = message.get("tool_calls", [])
            if "function_call" in message:
                calls = [{"function": message["function_call"], "type": "function"}]
            if not isinstance(calls, list):
                continue
            for call in calls:
                if not isinstance(call, dict):
                    continue
                function = call.get("function")
                name = function.get("name") if isinstance(function, dict) else None
                if not isinstance(name, str):
                    continue
                event = Event(
                    trail_id=request.trail_id,
                    source=self.source,
                    actor=Actor(type="model", name=request.actor.name),
                    kind="tool.declared",
                    subject=f"Declared tool call: {name[:200]}",
                    evidence=Evidence(type="observed"),
                    attributes={
                        "tool": name[:200],
                        "model": request.attributes["model"],
                        "agent": request.attributes["agent"],
                        "executed": False,
                    },
                )
                events.append((event, call))
                relations.append(
                    Relationship(
                        source_event_id=event.event_id,
                        target_event_id=response.event_id,
                        kind="references",
                    )
                )
        return events, relations


def usage_attributes(payload: JsonValue) -> tuple[dict[str, JsonValue], int | None]:
    if not isinstance(payload, dict):
        return {}, None
    result: dict[str, JsonValue] = {}
    if isinstance(payload.get("model"), str):
        result["response_model"] = payload["model"]
        result["response_model_evidence"] = "reported"
    if isinstance(payload.get("id"), str):
        result["response_id"] = payload["id"]
    usage = payload.get("usage")
    tokens = None
    if isinstance(usage, dict):
        result["usage"] = usage
        result["usage_evidence"] = "reported"
        total = usage.get("total_tokens")
        if isinstance(total, int) and not isinstance(total, bool) and 0 <= total <= 10**12:
            tokens = total
    return result, tokens
