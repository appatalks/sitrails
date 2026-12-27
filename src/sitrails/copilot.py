from __future__ import annotations

import math
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, JsonValue, PrivateAttr

from sitrails.capture import (
    CaptureFormatError as SessionFormatError,
)
from sitrails.capture import (
    bounded_payload,
    identified,
    object_value,
    relation,
    string_value,
    timestamp,
)
from sitrails.models import Actor, Event, Evidence, Relationship, Source, Status, TrailImport
from sitrails.redaction import parse_json

try:
    MAX_SESSION_BYTES = int(os.getenv("SITRAILS_MAX_SESSION_BYTES", str(256 * 1024 * 1024)))
except ValueError:
    raise ValueError("SITRAILS_MAX_SESSION_BYTES must be a positive integer") from None
if MAX_SESSION_BYTES < 1:
    raise ValueError("SITRAILS_MAX_SESSION_BYTES must be a positive integer")
try:
    MAX_SESSION_AGE_DAYS = int(os.getenv("SITRAILS_MAX_SESSION_AGE_DAYS", "5"))
except ValueError:
    raise ValueError("SITRAILS_MAX_SESSION_AGE_DAYS must be a positive integer") from None
if MAX_SESSION_AGE_DAYS < 1:
    raise ValueError("SITRAILS_MAX_SESSION_AGE_DAYS must be a positive integer")
MAX_SESSION_AGE_SECONDS = MAX_SESSION_AGE_DAYS * 24 * 60 * 60
MAX_EVENTS = 10000
MAX_FILES = 1000
AGENT = "VS Code / Copilot"


def session_size_error() -> SessionFormatError:
    limit = (
        f"{MAX_SESSION_BYTES // (1024 * 1024)} MiB"
        if MAX_SESSION_BYTES % (1024 * 1024) == 0
        else f"{MAX_SESSION_BYTES} bytes"
    )
    return SessionFormatError(f"Session file exceeds the {limit} read limit")


def read_session(path: Path) -> bytes:
    if path.is_symlink():
        raise SessionFormatError("Symlinked session files are not collected")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise SessionFormatError("Session source must be a regular file")
        if info.st_size > MAX_SESSION_BYTES:
            raise session_size_error()
        raw = handle.read(MAX_SESSION_BYTES + 1)
    if len(raw) > MAX_SESSION_BYTES:
        raise session_size_error()
    if not raw:
        raise SessionFormatError("Session file is empty or being rewritten")
    return raw


def log_entries(raw: bytes) -> tuple[list[dict[str, JsonValue]], bool]:
    lines = raw.splitlines()
    partial = not raw.endswith(b"\n")
    if partial:
        lines.pop()
    if len(lines) > 100000:
        raise SessionFormatError("Session log exceeds the operation limit")
    entries: list[dict[str, JsonValue]] = []
    try:
        for line in lines:
            if line.strip():
                entries.append(object_value(parse_json(line)))
    except (ValueError, UnicodeError, RecursionError):
        raise SessionFormatError("Malformed complete JSONL record") from None
    if not entries:
        raise SessionFormatError("No complete session records yet")
    return entries, partial


def member(value: JsonValue, key: JsonValue) -> JsonValue:
    if isinstance(value, dict) and isinstance(key, str) and key in value:
        return value[key]
    if isinstance(value, list) and type(key) is int and 0 <= key < len(value):
        return value[key]
    raise SessionFormatError("Mutation path does not match the session document")


def reconstruct(entries: list[dict[str, JsonValue]]) -> dict[str, JsonValue]:
    state: dict[str, JsonValue] | None = None
    for entry in entries:
        kind = entry.get("kind")
        if type(kind) is not int or kind not in {0, 1, 2, 3}:
            raise SessionFormatError("Unsupported VS Code mutation operation")
        if kind == 0:
            state = object_value(entry.get("v"))
            continue
        if state is None:
            raise SessionFormatError("Mutation log is missing its initial document")
        path = entry.get("k")
        if not isinstance(path, list) or not path or len(path) > 64:
            raise SessionFormatError("Invalid mutation path")
        parent: JsonValue = state
        for key in path[:-1]:
            parent = member(parent, key)
        key = path[-1]
        if isinstance(parent, dict) and isinstance(key, str):
            existing = parent.get(key)
        elif isinstance(parent, list) and type(key) is int and 0 <= key < len(parent):
            existing = parent[key]
        else:
            raise SessionFormatError("Invalid mutation destination")
        if kind == 2:
            if existing is None:
                existing = []
            if not isinstance(existing, list):
                raise SessionFormatError("Array mutation targets a non-array")
            index = entry.get("i")
            if index is not None:
                if type(index) is not int or not 0 <= index <= len(existing):
                    raise SessionFormatError("Invalid array truncation index")
                del existing[index:]
            additions = entry.get("v", [])
            if not isinstance(additions, list):
                raise SessionFormatError("Invalid array additions")
            existing.extend(additions)
            replacement: JsonValue = existing
        else:
            if kind == 1 and "v" not in entry:
                raise SessionFormatError("Property mutation has no value")
            replacement = entry.get("v")
        if isinstance(parent, dict):
            assert isinstance(key, str)
            if kind == 3:
                parent.pop(key, None)
            else:
                parent[key] = replacement
        else:
            assert isinstance(parent, list) and type(key) is int
            parent[key] = replacement
    if state is None:
        raise SessionFormatError("Missing session document")
    return state


def sdk_usage(values: dict[str, JsonValue]) -> dict[str, JsonValue]:
    usage: dict[str, JsonValue] = {}
    for source_key, target_key in (
        ("inputTokens", "input_tokens"),
        ("outputTokens", "output_tokens"),
        ("cacheReadTokens", "cached_input_tokens"),
        ("cacheWriteTokens", "unclassified_cache_write_tokens"),
        ("reasoningTokens", "reasoning_tokens"),
    ):
        count = values.get(source_key)
        if count is not None:
            if type(count) is not int or not 0 <= count <= 10**12:
                raise SessionFormatError("Invalid reported SDK token counter")
            usage[target_key] = count
    return usage


class SDKProgress(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(max_length=200)
    created: datetime
    latest: datetime
    model: str = Field(max_length=200)
    turns: set[str] = Field(default_factory=set, max_length=128)
    request_count: int = Field(default=0, ge=0)
    failed: bool = False
    current_request: str | None = Field(default=None, max_length=200)
    _links: dict[str, UUID | None] = PrivateAttr(default_factory=dict)

    @classmethod
    def start(cls, record: dict[str, JsonValue]) -> SDKProgress:
        if record.get("type") != "session.start":
            raise SessionFormatError("SDK log must start with session.start")
        data = object_value(record.get("data"))
        if type(data.get("version")) is not int or data["version"] != 1:
            raise SessionFormatError("Supported Copilot SDK session version is 1")
        created = timestamp(record.get("timestamp"))
        return cls(
            session_id=string_value(data.get("sessionId")),
            created=created,
            latest=created,
            model=string_value(data.get("selectedModel", "Not reported")),
        )


class CopilotAdapter:
    def __init__(
        self,
        directory: Path,
        capture_content: bool,
        max_body_bytes: int,
        capture_reasoning: bool = False,
    ):
        self.directory = directory
        self.capture_content = capture_content
        self.max_body_bytes = max_body_bytes
        self.capture_reasoning = capture_reasoning

    def source(self, format_name: str) -> Source:
        return Source(
            type="copilot_session",
            name=f"Copilot {format_name} session",
            instance=str(self.directory),
        )

    def event(
        self,
        trail_id: UUID,
        source: Source,
        kind: str,
        subject: str,
        at: datetime,
        actor: Actor,
        attributes: dict[str, JsonValue],
        payload: JsonValue,
        key: str,
        status: Status = "ok",
        revision: bool = True,
        preserve_reasoning: bool = False,
    ) -> tuple[Event, JsonValue]:
        event = Event(
            trail_id=trail_id,
            source=source,
            kind=kind,
            subject=subject,
            timestamp=at,
            actor=actor,
            evidence=Evidence(type="reported"),
            status=status,
            attributes={"agent": AGENT, "timestamp_source": "session_log", **attributes},
        )
        event, payload = bounded_payload(
            event,
            payload,
            self.capture_content,
            self.max_body_bytes,
            preserve_reasoning=preserve_reasoning,
        )
        event = (
            identified(event, payload, key, preserve_reasoning=preserve_reasoning)
            if revision
            else event.model_copy(
                update={"event_id": uuid5(trail_id, key)},
            )
        )
        return event, payload

    def native(self, document: dict[str, JsonValue]) -> TrailImport:
        if type(document.get("version")) is not int or document["version"] not in {2, 3}:
            raise SessionFormatError("Supported VS Code session versions are 2 and 3")
        session_id = string_value(document.get("sessionId"))
        trail = uuid5(NAMESPACE_URL, f"sitrails:copilot:native:{self.directory}:{session_id}")
        created = timestamp(document.get("creationDate"))
        requests = document.get("requests")
        if not isinstance(requests, list) or len(requests) > 2000:
            raise SessionFormatError("Missing requests or more than 2000 session turns")
        source = self.source("VS Code")
        events: list[tuple[Event, JsonValue]] = []
        edges: list[Relationship] = []
        total_tokens = 0
        has_usage = False
        pending = False
        failed = False
        cancelled = False
        latest = created
        model = "Not reported"
        previous: Event | None = None
        seen_requests: set[str] = set()
        omitted: dict[str, int] = {}
        for value in requests:
            request = object_value(value)
            request_id = string_value(request.get("requestId"))
            if request_id in seen_requests:
                raise SessionFormatError("Duplicate request ID in a session")
            seen_requests.add(request_id)
            at = timestamp(request.get("timestamp"))
            model = string_value(request.get("modelId") or "Not reported")
            attributes: dict[str, JsonValue] = {
                "model": model,
                "model_evidence": "reported",
                "request_id": request_id,
            }
            message = object_value(request.get("message"))
            if not isinstance(message.get("text"), str):
                raise SessionFormatError("Request text is missing")
            user, payload = self.event(
                trail,
                source,
                "user.message",
                "User request",
                at,
                Actor(type="human", name="User"),
                attributes,
                {"content": message["text"]},
                f"request:{request_id}",
            )
            events.append((user, payload))
            if previous:
                edges.append(relation(user, previous, "followed_by"))
            state = object_value(request.get("modelState", {}))
            state_value = state.get("value", 2 if request.get("isCanceled") is True else 0)
            if type(state_value) is not int or state_value not in {0, 1, 2, 3, 4}:
                raise SessionFormatError("Unsupported response state")
            in_progress = state_value in {0, 4}
            latest = max(latest, at)
            if in_progress:
                pending = True
                status: Status = "active"
                finished = at
            else:
                status = (
                    "ok" if state_value == 1 else ("cancelled" if state_value == 2 else "error")
                )
                failed |= status == "error"
                cancelled |= status == "cancelled"
                response_time = state.get(
                    "completedAt",
                    request.get("responseTimestamp", request["timestamp"]),
                )
                finished = timestamp(response_time)
            latest = max(latest, finished)
            parts = request.get("response", [])
            if not isinstance(parts, list):
                raise SessionFormatError("Invalid response parts")
            texts: list[JsonValue] = []
            visible_reasoning: list[JsonValue] = []
            tools: list[dict[str, JsonValue]] = []
            filtered_reasoning = 0
            for part in parts:
                if not isinstance(part, dict):
                    raise SessionFormatError("Invalid response part")
                part_kind = part.get("kind")
                if part_kind == "thinking":
                    value = part.get("value")
                    if isinstance(value, str):
                        text = value
                    elif isinstance(value, list):
                        chunks = [item for item in value if isinstance(item, str)]
                        text = "".join(chunks) if len(chunks) == len(value) else ""
                    else:
                        text = ""
                    if self.capture_reasoning and text:
                        visible_reasoning.append(text)
                    else:
                        filtered_reasoning += 1
                elif part_kind == "toolInvocationSerialized":
                    if (
                        part.get("toolId") in (None, "")
                        and part.get("toolCallId") in (None, "")
                    ):
                        label = "toolInvocationSerialized.missing_identity"
                        omitted[label] = omitted.get(label, 0) + 1
                    else:
                        tools.append(part)
                elif part_kind is None and isinstance(part.get("value"), str):
                    texts.append(part["value"])
                elif part_kind == "markdownContent" and isinstance(part.get("content"), dict):
                    content = part["content"]
                    assert isinstance(content, dict)
                    if isinstance(content.get("value"), str):
                        texts.append(content["value"])
                else:
                    label = str(part_kind) if isinstance(part_kind, str) else "unknown"
                    omitted[label[:100]] = omitted.get(label[:100], 0) + 1
            usage: dict[str, JsonValue] = {}
            for raw_key, key in (
                ("promptTokens", "input_tokens"),
                ("completionTokens", "output_tokens"),
            ):
                count = request.get(raw_key)
                if type(count) is int and 0 <= count <= 10**12:
                    usage[key] = count
                    total_tokens += count
                    has_usage = True
            response_attrs = {
                **attributes,
                "usage": usage,
                "usage_evidence": "reported",
                "reasoning_parts_omitted": filtered_reasoning,
                "response_state": "in_progress" if in_progress else "complete",
            }
            if visible_reasoning:
                response_attrs["reasoning_visibility"] = "provider_reported_user_visible"
                response_attrs["reasoning_parts_captured"] = len(visible_reasoning)
            response_payload: dict[str, JsonValue] = {
                "content": texts,
                "error": request.get("result") if status == "error" else None,
            }
            if visible_reasoning:
                response_payload["visible_reasoning"] = visible_reasoning
            assistant, payload = self.event(
                trail,
                source,
                "assistant.message",
                "Copilot response",
                finished,
                Actor(type="agent", name=AGENT),
                response_attrs,
                response_payload,
                f"response:{request_id}",
                status,
                preserve_reasoning=bool(visible_reasoning),
            )
            events.append((assistant, payload))
            edges.append(relation(assistant, user))
            for i, tool in enumerate(tools):
                tool_name_missing = tool.get("toolId") in (None, "")
                tool_name = (
                    "Unidentified tool" if tool_name_missing else string_value(tool.get("toolId"))
                )
                tool_id = string_value(tool.get("toolCallId"))
                complete = tool.get("isComplete")
                if not isinstance(complete, bool):
                    raise SessionFormatError("Tool completion flag is missing")
                tool_status: Status = (
                    "error" if tool.get("resultError") else ("ok" if complete else "active")
                )
                tool_payload = {
                    key: tool[key]
                    for key in (
                        "toolSpecificData",
                        "resultDetails",
                        "resultError",
                        "invocationMessage",
                        "pastTenseMessage",
                    )
                    if key in tool
                }
                tool_event, payload = self.event(
                    trail,
                    source,
                    "tool.reported",
                    f"Reported tool: {tool_name}",
                    finished,
                    Actor(type="tool", name=tool_name),
                    {
                        **attributes,
                        **({"tool_name_evidence": "not_reported"} if tool_name_missing else {}),
                        "tool": tool_name,
                        "tool_call_id": tool_id,
                        "reported_complete": complete,
                        "execution_evidence": "session_report",
                        "timestamp_precision": "session_snapshot"
                        if in_progress
                        else "turn_completion",
                    },
                    tool_payload,
                    f"tool:{request_id}:{tool_id}:{i}",
                    tool_status,
                )
                events.append((tool_event, payload))
                edges.append(relation(tool_event, assistant))
            previous = assistant
        if omitted and events:
            notice, payload = self.event(
                trail,
                source,
                "capture.coverage",
                "Some response parts are not supported",
                latest,
                Actor(type="system", name="Sitrails"),
                {
                    "model": model,
                    "unsupported_parts_omitted": {key: value for key, value in omitted.items()},
                },
                None,
                "coverage",
            )
            events.append((notice, payload))
        overall: Status = (
            "active" if pending else "error" if failed else ("cancelled" if cancelled else "ok")
        )
        return TrailImport(
            trail,
            events,
            edges,
            overall,
            len(requests),
            model,
            created,
            latest,
            total_tokens if has_usage else None,
        )

    def sdk(
        self,
        records: list[dict[str, JsonValue]],
        progress: SDKProgress | None = None,
        lookup: Callable[[UUID, str], Event | None] | None = None,
        tool_lookup: Callable[[UUID, str], Event | None] | None = None,
    ) -> TrailImport:
        if progress is None:
            progress = SDKProgress.start(records[0])
        session_id = progress.session_id
        trail = uuid5(NAMESPACE_URL, f"sitrails:copilot:sdk:{self.directory}:{session_id}")
        created = progress.created
        model = progress.model
        source = self.source("SDK")
        events: list[tuple[Event, JsonValue]] = []
        edges: list[Relationship] = []
        originals: dict[str, Event] = {}
        tool_starts: dict[str, Event] = {}
        reasoning_tool_starts: dict[str, Event] = {}
        turns = progress.turns
        request_count = progress.request_count
        failed = progress.failed
        latest = progress.latest
        progress._links = {}
        supported = {
            "session.start",
            "session.resume",
            "session.shutdown",
            "session.idle",
            "session.error",
            "session.model_change",
            "user.message",
            "assistant.message",
            "assistant.turn_start",
            "assistant.turn_end",
            "tool.execution_start",
            "tool.execution_complete",
            "assistant.usage",
            "session.usage_checkpoint",
        }
        omitted: dict[str, int] = {}
        for record in records:
            original_id = string_value(record.get("id"))
            kind = string_value(record.get("type"), 100)
            if original_id in progress._links:
                raise SessionFormatError("Duplicate SDK event ID")
            progress._links[original_id] = None
            at = timestamp(record.get("timestamp"))
            latest = max(latest, at)
            values = object_value(record.get("data"))
            if kind not in supported:
                omitted[kind] = omitted.get(kind, 0) + 1
                continue
            model_value = values.get("model", values.get("newModel", model))
            model = string_value(model_value)
            attrs: dict[str, JsonValue] = {
                "model": model,
                "model_evidence": "reported",
                "original_event_id": original_id,
            }
            parent_id = record.get("parentId")
            parent_event = None
            if isinstance(parent_id, str):
                attrs["original_parent_id"] = string_value(parent_id)
                parent_event = originals.get(parent_id)
                if parent_event is None and lookup is not None:
                    parent_event = lookup(trail, parent_id)
                attrs["parent_evidence_available"] = parent_event is not None
            request_id = (
                parent_event.attributes.get("sdk_request_id") if parent_event else None
            )
            if kind == "user.message":
                progress.current_request = original_id
                request_id = original_id
            if not isinstance(request_id, str):
                request_id = progress.current_request
            if request_id:
                attrs["sdk_request_id"] = request_id
            payload: JsonValue = None
            preserve_reasoning = False
            reasoning_tool_call: str | None = None
            visible_reasoning: str | None = None
            status: Status = "ok"
            actor = Actor(type="agent", name=AGENT)
            subject = kind.replace(".", " ").capitalize()
            output_kind = kind
            api_call = values.get("apiCallId")
            if isinstance(api_call, str) and api_call:
                attrs["api_call_id"] = string_value(api_call, 4096)
            if kind in {"user.message", "assistant.message"}:
                content = values.get("content", "")
                if not isinstance(content, str):
                    raise SessionFormatError("Invalid SDK message content")
                payload = {"content": content}
                if kind == "user.message":
                    actor = Actor(type="human", name="User")
                    subject = "User request"
                    request_count += 1
                else:
                    subject = "Copilot response"
                    output_tokens = values.get("outputTokens")
                    if output_tokens is not None:
                        if type(output_tokens) is not int or not 0 <= output_tokens <= 10**12:
                            raise SessionFormatError("Invalid SDK output token counter")
                        attrs["usage"] = {"output_tokens": output_tokens}
                        attrs["usage_evidence"] = "reported"
                    requests = values.get("toolRequests", [])
                    if not isinstance(requests, list):
                        raise SessionFormatError("Invalid SDK tool requests")
                    assistant_payload: dict[str, JsonValue] = {
                        "content": content,
                        "tool_requests": [
                            {
                                key: tool[key]
                                for key in ("toolCallId", "name", "arguments", "type")
                                if key in tool
                            }
                            for tool in requests
                            if isinstance(tool, dict)
                        ],
                    }
                    if self.capture_reasoning:
                        raw_reasoning = values.get("reasoningText")
                        if isinstance(raw_reasoning, str):
                            visible_reasoning = raw_reasoning
                        elif isinstance(raw_reasoning, list):
                            chunks = [
                                part for part in raw_reasoning if isinstance(part, str)
                            ]
                            if len(chunks) == len(raw_reasoning):
                                visible_reasoning = "".join(chunks)
                    payload = assistant_payload
            elif kind.startswith("tool.execution_"):
                call = string_value(values.get("toolCallId"))
                if call not in tool_starts and call not in reasoning_tool_starts:
                    previous = tool_lookup(trail, call) if tool_lookup is not None else None
                    if previous is not None:
                        if previous.kind == "assistant.reasoning":
                            reasoning_tool_starts[call] = previous
                        else:
                            tool_starts[call] = previous
                if kind == "tool.execution_complete" and call in reasoning_tool_starts:
                    originals[original_id] = reasoning_tool_starts[call]
                    progress._links[original_id] = reasoning_tool_starts[call].event_id
                    continue
                start_event = tool_starts.get(call)
                tool_name = values.get(
                    "toolName", start_event.actor.name if start_event else "Unknown tool"
                )
                tool_name = string_value(tool_name)
                if tool_name == "think" and kind.endswith("start"):
                    actor = Actor(type="agent", name=AGENT)
                    subject = "Copilot visible reasoning"
                    output_kind = "assistant.reasoning"
                    status = "ok"
                    attrs.update(
                        tool=tool_name,
                        tool_call_id=call,
                        reasoning_parts_omitted=1,
                        execution_evidence="session_report",
                    )
                    arguments = values.get("arguments")
                    thought = arguments.get("thought") if isinstance(arguments, dict) else None
                    if self.capture_reasoning and isinstance(thought, str) and thought:
                        payload = {"visible_reasoning": [thought]}
                        attrs["reasoning_visibility"] = "provider_reported_user_visible"
                        attrs["reasoning_parts_captured"] = 1
                        del attrs["reasoning_parts_omitted"]
                        preserve_reasoning = True
                    reasoning_tool_call = call
                else:
                    actor = Actor(type="tool", name=tool_name)
                    attrs.update(
                        tool=tool_name,
                        tool_call_id=call,
                        execution_evidence="session_report",
                    )
                    action = "start" if kind.endswith("start") else "result"
                    subject = f"Reported tool {action}: {tool_name}"
                    output_kind = "tool.started" if kind.endswith("start") else "tool.completed"
                    if kind.endswith("start"):
                        status = "active"
                        payload = {"arguments": values.get("arguments")}
                    else:
                        success = values.get("success")
                        if not isinstance(success, bool):
                            raise SessionFormatError("SDK tool result is missing success")
                        status = "ok" if success else "error"
                        payload = {"result": values.get("result"), "error": values.get("error")}
            elif kind in {"assistant.turn_start", "assistant.turn_end"}:
                turn_id = string_value(values.get("turnId"))
                attrs["turn_id"] = turn_id
                if kind.endswith("start"):
                    turns.add(turn_id)
                    if len(turns) > 128:
                        raise SessionFormatError("SDK session exceeds 128 concurrent turns")
                    status = "active"
                else:
                    turns.discard(turn_id)
            elif kind == "assistant.usage":
                output_kind = "usage.reported"
                subject = "Reported model token usage"
                attrs["usage"] = sdk_usage(values)
                attrs["usage_evidence"] = "reported"
                attrs["is_byok"] = values.get("isByok") is True
                if isinstance(values.get("modelProvider"), str):
                    attrs["model_provider"] = string_value(values["modelProvider"])
            elif kind == "session.usage_checkpoint":
                output_kind = "usage.checkpoint"
                subject = "Copilot subscription usage checkpoint"
                for source_key, target_key in (
                    ("totalPremiumRequests", "premium_requests_total"),
                    ("totalNanoAiu", "nano_aiu_total"),
                ):
                    count = values.get(source_key)
                    if count is not None:
                        if (
                            not isinstance(count, (int, float))
                            or isinstance(count, bool)
                            or not math.isfinite(count)
                            or not 0 <= count <= 10**15
                        ):
                            raise SessionFormatError("Invalid subscription usage counter")
                        attrs[target_key] = count
                attrs["usage_scope"] = "cumulative_session_not_tokens_or_USD"
            elif kind in {"session.shutdown", "session.idle"}:
                turns.clear()
            elif kind == "session.error":
                status = "error"
                payload = {"message": values.get("message"), "error_type": values.get("errorType")}
            elif kind == "session.model_change":
                previous_model = values.get("previousModel")
                if previous_model is not None:
                    attrs["previous_model"] = string_value(previous_model)
            event, payload = self.event(
                trail,
                source,
                output_kind,
                subject,
                at,
                actor,
                attrs,
                payload,
                f"sdk:{original_id}",
                status,
                revision=False,
                preserve_reasoning=preserve_reasoning,
            )
            events.append((event, payload))
            model_metrics = values.get("modelMetrics")
            if kind == "session.shutdown" and model_metrics is not None:
                metrics = object_value(model_metrics)
                if len(metrics) > 200:
                    raise SessionFormatError("SDK usage snapshot exceeds 200 models")
                for model_name, raw_metrics in metrics.items():
                    model_label = string_value(model_name)
                    metric = object_value(raw_metrics)
                    counts = sdk_usage(object_value(metric.get("usage", {})))
                    requests = object_value(metric.get("requests", {}))
                    request_total = requests.get("count")
                    if request_total is not None and (
                        type(request_total) is not int or not 0 <= request_total <= 10**12
                    ):
                        raise SessionFormatError("Invalid cumulative SDK request counter")
                    snapshot_attrs: dict[str, JsonValue] = {
                        "model": model_label,
                        "model_evidence": "reported",
                        "original_event_id": original_id,
                        "usage": counts,
                        "usage_scope": "cumulative_session_model",
                        "usage_evidence": "reported",
                        "snapshot_source": "session.shutdown.modelMetrics",
                        "session_started_at": created.isoformat(),
                    }
                    if request_total is not None:
                        snapshot_attrs["requests_total"] = request_total
                    snapshot, _ = self.event(
                        trail,
                        source,
                        "usage.session",
                        "Copilot cumulative model usage",
                        at,
                        Actor(type="model", name=model_label),
                        snapshot_attrs,
                        None,
                        f"sdk:usage-session:{original_id}:{model_label}",
                        revision=False,
                    )
                    events.append((snapshot, None))
                    edges.append(relation(snapshot, event, "derived_from"))
            if visible_reasoning:
                reasoning_event, reasoning_payload = self.event(
                    trail,
                    source,
                    "assistant.reasoning",
                    "Copilot visible reasoning",
                    at,
                    Actor(type="agent", name=AGENT),
                    {
                        **attrs,
                        "reasoning_visibility": "provider_reported_user_visible",
                        "source_event_id": str(event.event_id),
                    },
                    {"visible_reasoning": [visible_reasoning]},
                    f"sdk:reasoning:{original_id}",
                    status,
                    revision=False,
                    preserve_reasoning=True,
                )
                events.append((reasoning_event, reasoning_payload))
                edges.append(relation(reasoning_event, event))
            if kind == "assistant.message" and isinstance(api_call, str) and api_call:
                receipt, _ = self.event(
                    trail,
                    source,
                    "usage.response",
                    "Recorded response identity",
                    at,
                    actor,
                    {**attrs, "response_event_id": str(event.event_id)},
                    None,
                    f"response-identity:{original_id}",
                    revision=False,
                )
                events.append((receipt, None))
                edges.append(relation(receipt, event))
            originals[original_id] = event
            progress._links[original_id] = event.event_id
            if parent_event is not None:
                edges.append(relation(event, parent_event, "followed_by"))
            if kind == "tool.execution_start":
                if reasoning_tool_call is not None:
                    reasoning_tool_starts[reasoning_tool_call] = event
                else:
                    tool_starts[str(attrs["tool_call_id"])] = event
            elif kind == "tool.execution_complete":
                started = tool_starts.get(str(attrs["tool_call_id"]))
                if started:
                    edges.append(relation(event, started))
            failed |= status == "error"
        if omitted:
            notice, payload = self.event(
                trail,
                source,
                "capture.coverage",
                "SDK capture excludes unsupported event types",
                latest,
                Actor(type="system", name="Sitrails"),
                {
                    "model": model,
                    "unsupported_events_omitted": {key: value for key, value in omitted.items()},
                },
                None,
                "coverage",
            )
            events.append((notice, payload))
        overall: Status = "active" if turns else "error" if failed else "ok"
        progress.model = model
        progress.latest = latest
        progress.request_count = request_count
        progress.failed = failed
        return TrailImport(trail, events, edges, overall, request_count, model, created, latest)

    def load(self, path: Path) -> tuple[TrailImport, bool]:
        raw = read_session(path)
        try:
            if path.suffix == ".json":
                return self.native(object_value(parse_json(raw))), False
            records, partial = log_entries(raw)
            if path.name == "events.jsonl":
                return self.sdk(records), partial
            return self.native(reconstruct(records)), partial
        except (ValueError, UnicodeError, RecursionError) as exc:
            if isinstance(exc, SessionFormatError):
                raise
            raise SessionFormatError("Invalid session schema or nesting") from None


@dataclass
class CollectorState:
    status: str = "starting"
    files: int = 0
    backlog_files: int = 0
    imported_events: int = 0
    partial_files: int = 0
    errors: list[str] = field(default_factory=list)
