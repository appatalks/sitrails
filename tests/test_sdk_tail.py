from __future__ import annotations

import gc
import json
import os
import sqlite3
import weakref
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from test_copilot import CANARY, record, sdk_records, write_log

from sitrails.agent_glass import AgentGlass
from sitrails.collector import CopilotCollector
from sitrails.copilot import MAX_SESSION_BYTES, CopilotAdapter
from sitrails.models import Actor, Event, Source, TrailImport
from sitrails.sdk_tail import MAX_BATCH_BYTES, checkpoint_key
from sitrails.storage import Store, canonical


@pytest.fixture
def sdk(tmp_path):
    directory = tmp_path / "sdk"
    directory.mkdir()
    write_log(directory / "events.jsonl", sdk_records())
    return directory


def collector(settings, sdk, *, content=True, glass=None):
    return CopilotCollector(
        sdk, Store(settings.home), content, settings.max_body_bytes,
        on_session_update=glass.sync_copilot if glass else None,
    )


def drain(recorder):
    for _ in range(200):
        recorder.scan()
        if not recorder.state.backlog_files:
            return
    pytest.fail("Bounded SDK batches did not finish")


def glass_batch(source_name, trail_id, *, stream="stream", content="synthetic", status="ok"):
    timestamp = datetime(2026, 1, 1, tzinfo=UTC)
    otel = source_name == "Copilot OpenTelemetry"
    event = Event(
        trail_id=trail_id,
        timestamp=timestamp,
        source=Source(type="test", name=source_name, instance=stream),
        actor=Actor(type="tool" if otel else "human", name="synthetic"),
        kind="tool.completed" if otel else "user.message",
        subject="synthetic",
        status=status,
        span_id="a" * 16 if otel else None,
        attributes={"stream_id": stream} if otel else {"sdk_request_id": "request"},
    )
    return TrailImport(
        trail_id=trail_id,
        events=[(event, {"content": f"{content} {CANARY}", "api_key": CANARY})],
        relationships=[],
        status="ok",
        request_count=1,
        model="synthetic",
        started_at=timestamp,
        last_activity=timestamp,
    )


@pytest.mark.parametrize("source", ["Copilot OpenTelemetry", "Copilot SDK session"])
@pytest.mark.parametrize("content", [True, False])
def test_glass_snapshot_signatures_follow_session_lifecycle(source, content):
    glass = AgentGlass(content, 100_000)
    batches = [
        glass_batch(source, uuid4(), stream=f"stream-{index}", content=f"synthetic-{index}")
        for index in range(300)
    ]
    for batch in batches:
        glass.sync_copilot(batch)
    signatures = [
        signature
        for session in glass.sessions.values()
        for signature in session.snapshot_signatures.values()
    ]
    assert len(glass.sessions) == 256
    assert len(signatures) == 256
    assert all(
        len(value) == 64 and set(value) <= set("0123456789abcdef") for value in signatures
    )
    assert CANARY not in repr(signatures)
    assert CANARY not in json.dumps(glass.snapshot())
    preview = json.dumps(glass.snapshot())
    if content:
        assert "[REDACTED]" in preview
    else:
        assert "synthetic-299" not in preview

    before = glass.cursor
    glass.sync_copilot(batches[-1])
    assert glass.cursor == before
    changed = glass_batch(source, batches[-1].trail_id, stream="stream-299", content="changed")
    glass.sync_copilot(changed)
    assert glass.cursor == before + (1 if content else 0)
    glass.sync_copilot(batches[0])
    assert glass.cursor > before
    assert len(glass.sessions) == 256
    assert sum(len(session.snapshot_signatures) for session in glass.sessions.values()) == 256
    assert len(glass.clear_completed()) == 256
    assert not glass.sessions
    previous_cursor = glass.cursor
    glass.sync_copilot(batches[-1])
    assert glass.cursor == previous_cursor + 1


def test_glass_snapshot_isolation_and_active_session_protection():
    glass = AgentGlass(True, 100_000)
    trail_id = uuid4()
    sdk = glass_batch("Copilot SDK session", trail_id)
    otel = glass_batch("Copilot OpenTelemetry", trail_id, status="active")
    glass.sync_copilot(otel)
    glass.sync_copilot(sdk)
    active_id = next(
        session_id for session_id, session in glass.sessions.items() if session.active_requests
    )
    for index in range(256):
        glass.sync_copilot(glass_batch("Copilot SDK session", uuid4(), stream=str(index)))
    assert active_id in glass.sessions
    assert len(glass.sessions[active_id].snapshot_signatures) == 1
    assert sum(len(session.snapshot_signatures) for session in glass.sessions.values()) == 256
    assert str(active_id) not in glass.clear_completed()
    assert active_id in glass.sessions
    assert len(glass.sessions) == 1
    assert len(glass.sessions[active_id].snapshot_signatures) == 1
    before = glass.cursor
    glass.sync_copilot(otel)
    assert glass.cursor == before
    glass.sync_copilot(sdk)
    assert glass.cursor == before + 1


def test_glass_retires_oldest_live_sessions_with_incremental_metadata():
    glass = AgentGlass(True, 100_000)
    batches = [
        glass_batch("Copilot OpenTelemetry", uuid4(), stream=str(index), status="active")
        for index in range(300)
    ]
    for batch in batches[:256]:
        glass.sync_copilot(batch)
    initial = glass.snapshot()
    first_id = next(iter(glass.sessions))
    first_ref = weakref.ref(glass.sessions[first_id])
    for batch in batches[256:]:
        glass.sync_copilot(batch)
    assert len(glass.sessions) == 256
    assert sum(len(session.snapshot_signatures) for session in glass.sessions.values()) == 256
    assert first_id not in glass.sessions
    gc.collect()
    assert first_ref() is None
    incremental = glass.snapshot(since=initial["cursor"])
    assert incremental["retired_session_count"] == 44
    assert incremental["retired_active_session_count"] == 44
    assert incremental["preview_coverage_incomplete"] is True
    assert len(incremental["retained_sessions"]) == 256
    assert str(first_id) not in {
        session["session_id"] for session in incremental["retained_sessions"]
    }
    assert glass.clear_completed() == []
    before = glass.cursor
    for batch in batches[44:]:
        glass.sync_copilot(batch)
    assert glass.cursor == before

    glass.sync_copilot(batches[0])
    assert first_id in glass.sessions
    assert len(glass.sessions[first_id].snapshot_signatures) == 1
    refreshed = glass.snapshot(since=before)
    original = next(
        session for session in glass.snapshot()["sessions"]
        if session["session_id"] == str(first_id)
    )
    old = next(
        session for session in initial["sessions"]
        if session["session_id"] == str(first_id)
    )
    assert original["preview_id"] != old["preview_id"]
    assert refreshed["retired_active_session_count"] == 45


def test_glass_retirement_cleans_proxy_request_ownership():
    glass = AgentGlass(True, 100_000)
    events = []
    for index in range(257):
        event = glass_batch("Copilot SDK session", uuid4()).events[0][0]
        events.append(event)
        glass.start(event, {"prompt": "synthetic"}, group_key=f"proxy-{index}")
    assert len(glass.sessions) == 256
    assert len(glass.request_sessions) == 256
    assert events[0].event_id not in glass.request_sessions
    assert events[-1].event_id in glass.request_sessions
    before = glass.cursor
    glass.delta(events[0].event_id, "late")
    glass.complete(events[0].event_id, "ok", None, False)
    assert glass.cursor == before
    glass.delta(events[-1].event_id, "current")
    glass.complete(events[-1].event_id, "ok", None, False)
    assert glass.cursor == before + 2
    assert glass.retired_active_session_count == 1
    assert glass.clear_completed() == [str(events[-1].event_id)]
    assert glass.snapshot()["preview_coverage_incomplete"] is True


@pytest.mark.parametrize("capture_content", [True, False])
def test_glass_bounds_concurrent_proxy_requests_per_group(monkeypatch, capture_content):
    monkeypatch.setattr("sitrails.agent_glass.MAX_PREVIEW_ACTIVE_REQUESTS", 3, raising=False)
    glass = AgentGlass(capture_content, 100_000)
    events = [glass_batch("Copilot SDK session", uuid4()).events[0][0] for _ in range(10)]
    for event in events[:3]:
        glass.start(event, {"prompt": "synthetic"}, group_key="shared-proxy")
    old_preview = next(iter(glass.sessions.values())).preview_id
    before = glass.cursor
    glass.start(events[3], {"prompt": "synthetic"}, group_key="shared-proxy")
    session = next(iter(glass.sessions.values()))
    assert session.preview_id != old_preview
    assert session.active_requests == 1
    assert set(glass.request_sessions) == {events[3].event_id}
    update = glass.snapshot(since=before)
    assert update["retired_active_request_limit_count"] == 1
    assert update["preview_coverage_incomplete"] is True
    assert update["sessions"][0]["active_request_limit_reached"] is True
    assert update["sessions"][0]["truncated"] is True
    header = json.loads(glass.session_log(session.session_id).splitlines()[0])
    assert header["active_request_limit_reached"] is True
    glass.complete(events[0].event_id, "ok", None, False)
    assert session.active_requests == 1
    for event in events[4:]:
        glass.start(event, {"prompt": "synthetic"}, group_key="shared-proxy")
        assert len(glass.request_sessions) <= 3
        assert next(iter(glass.sessions.values())).active_requests <= 3
    for event in events:
        glass.complete(event.event_id, "ok", None, False)
    assert not glass.request_sessions
    assert next(iter(glass.sessions.values())).status == "ok"
    assert glass.snapshot()["preview_coverage_incomplete"] is True


def test_glass_bounds_native_active_requests_across_trails(monkeypatch):
    monkeypatch.setattr("sitrails.agent_glass.MAX_PREVIEW_ACTIVE_REQUESTS", 3, raising=False)
    glass = AgentGlass(True, 100_000)
    batches = []
    for index in range(8):
        batch = glass_batch("Copilot VS Code session", uuid4(), stream="shared-native")
        event, payload = batch.events[0]
        batch.events[0] = (
            event.model_copy(update={
                "kind": "assistant.message", "status": "active",
                "attributes": {"request_id": str(index)},
            }),
            payload,
        )
        batch.status = "active"
        batches.append(batch)
    for batch in batches[:3]:
        glass.sync_copilot(batch)
    old_preview = next(iter(glass.sessions.values())).preview_id
    glass.sync_copilot(batches[3])
    session = next(iter(glass.sessions.values()))
    assert session.preview_id != old_preview
    assert session.active_requests == 1
    assert sum(map(len, glass.copilot_active.values())) == 1
    assert len(glass.copilot_group_by_trail) == 1
    assert glass.snapshot()["sessions"][0]["active_request_limit_reached"] is True
    event, payload = batches[0].events[0]
    batches[0].events[0] = (event.model_copy(update={"status": "ok"}), payload)
    batches[0].status = "ok"
    before = glass.cursor
    glass.sync_copilot(batches[0])
    assert glass.cursor == before
    assert session.active_requests == 1
    for batch in batches[4:]:
        glass.sync_copilot(batch)
        assert sum(map(len, glass.copilot_active.values())) <= 3
        assert len(glass.copilot_group_by_trail) <= 3
    for batch in batches:
        event, payload = batch.events[0]
        batch.events[0] = (event.model_copy(update={"status": "ok"}), payload)
        batch.status = "ok"
        glass.sync_copilot(batch)
    assert not glass.copilot_active
    assert not glass.copilot_group_by_trail
    assert next(iter(glass.sessions.values())).status == "ok"
    assert glass.snapshot()["preview_coverage_incomplete"] is True


def test_glass_bounds_sdk_active_requests_in_full_batches(monkeypatch):
    monkeypatch.setattr("sitrails.agent_glass.MAX_PREVIEW_ACTIVE_REQUESTS", 3, raising=False)
    glass = AgentGlass(True, 100_000)
    trail_id = uuid4()

    def batch_for(count, finished=()):
        batch = glass_batch("Copilot SDK session", trail_id)
        event, _ = batch.events[0]
        batch.events = []
        for index in range(count):
            attrs = {"sdk_request_id": str(index), "turn_id": f"turn-{index}"}
            batch.events.append((event.model_copy(update={
                "kind": "assistant.turn_start", "attributes": attrs,
            }), None))
            if index in finished:
                batch.events.append((event.model_copy(update={
                    "kind": "assistant.turn_end", "attributes": attrs,
                }), None))
        return batch

    initial = batch_for(3)
    event, _ = initial.events[1]
    initial.events.append((event.model_copy(update={
        "kind": "tool.started", "status": "active",
        "attributes": {"sdk_request_id": "1", "tool_call_id": "call"},
    }), {"arguments": {"api_key": CANARY}}))
    glass.sync_copilot(initial)
    assert next(iter(glass.sessions.values())).sdk_tools["1"]
    old_preview = next(iter(glass.sessions.values())).preview_id
    glass.sync_copilot(batch_for(4))
    session = next(iter(glass.sessions.values()))
    assert session.preview_id != old_preview
    assert session.sdk_active_requests == {"1", "2", "3"}
    assert session.active_requests == 3
    assert session.active_request_limit_reached and session.truncated
    assert glass.retired_active_request_limit_count == 1
    assert not session.sdk_tools
    before = glass.cursor
    glass.sync_copilot(batch_for(4, finished=(0,)))
    assert glass.cursor == before
    assert session.sdk_active_requests == {"1", "2", "3"}
    assert all(item["payload"]["request_id"] != "0" for item in session.items)
    glass.sync_copilot(batch_for(5, finished=(0, 1)))
    assert session.sdk_active_requests == {"2", "3", "4"}
    assert len(session.sdk_active_requests) <= 3
    glass.sync_copilot(batch_for(5, finished=range(5)))
    assert not session.sdk_active_requests
    assert session.status == "ok"
    assert all(item["payload"]["request_id"] != "0" for item in session.items)


def test_glass_sdk_counts_concurrent_turns_by_request(monkeypatch):
    monkeypatch.setattr("sitrails.agent_glass.MAX_PREVIEW_ACTIVE_REQUESTS", 1)
    glass = AgentGlass(True, 100_000)
    batch = glass_batch("Copilot SDK session", uuid4())
    event, _ = batch.events[0]
    batch.events = [
        (event.model_copy(update={
            "kind": "assistant.turn_start",
            "attributes": {"sdk_request_id": "same-request", "turn_id": turn},
        }), None)
        for turn in ("first", "second")
    ]
    glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    assert session.active_requests == 1
    assert glass.retired_active_request_limit_count == 0
    batch.events.append((event.model_copy(update={
        "kind": "assistant.turn_end",
        "attributes": {"sdk_request_id": "same-request", "turn_id": "first"},
    }), None))
    glass.sync_copilot(batch)
    assert session.active_requests == 1
    batch.events.append((event.model_copy(update={
        "kind": "assistant.turn_end",
        "attributes": {"sdk_request_id": "same-request", "turn_id": "second"},
    }), None))
    glass.sync_copilot(batch)
    assert session.active_requests == 0
    assert glass.retired_active_request_limit_count == 0


def test_glass_bounds_active_otel_spans_in_one_preview(monkeypatch):
    monkeypatch.setattr("sitrails.agent_glass.MAX_PREVIEW_ACTIVE_REQUESTS", 3, raising=False)
    glass = AgentGlass(True, 100_000)
    trail_id = uuid4()
    batches = []
    for index in range(5):
        batch = glass_batch("Copilot OpenTelemetry", trail_id, status="active")
        event, payload = batch.events[0]
        batch.events[0] = (event.model_copy(update={"span_id": f"{index:016x}"}), payload)
        batches.append(batch)
    for batch in batches[:3]:
        glass.sync_copilot(batch)
    old_preview = next(iter(glass.sessions.values())).preview_id
    glass.sync_copilot(batches[3])
    session = next(iter(glass.sessions.values()))
    assert session.preview_id != old_preview
    assert session.active_requests == 1
    assert len(session.otel_active_requests) == 1
    assert session.active_request_limit_reached and session.truncated
    event, payload = batches[0].events[0]
    batches[0].events[0] = (event.model_copy(update={"status": "ok"}), payload)
    before = glass.cursor
    glass.sync_copilot(batches[0])
    assert glass.cursor == before
    assert session.active_requests == 1
    glass.sync_copilot(batches[4])
    assert len(session.otel_active_requests) == 2
    for batch in batches[3:]:
        event, payload = batch.events[0]
        batch.events[0] = (event.model_copy(update={"status": "ok"}), payload)
        glass.sync_copilot(batch)
    assert not session.otel_active_requests
    assert session.status == "ok"


@pytest.mark.parametrize("source", ["proxy", "native", "sdk", "otel"])
def test_glass_real_per_preview_active_request_limit(source):
    glass = AgentGlass(True, 100_000)
    trail_id = uuid4()
    if source == "sdk":
        batch = glass_batch("Copilot SDK session", trail_id)
        event, _ = batch.events[0]
        batch.events = [
            (event.model_copy(update={
                "kind": "assistant.turn_start",
                "attributes": {"sdk_request_id": str(index), "turn_id": str(index)},
            }), None)
            for index in range(300)
        ]
        first = TrailImport(
            trail_id=batch.trail_id, events=batch.events[:256], relationships=[],
            status=batch.status, request_count=256, model=batch.model,
            started_at=batch.started_at, last_activity=batch.last_activity,
        )
        glass.sync_copilot(first)
        glass.sync_copilot(batch)
        session = next(iter(glass.sessions.values()))
        assert len(session.sdk_active_requests) == 256
        assert session.sdk_active_requests == {str(index) for index in range(44, 300)}
        before = glass.cursor
        glass.sync_copilot(batch)
        assert glass.cursor == before
    else:
        for index in range(300):
            batch = glass_batch(
                "Copilot OpenTelemetry" if source == "otel" else "Copilot VS Code session",
                trail_id if source == "otel" else uuid4(),
                stream="same-stream",
                status="active",
            )
            event, payload = batch.events[0]
            if source == "proxy":
                glass.start(event, payload, group_key="same-proxy")
                assert len(glass.request_sessions) <= 256
            elif source == "native":
                batch.events[0] = (
                    event.model_copy(update={
                        "kind": "assistant.message", "status": "active",
                        "attributes": {"request_id": str(index)},
                    }),
                    payload,
                )
                batch.status = "active"
                glass.sync_copilot(batch)
                assert sum(map(len, glass.copilot_active.values())) <= 256
                assert len(glass.copilot_group_by_trail) <= 256
            else:
                batch.events[0] = (
                    event.model_copy(update={"span_id": f"{index:016x}"}), payload,
                )
                glass.sync_copilot(batch)
                assert len(next(iter(glass.sessions.values())).otel_active_requests) <= 256
    session = next(iter(glass.sessions.values()))
    assert session.active_requests <= 256
    assert session.active_request_limit_reached and session.truncated
    assert glass.retired_active_request_limit_count == 1
    assert glass.snapshot()["preview_coverage_incomplete"] is True


@pytest.mark.parametrize("source", ["native", "otel"])
def test_glass_oversized_active_batch_does_not_repeat_rollover(source, monkeypatch):
    monkeypatch.setattr("sitrails.agent_glass.MAX_PREVIEW_ACTIVE_REQUESTS", 3)
    glass = AgentGlass(True, 100_000)
    trail_id = uuid4()
    batch = glass_batch(
        "Copilot VS Code session" if source == "native" else "Copilot OpenTelemetry",
        trail_id,
        status="active",
    )
    event, payload = batch.events[0]
    batch.events = [
        (
            event.model_copy(update={
                "kind": "assistant.message" if source == "native" else "tool.completed",
                "status": "active",
                "span_id": f"{index:016x}" if source == "otel" else None,
                "attributes": (
                    {"request_id": str(index)} if source == "native" else {"stream_id": "stream"}
                ),
            }),
            payload,
        )
        for index in range(5)
    ]
    batch.status = "active"
    glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    assert session.active_requests == 3
    assert session.active_request_limit_reached
    before = glass.cursor
    glass.sync_copilot(batch)
    assert glass.cursor == before
    assert next(iter(glass.sessions.values())).preview_id == session.preview_id
    assert glass.retired_active_request_limit_count == 1


def test_glass_retirement_releases_native_and_sdk_active_state():
    glass = AgentGlass(True, 100_000)

    def native_batch(trail_id):
        batch = glass_batch("Copilot VS Code session", trail_id, stream="shared")
        event, payload = batch.events[0]
        batch.events[0] = (
            event.model_copy(update={
                "kind": "assistant.message", "status": "active",
                "attributes": {"request_id": "request"},
            }),
            payload,
        )
        batch.status = "active"
        return batch

    native = [native_batch(uuid4()), native_batch(uuid4())]
    for batch in native:
        glass.sync_copilot(batch)
    native_id = next(iter(glass.sessions))
    native_ref = weakref.ref(glass.sessions[native_id])
    sdk = glass_batch("Copilot SDK session", native[0].trail_id)
    event, _ = sdk.events[0]
    sdk.events.extend([
        (event.model_copy(update={
            "kind": "assistant.turn_start",
            "attributes": {"sdk_request_id": "request", "turn_id": "turn"},
        }), None),
        (event.model_copy(update={
            "kind": "tool.started",
            "attributes": {"sdk_request_id": "request", "tool_call_id": "call"},
        }), {"arguments": {"api_key": CANARY}}),
    ])
    glass.sync_copilot(sdk)
    sdk_id = next(session_id for session_id in glass.sessions if session_id != native_id)
    sdk_ref = weakref.ref(glass.sessions[sdk_id])
    assert glass.sessions[native_id].active_requests == 2
    assert glass.sessions[sdk_id].sdk_tools
    sdk_preview_id = glass.sessions[sdk_id].preview_id

    for index in range(255):
        glass.sync_copilot(
            glass_batch("Copilot OpenTelemetry", uuid4(), stream=str(index), status="active")
        )
    assert native_id not in glass.sessions
    gc.collect()
    assert native_ref() is None
    assert all(batch.trail_id not in glass.copilot_active for batch in native)
    assert all(batch.trail_id not in glass.copilot_group_by_trail for batch in native)
    assert glass.sessions[sdk_id].sdk_active_requests == {"request"}
    glass.sync_copilot(
        glass_batch("Copilot OpenTelemetry", uuid4(), stream="last", status="active")
    )
    assert sdk_id not in glass.sessions
    gc.collect()
    assert sdk_ref() is None
    assert sdk.trail_id not in glass.copilot_active
    assert glass.retired_active_session_count == 2

    for batch in native:
        glass.sync_copilot(batch)
    assert glass.sessions[native_id].active_requests == 2
    assert len(glass.sessions[native_id].snapshot_signatures) == 2
    glass.sync_copilot(sdk)
    assert glass.sessions[sdk_id].preview_id != sdk_preview_id
    assert len(glass.sessions[sdk_id].snapshot_signatures) == 1
    assert glass.sessions[sdk_id].sdk_tools["request"][0]["arguments"] == {
        "api_key": "[REDACTED]",
    }


def test_glass_completed_evictions_are_reported_separately():
    glass = AgentGlass(True, 100_000)
    for index in range(257):
        glass.sync_copilot(
            glass_batch("Copilot OpenTelemetry", uuid4(), stream=str(index))
        )
    snapshot = glass.snapshot()
    assert snapshot["retired_session_count"] == 1
    assert snapshot["retired_active_session_count"] == 0
    assert snapshot["preview_coverage_incomplete"] is True
    assert len(snapshot["retained_sessions"]) == 256
    glass.clear_completed()
    empty = glass.snapshot()
    assert empty["retained_sessions"] == []
    assert empty["retired_session_count"] == 1


def test_glass_native_shared_session_signatures_and_reuse():
    glass = AgentGlass(True, 100_000)

    def native_batch(trail_id, status, content):
        batch = glass_batch("Copilot VS Code session", trail_id, content=content)
        event, payload = batch.events[0]
        batch.events[0] = (
            event.model_copy(update={
                "kind": "assistant.message", "status": status,
                "attributes": {"request_id": "request"},
            }),
            payload,
        )
        batch.status = status
        return batch

    first = native_batch(uuid4(), "active", "first")
    second = native_batch(uuid4(), "active", "second")
    glass.sync_copilot(first)
    glass.sync_copilot(second)
    session = next(iter(glass.sessions.values()))
    assert session.active_requests == 2
    assert len(session.snapshot_signatures) == 2
    cursor = glass.cursor
    glass.sync_copilot(first)
    assert glass.cursor == cursor
    glass.sync_copilot(native_batch(first.trail_id, "ok", "finished"))
    assert session.active_requests == 1
    assert len(session.snapshot_signatures) == 2
    assert glass.clear_completed() == []
    glass.sync_copilot(native_batch(second.trail_id, "ok", "finished"))
    assert session.active_requests == 0
    assert len(session.snapshot_signatures) == 2
    assert not glass.copilot_active
    assert not glass.copilot_group_by_trail
    assert glass.clear_completed() == [str(session.session_id)]
    glass.sync_copilot(first)
    assert glass.sessions[session.session_id].active_requests == 1
    assert len(glass.sessions[session.session_id].snapshot_signatures) == 1


def test_glass_otel_session_deduplicates_distinct_trails_and_clears_all():
    glass = AgentGlass(True, 100_000)
    first = glass_batch("Copilot OpenTelemetry", uuid4())
    second = glass_batch("Copilot OpenTelemetry", uuid4())
    glass.sync_copilot(first)
    glass.sync_copilot(second)
    session = next(iter(glass.sessions.values()))
    assert len(session.snapshot_signatures) == 2
    before = glass.cursor
    glass.sync_copilot(first)
    glass.sync_copilot(second)
    assert glass.cursor == before
    assert glass.clear_completed() == [str(session.session_id)]
    assert glass.cursor == before + 1
    glass.sync_copilot(first)
    assert glass.cursor == before + 2


@pytest.mark.parametrize("source", ["Copilot OpenTelemetry", "Copilot SDK session"])
@pytest.mark.parametrize("capture_content", [True, False])
def test_glass_session_signature_limit_omits_untracked_snapshots(
    source, capture_content, monkeypatch,
):
    monkeypatch.setattr("sitrails.agent_glass.MAX_SESSION_SNAPSHOT_SIGNATURES", 3, raising=False)
    glass = AgentGlass(capture_content, 100_000)
    trail_id = uuid4()

    def batch_for(index, content=None):
        batch = glass_batch(source, trail_id if source == "Copilot SDK session" else uuid4())
        event, _ = batch.events[0]
        if source == "Copilot SDK session":
            batch.events = [
                (
                    event.model_copy(update={"attributes": {"sdk_request_id": str(item)}}),
                    {"content": content if item == index and content else f"input-{item} {CANARY}"},
                )
                for item in range(index + 1)
            ]
            if content == "changed" and not capture_content:
                batch.events.append((
                    event.model_copy(update={
                        "kind": "assistant.message", "status": "error",
                        "attributes": {"sdk_request_id": str(index)},
                    }),
                    None,
                ))
        else:
            event = event.model_copy(update={"span_id": f"{index:016x}"})
            event = event.model_copy(update={"trail_id": trail_id})
            if content == "changed" and not capture_content:
                event = event.model_copy(update={"status": "error"})
            batch.trail_id = trail_id
            batch.events[0] = (event, {"content": content or f"input-{index} {CANARY}"})
        return batch

    batches = [batch_for(index) for index in range(5)]
    for batch in batches[:3]:
        glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    assert len(session.snapshot_signatures) == 3
    before = glass.cursor
    for batch in batches[:3]:
        glass.sync_copilot(batch)
    assert glass.cursor == before
    glass.sync_copilot(batches[3])
    assert glass.cursor > before
    assert len(session.snapshot_signatures) == 3
    assert session.truncated and session.snapshot_limit_reached
    updated = glass.snapshot(since=before)["sessions"][0]
    assert updated["snapshot_limit_reached"] is True
    assert updated["truncated"] is True
    assert json.loads(glass.session_log(session.session_id).splitlines()[0])[
        "snapshot_limit_reached"
    ] is True
    assert "input-3" not in json.dumps(glass.snapshot())
    cursor = glass.cursor
    glass.sync_copilot(batches[3])
    glass.sync_copilot(batches[4])
    assert glass.cursor == cursor
    glass.sync_copilot(batch_for(0, "changed"))
    assert glass.cursor == cursor + 1
    assert len(session.snapshot_signatures) == 3
    assert CANARY not in json.dumps(glass.snapshot())


def test_glass_actual_signature_limit_is_bounded():
    glass = AgentGlass(True, 100_000)
    trail_id = uuid4()
    for index in range(1044):
        batch = glass_batch("Copilot OpenTelemetry", trail_id)
        event, payload = batch.events[0]
        batch.events[0] = (event.model_copy(update={"span_id": f"{index:016x}"}), payload)
        glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    assert len(session.snapshot_signatures) == 1024
    assert session.snapshot_limit_reached


def test_glass_native_signature_limit_preserves_known_active_requests(monkeypatch):
    monkeypatch.setattr("sitrails.agent_glass.MAX_SESSION_SNAPSHOT_SIGNATURES", 2)
    glass = AgentGlass(True, 100_000)
    batches = []
    for index in range(3):
        batch = glass_batch("Copilot VS Code session", uuid4(), stream="shared")
        event, payload = batch.events[0]
        batch.events[0] = (
            event.model_copy(update={
                "kind": "assistant.message", "status": "active",
                "attributes": {"request_id": str(index)},
            }),
            payload,
        )
        batch.status = "active"
        batches.append(batch)
        glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    assert session.active_requests == 3
    assert len(session.snapshot_signatures) == 2
    assert session.snapshot_limit_reached and session.truncated
    before = glass.cursor
    event, payload = batches[0].events[0]
    batches[0].events[0] = (event.model_copy(update={"status": "ok"}), payload)
    batches[0].status = "ok"
    glass.sync_copilot(batches[0])
    assert glass.cursor == before + 1
    assert session.active_requests == 2
    assert len(session.snapshot_signatures) == 2
    before = glass.cursor
    event, payload = batches[2].events[0]
    batches[2].events[0] = (event.model_copy(update={"status": "ok"}), payload)
    batches[2].status = "ok"
    glass.sync_copilot(batches[2])
    assert glass.cursor == before + 1
    assert session.active_requests == 1
    assert glass.snapshot(since=before)["sessions"][0]["active_requests"] == 1


def test_glass_sdk_tool_context_is_sanitized_and_pruned_with_requests():
    glass = AgentGlass(True, 100_000)
    batch = glass_batch("Copilot SDK session", uuid4())
    event, _ = batch.events[0]
    tool = event.model_copy(update={
        "kind": "tool.started",
        "actor": Actor(type="tool", name="synthetic-tool"),
        "status": "active",
        "attributes": {"sdk_request_id": "request", "tool_call_id": "call"},
    })
    batch.events.append((tool, {"arguments": {"api_key": CANARY}}))
    glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    assert session.sdk_tools["request"][0]["arguments"] == {"api_key": "[REDACTED]"}
    assert CANARY not in repr(session.sdk_tools)
    before = glass.cursor
    glass.sync_copilot(batch)
    assert glass.cursor == before

    replacement = glass_batch("Copilot SDK session", batch.trail_id)
    event, payload = replacement.events[0]
    replacement.events[0] = (
        event.model_copy(update={"attributes": {"sdk_request_id": "replacement"}}),
        payload,
    )
    glass.sync_copilot(replacement)
    assert "request" not in session.sdk_tools
    assert (batch.trail_id, "request") in session.snapshot_signatures
    assert glass.clear_completed() == [str(session.session_id)]
    glass.sync_copilot(batch)
    assert glass.sessions[session.session_id] is not session


def test_glass_sdk_tool_context_is_bounded_across_callbacks():
    glass = AgentGlass(True, 1_000_000)
    trail_id = uuid4()
    for index in range(300):
        batch = glass_batch("Copilot SDK session", trail_id)
        event, _ = batch.events[0]
        batch.events.append((event.model_copy(update={
            "kind": "tool.started", "status": "active",
            "attributes": {"sdk_request_id": "request", "tool_call_id": f"call-{index}"},
        }), {"arguments": {"index": index, "api_key": CANARY}}))
        glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    retained = repr(session.sdk_tools)
    assert retained.count("'call_id':") == 256
    assert "call-299" in retained and "call-0" not in retained
    assert CANARY not in retained
    assert session.sdk_tool_context_truncated
    assert session.truncated
    assert glass.snapshot()["sessions"][0]["sdk_tool_context_truncated"] is True
    assert json.loads(glass.session_log(session.session_id).splitlines()[0])[
        "sdk_tool_context_truncated"
    ] is True
    encoded_tools = json.dumps(session.sdk_tools, ensure_ascii=True, separators=(",", ":"))
    encoded_order = json.dumps(
        list(session.sdk_tool_order), ensure_ascii=True, separators=(",", ":"),
    )
    assert len((encoded_tools + encoded_order).encode()) <= 256 * 1024


def test_glass_sdk_tool_budget_keeps_most_recent_across_requests(monkeypatch):
    monkeypatch.setattr("sitrails.agent_glass.MAX_SDK_TOOL_CONTEXT_COUNT", 2)
    glass = AgentGlass(True, 100_000)
    trail_id = uuid4()

    def batch_for(operations):
        batch = glass_batch("Copilot SDK session", trail_id)
        event, _ = batch.events[0]
        batch.events = [
            (event.model_copy(update={"attributes": {"sdk_request_id": request}}),
             {"content": "synthetic"})
            for request in ("A", "B", "C")
        ]
        for request, kind in operations:
            batch.events.append((event.model_copy(update={
                "kind": kind, "status": "active" if kind == "tool.started" else "ok",
                "attributes": {"sdk_request_id": request, "tool_call_id": f"call-{request}"},
            }), {"arguments": {"api_key": CANARY}, "result": "synthetic-result"}))
        return batch

    glass.sync_copilot(batch_for([("A", "tool.started"), ("B", "tool.started")]))
    session = next(iter(glass.sessions.values()))
    assert set(session.sdk_tools) == {"A", "B"}
    glass.sync_copilot(batch_for([("A", "tool.completed")]))
    assert list(session.sdk_tool_order) == [("B", "call-B"), ("A", "call-A")]
    glass.sync_copilot(batch_for([("C", "tool.started")]))
    assert set(session.sdk_tools) == {"A", "C"}
    assert session.sdk_tools["A"][0]["arguments"] == {"api_key": "[REDACTED]"}
    assert session.sdk_tools["A"][0]["result"] == "synthetic-result"
    assert list(session.sdk_tool_order) == [("A", "call-A"), ("C", "call-C")]
    assert session.sdk_tool_context_truncated and session.truncated
    assert CANARY not in repr(session.sdk_tools)


def test_glass_sdk_tool_budget_deduplicates_replayed_full_batch(monkeypatch):
    monkeypatch.setattr("sitrails.agent_glass.MAX_SDK_TOOL_CONTEXT_COUNT", 2)
    glass = AgentGlass(True, 100_000)
    batch = glass_batch("Copilot SDK session", uuid4())
    event, _ = batch.events[0]
    for index in range(3):
        batch.events.append((event.model_copy(update={
            "kind": "tool.started", "status": "active",
            "attributes": {"sdk_request_id": "request", "tool_call_id": str(index)},
        }), {"arguments": {"index": index}}))
    glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    assert [tool["call_id"] for tool in session.sdk_tools["request"]] == ["1", "2"]
    before = glass.cursor
    for _ in range(3):
        glass.sync_copilot(batch)
    assert glass.cursor == before
    assert [tool["call_id"] for tool in session.sdk_tools["request"]] == ["1", "2"]
    assert session.sdk_tool_context_truncated


def test_glass_sdk_tool_budget_reports_loss_when_already_truncated(monkeypatch):
    glass = AgentGlass(True, 1024)
    batch = glass_batch("Copilot SDK session", uuid4(), content="synthetic " * 400)
    event, _ = batch.events[0]
    for index in range(2):
        batch.events.append((event.model_copy(update={
            "kind": "tool.started", "status": "active",
            "attributes": {"sdk_request_id": "request", "tool_call_id": str(index)},
        }), {"arguments": {"index": index}}))
    glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    assert session.truncated and not session.sdk_tool_context_truncated
    assert session.items[-1]["payload_truncated"] is True
    before = glass.cursor
    monkeypatch.setattr("sitrails.agent_glass.MAX_SDK_TOOL_CONTEXT_COUNT", 1)
    glass.sync_copilot(batch)
    update = glass.snapshot(since=before)
    assert update["cursor"] > before
    assert update["sessions"][0]["sdk_tool_context_truncated"] is True
    assert update["sessions"][0]["items"] == []


def test_glass_sdk_tool_context_exact_byte_boundary(monkeypatch):
    glass = AgentGlass(True, 100_000)
    batch = glass_batch("Copilot SDK session", uuid4())
    event, _ = batch.events[0]
    batch.events.append((event.model_copy(update={
        "kind": "tool.started", "status": "active",
        "attributes": {"sdk_request_id": "request", "tool_call_id": "call"},
    }), {"arguments": {"text": "synthetic"}}))
    glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    size = len((
        json.dumps(session.sdk_tools, ensure_ascii=True, separators=(",", ":"))
        + json.dumps(list(session.sdk_tool_order), ensure_ascii=True, separators=(",", ":"))
    ).encode())
    monkeypatch.setattr("sitrails.agent_glass.MAX_SDK_TOOL_CONTEXT_BYTES", size)
    before = glass.cursor
    glass.sync_copilot(batch)
    assert glass.cursor == before
    assert session.sdk_tools and not session.sdk_tool_context_truncated
    monkeypatch.setattr("sitrails.agent_glass.MAX_SDK_TOOL_CONTEXT_BYTES", size - 1)
    glass.sync_copilot(batch)
    assert not session.sdk_tools and not session.sdk_tool_order
    assert session.sdk_tool_context_truncated


def test_glass_sdk_tool_context_redacted_call_id_collision_is_disclosed():
    glass = AgentGlass(True, 100_000)
    batch = glass_batch("Copilot SDK session", uuid4())
    event, _ = batch.events[0]
    for call_id in (CANARY, CANARY + "X"):
        batch.events.append((event.model_copy(update={
            "kind": "tool.started", "status": "active",
            "attributes": {"sdk_request_id": "request", "tool_call_id": call_id},
        }), {"arguments": {"index": 1}}))
    glass.sync_copilot(batch)
    session = next(iter(glass.sessions.values()))
    assert session.sdk_tool_context_truncated
    assert sum(map(len, session.sdk_tools.values())) == 1
    assert CANARY not in repr(session.sdk_tools)
    assert CANARY not in repr(session.sdk_tool_order)


@pytest.mark.parametrize("capture_content", [True, False])
def test_glass_sdk_tool_byte_budget_handles_oversized_and_escaped_values(
    monkeypatch, capture_content,
):
    monkeypatch.setattr("sitrails.agent_glass.MAX_SDK_TOOL_CONTEXT_BYTES", 450)
    glass = AgentGlass(capture_content, 10_000)
    trail_id = uuid4()
    request_id = 'request-"\N{LATIN SMALL LETTER E WITH ACUTE}'

    def batch_for(call_id, size):
        batch = glass_batch("Copilot SDK session", trail_id)
        event, payload = batch.events[0]
        batch.events[0] = (
            event.model_copy(update={"attributes": {"sdk_request_id": request_id}}), payload,
        )
        batch.events.append((event.model_copy(update={
            "kind": "tool.started", "status": "active",
            "attributes": {"sdk_request_id": request_id, "tool_call_id": call_id},
        }), {"arguments": {"text": "\N{LATIN SMALL LETTER E WITH ACUTE}\n" * size,
                           "api_key": CANARY}}))
        return batch

    glass.sync_copilot(batch_for("small", 2))
    glass.sync_copilot(batch_for("huge", 1000))
    session = next(iter(glass.sessions.values()))
    if capture_content:
        assert "small" in repr(session.sdk_tools)
        assert "huge" not in repr(session.sdk_tools)
        assert session.sdk_tool_context_truncated
        glass.sync_copilot(batch_for("recent", 2))
        assert "recent" in repr(session.sdk_tools)
        encoded = (
            json.dumps(session.sdk_tools, ensure_ascii=True, separators=(",", ":"))
            + json.dumps(list(session.sdk_tool_order), ensure_ascii=True, separators=(",", ":"))
        ).encode()
        assert len(encoded) <= 450
        assert CANARY not in encoded.decode()
    else:
        assert not session.sdk_tools and not session.sdk_tool_order
        assert not session.sdk_tool_context_truncated


@pytest.mark.parametrize("retain", [True, False])
def test_glass_sdk_tool_budget_does_not_change_captured_evidence(
    settings, sdk, monkeypatch, retain,
):
    monkeypatch.setattr("sitrails.agent_glass.MAX_SDK_TOOL_CONTEXT_COUNT", 1)
    Store(settings.home).save_preferences({"audit_trails_enabled": retain})
    path = sdk / "events.jsonl"
    records = sdk_records()
    write_log(path, records[:5])
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    drain(recorder)
    later = [
        record("tool.execution_start", {
            "toolCallId": "call-2", "toolName": "synthetic",
            "arguments": {"api_key": CANARY},
        }, 9, "event-3"),
        record("tool.execution_complete", {
            "toolCallId": "call-2", "success": True, "result": {"content": "synthetic-result"},
        }, 10, "event-9"),
    ]
    with path.open("a") as handle:
        handle.write("".join(json.dumps(item) + "\n" for item in later))
    drain(recorder)
    assert not recorder.state.errors
    trail_id = recorder.store.trails()["items"][0]["trail_id"]
    exported = recorder.store.export(UUID(trail_id))
    call_ids = {event["attributes"].get("tool_call_id") for event in exported["events"]}
    assert {"call-1", "call-2"} <= call_ids
    assert "synthetic-result" in json.dumps(exported)
    assert CANARY not in json.dumps(exported)
    session = next(iter(glass.sessions.values()))
    assert session.sdk_tool_context_truncated
    assert sum(map(len, session.sdk_tools.values())) <= 1


@pytest.mark.parametrize("capture_content", [True, False])
def test_glass_single_oversized_item_respects_byte_limit(capture_content):
    glass = AgentGlass(capture_content, 1024)
    event = glass_batch("Copilot SDK session", uuid4()).events[0][0]
    glass.start(event, {"prompt": "synthetic " * 1000}, group_key="oversized")
    session = next(iter(glass.sessions.values()))
    assert session.byte_count <= 1024
    assert session.byte_count == sum(
        len(json.dumps(item, ensure_ascii=True, separators=(",", ":")).encode())
        for item in session.items
    )
    if capture_content:
        assert session.truncated
        assert session.items[-1]["payload"] is None
        assert session.items[-1]["payload_truncated"] is True
        for _ in range(5):
            glass.delta(event.event_id, {"content": "synthetic " * 1000})
            assert session.byte_count <= 1024
        glass.delta(event.event_id, {"content": "recent"})
        assert session.byte_count <= 1024
        assert session.items[-1]["payload"] == {"content": "recent"}
    else:
        assert not session.truncated


def test_glass_oversized_item_with_tiny_budget_keeps_metadata():
    glass = AgentGlass(True, 1)
    event = glass_batch("Copilot SDK session", uuid4()).events[0][0]
    glass.start(event, {"prompt": "synthetic"}, group_key="tiny")
    session = next(iter(glass.sessions.values()))
    assert session.byte_count == 0
    assert session.items == []
    assert session.truncated
    assert glass.snapshot()["sessions"][0]["truncated"] is True


def test_glass_item_exact_byte_boundary(monkeypatch):
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 1, tzinfo=UTC)

    monkeypatch.setattr("sitrails.agent_glass.datetime", FixedDatetime)
    event = glass_batch("Copilot SDK session", uuid4()).events[0][0]
    payload = {"prompt": "synthetic \N{LATIN SMALL LETTER E WITH ACUTE}\n"}
    large = AgentGlass(True, 10_000)
    large.start(event, payload)
    exact_size = next(iter(large.sessions.values())).byte_count
    exact = AgentGlass(True, exact_size)
    exact.start(event, payload)
    session = next(iter(exact.sessions.values()))
    assert session.byte_count == exact_size
    assert session.items[0]["payload"] == payload
    assert not session.truncated
    below = AgentGlass(True, exact_size - 1)
    below.start(event, payload)
    session = next(iter(below.sessions.values()))
    assert session.byte_count <= exact_size - 1
    assert session.truncated


def test_durable_restart_bounded_batches_and_cross_batch_relationships(settings, sdk, monkeypatch):
    monkeypatch.setattr("sitrails.sdk_tail.MAX_BATCH_RECORDS", 3)
    first = collector(settings, sdk, content=False)
    first.scan()
    checkpoint = first.store.source_checkpoint(checkpoint_key(sdk / "events.jsonl"))
    assert checkpoint["offset"] < (sdk / "events.jsonl").stat().st_size
    assert checkpoint["progress"]["request_count"] == 1
    assert first.state.status == "catching_up"
    resumed = collector(settings, sdk, content=False)
    drain(resumed)
    trail = resumed.store.trails()["items"][0]
    exported = resumed.store.export(trail["trail_id"])
    assert trail["request_count"] == 1 and trail["status"] == "ok"
    assert not exported["payloads"]
    completed = next(event for event in exported["events"] if event["kind"] == "tool.completed")
    started = next(event for event in exported["events"] if event["kind"] == "tool.started")
    assert completed["actor"]["name"] == "read_file"
    assert any(
        edge["source_event_id"] == completed["event_id"]
        and edge["target_event_id"] == started["event_id"]
        for edge in exported["relationships"]
    )
    assert all(
        event["attributes"]["parent_evidence_available"]
        for event in exported["events"]
        if event["attributes"].get("original_parent_id") in {"event-1", "event-2", "event-3"}
    )
    before = resumed.state.imported_events
    resumed.scan()
    assert resumed.state.imported_events == before
    assert resumed._tailer.bytes_read == 0
    assert CANARY not in json.dumps(
        resumed.store.source_checkpoint(checkpoint_key(sdk / "events.jsonl"))
    )


def test_partial_tail_survives_restart_and_is_committed_only_after_newline(settings, sdk):
    first = collector(settings, sdk)
    first.scan()
    path = sdk / "events.jsonl"
    before = first.store.source_checkpoint(checkpoint_key(path))["offset"]
    extra = json.dumps(record("user.message", {"content": "Partial next input"}, 9))
    with path.open("a") as handle:
        handle.write(extra)
    first.scan()
    assert first.state.status == "waiting_for_write"
    assert first.store.source_checkpoint(checkpoint_key(path))["offset"] == before
    reopened = collector(settings, sdk)
    reopened.scan()
    assert reopened.store.trails()["items"][0]["request_count"] == 1
    with path.open("a") as handle:
        handle.write("\n")
    reopened.scan()
    assert reopened.state.status == "watching"
    assert reopened.store.trails()["items"][0]["request_count"] == 2


def test_large_archive_uses_bounded_reads_not_whole_file_guard(settings, sdk, monkeypatch):
    path = sdk / "events.jsonl"
    with path.open("a") as handle:
        for index in range(130):
            item = record("system.message", {"content": "x" * (512 * 1024)}, 9)
            item["id"] = f"large-{index}"
            handle.write(json.dumps(item) + "\n")
    assert path.stat().st_size > MAX_SESSION_BYTES
    monkeypatch.setattr(
        CopilotAdapter, "load",
        lambda *args: pytest.fail("SDK collector must not call the whole-file adapter"),
    )
    recorder = collector(settings, sdk, content=False)
    reads = []
    for _ in range(30):
        recorder.scan()
        reads.append(recorder._tailer.bytes_read)
        assert not recorder.state.errors
        if not recorder.state.backlog_files:
            break
    else:
        pytest.fail("Archive larger than 64 MiB did not finish bounded ingestion")
    assert len(reads) > 1 and all(size <= MAX_BATCH_BYTES for size in reads)
    assert recorder.store.source_checkpoint(checkpoint_key(path))["offset"] == path.stat().st_size
    assert recorder.store.trails()["items"][0]["request_count"] == 1


@pytest.mark.parametrize("replacement", ["truncate", "replace", "same-size-rewrite"])
def test_truncation_rotation_and_compaction_preserve_immutable_evidence(
    settings, sdk, replacement
):
    recorder = collector(settings, sdk)
    drain(recorder)
    path = sdk / "events.jsonl"
    before = recorder.store.trails()["items"][0]
    if replacement == "truncate":
        write_log(path, [sdk_records()[0]])
        recorder.scan()
        write_log(path, sdk_records())
    elif replacement == "replace":
        path.rename(sdk / "events.previous.jsonl")
        write_log(path, sdk_records())
    else:
        original = path.read_bytes()
        changed = original.replace(b"Hello ", b"Hallo ")
        assert len(changed) == len(original)
        stamp = path.stat()
        path.write_bytes(changed)
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    drain(recorder)
    after = recorder.store.trail(before["trail_id"])
    assert after["request_count"] == before["request_count"]
    assert after["event_count"] == before["event_count"]
    assert not recorder.state.errors


def test_rotated_unread_tail_is_drained_before_current_log(settings, sdk, monkeypatch):
    monkeypatch.setattr("sitrails.sdk_tail.MAX_BATCH_RECORDS", 2)
    recorder = collector(settings, sdk)
    recorder.scan()
    path = sdk / "events.jsonl"
    path.rename(sdk / "events.previous.jsonl")
    records = [sdk_records()[0], record("user.message", {"content": "After rotation"}, 9)]
    write_log(path, records)
    drain(recorder)
    trail = recorder.store.trails()["items"][0]
    exported = recorder.store.export(trail["trail_id"])
    assert any(event["kind"] == "tool.completed" for event in exported["events"])
    assert any(event["attributes"].get("original_event_id") == "event-9"
               for event in exported["events"])
    assert trail["request_count"] == 2
    assert not recorder.state.errors


def test_oversized_record_is_drained_in_bounded_batches_with_explicit_gap(
    settings, sdk, monkeypatch
):
    monkeypatch.setattr("sitrails.sdk_tail.MAX_RECORD_BYTES", 512)
    monkeypatch.setattr("sitrails.sdk_tail.MAX_BATCH_BYTES", 1024)
    path = sdk / "events.jsonl"
    write_log(path, [sdk_records()[0]])
    with path.open("a") as handle:
        handle.write(json.dumps(record("user.message", {"content": CANARY * 1000}, 1)) + "\n")
        handle.write(json.dumps(record("user.message", {"content": "Recovered input"}, 9)) + "\n")
    recorder = collector(settings, sdk, content=False)
    for _ in range(200):
        recorder.scan()
        assert recorder._tailer.bytes_read <= 1024
        if not recorder.state.backlog_files:
            break
    else:
        pytest.fail("Oversized record was not drained")
    trail = recorder.store.trails()["items"][0]
    exported = recorder.store.export(trail["trail_id"])
    assert trail["request_count"] == 1
    assert sum(event["kind"] == "capture.gap" for event in exported["events"]) == 1
    assert recorder.state.status == "degraded"
    assert "SDK capture gaps" in recorder.state.errors[0]
    assert CANARY not in json.dumps(exported)
    resumed = collector(settings, sdk, content=False)
    resumed.scan()
    assert resumed.store.trail(trail["trail_id"])["event_count"] == trail["event_count"]


def test_cursor_and_evidence_rollback_together_on_storage_failure(settings, sdk, monkeypatch):
    recorder = collector(settings, sdk)
    real = Store._checkpoint

    def fail(db, checkpoint):
        real(db, checkpoint)
        raise sqlite3.OperationalError("synthetic failure before commit")

    with monkeypatch.context() as patch:
        patch.setattr(Store, "_checkpoint", staticmethod(fail))
        recorder.scan()
    assert recorder.state.status == "degraded"
    assert recorder.store.source_checkpoint(checkpoint_key(sdk / "events.jsonl")) is None
    assert recorder.store.trails()["total"] == 0
    recorder.scan()
    assert recorder.state.status == "watching"
    assert recorder.store.trails()["items"][0]["request_count"] == 1


def test_malformed_complete_record_does_not_advance_cursor_and_can_recover(settings, sdk):
    recorder = collector(settings, sdk)
    recorder.scan()
    path = sdk / "events.jsonl"
    checkpoint = recorder.store.source_checkpoint(checkpoint_key(path))
    good = path.read_bytes()
    with path.open("ab") as handle:
        handle.write(b'{"content":"synthetic-private-invalid"}\xff\n')
    recorder.scan()
    assert recorder.state.status == "degraded"
    assert "synthetic-private-invalid" not in json.dumps(recorder.disclosure())
    assert recorder.store.source_checkpoint(checkpoint_key(path)) == checkpoint
    path.write_bytes(good)
    recorder.scan()
    assert recorder.state.status == "watching"


@pytest.mark.parametrize("content", [True, False])
@pytest.mark.parametrize("retain", [True, False])
def test_completed_sdk_turn_reaches_agent_glass_in_one_poll(settings, sdk, content, retain):
    Store(settings.home).save_preferences({"audit_trails_enabled": retain})
    glass = AgentGlass(content, settings.max_body_bytes)
    recorder = collector(settings, sdk, content=content, glass=glass)
    recorder.scan()
    sessions = glass.snapshot()["sessions"]
    assert len(sessions) == 1
    session = sessions[0]
    assert session["agent"] == "Copilot SDK"
    assert session["status"] == "ok"
    assert session["active_requests"] == 0
    payload = session["items"][-1]["payload"]
    if content:
        assert payload["input"] == "Hello [REDACTED]"
        assert "I will call a tool" in payload["response"]
        assert payload["tools"] == [{
            "call_id": "call-1", "name": "read_file", "status": "ok",
            "timestamp_precision": "event",
            "started_at": "2026-10-04T17:00:04+00:00",
            "completed_at": "2026-10-04T17:00:05+00:00", "duration_ms": 1000.0,
            "arguments": {"path": "auth.py"},
            "result": {"content": "reported tool output"}, "error": None,
        }]
    else:
        assert "input" not in payload and "response" not in payload
        assert "tools" not in payload
    assert CANARY not in json.dumps(session)
    before = glass.snapshot()
    recorder.scan()
    assert glass.snapshot() == before
    with (sdk / "events.jsonl").open("a") as handle:
        records = [
            record("user.message", {"content": "Fast follow-up"}, 20),
            record("assistant.turn_start", {"turnId": "turn-2"}, 21, "event-20"),
            record("assistant.message", {"content": "Finished quickly"}, 22, "event-21"),
            record("assistant.turn_end", {"turnId": "turn-2"}, 23, "event-22"),
        ]
        handle.write("".join(json.dumps(item) + "\n" for item in records))
    recorder.scan()
    updated = glass.snapshot()["sessions"][0]
    assert updated["status"] == "ok" and updated["active_requests"] == 0
    assert len(updated["items"]) == len(session["items"]) + 1
    if content:
        assert updated["items"][-1]["payload"]["input"] == "Fast follow-up"
        assert updated["items"][-1]["payload"]["response"] == "Finished quickly"


def test_sdk_collector_supports_temporary_store(settings, sdk):
    from sitrails.storage import TemporaryStore

    store = TemporaryStore()
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = CopilotCollector(
        sdk, store, True, settings.max_body_bytes, on_session_update=glass.sync_copilot,
    )
    try:
        drain(recorder)
        assert not recorder.state.errors
        assert store.trails()["total"] == 1
        assert glass.snapshot()["sessions"][0]["title"] == "Hello [REDACTED]"
    finally:
        store.close()


def test_retention_off_sdk_trails_are_temporary_and_not_reimported(settings, sdk):
    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    drain(recorder)
    assert not recorder.state.errors
    assert recorder.store.trails()["total"] == 1
    assert glass.snapshot()["sessions"][0]["title"] == "Hello [REDACTED]"
    with sqlite3.connect(recorder.store.db) as db:
        assert db.execute("SELECT count(*) FROM trails").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    assert not list(recorder.store.objects.path.iterdir())

    restarted = collector(settings, sdk, glass=AgentGlass(True, settings.max_body_bytes))
    restarted.scan()
    assert restarted.store.trails()["total"] == 0


def test_temporary_sdk_checkpoint_failure_rolls_back_evidence(settings, sdk, monkeypatch):
    from sitrails.storage import TemporaryStore

    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    recorder = collector(settings, sdk)

    def fail(db, checkpoint):
        raise sqlite3.OperationalError("synthetic checkpoint failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            TemporaryStore, "_write_durable_checkpoint", staticmethod(fail), raising=False,
        )
        recorder.scan()
    assert recorder.state.status == "degraded"
    assert recorder.store.source_checkpoint(checkpoint_key(sdk / "events.jsonl")) is None
    assert recorder.store.trails()["total"] == 0
    assert recorder.store._temporary.objects.usage_bytes == 0
    assert not recorder.store._temporary._session_secrets
    recorder.scan()
    assert recorder.state.status == "watching"
    assert recorder.store.trails()["total"] == 1


def test_sdk_tool_context_survives_separate_start_and_completion_batches(settings, sdk):
    path = sdk / "events.jsonl"
    records = sdk_records()
    records[4]["data"]["arguments"]["api_key"] = CANARY
    records[5]["data"]["result"]["api_key"] = CANARY
    write_log(path, records[:5])
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    recorder.scan()
    started = glass.snapshot()["sessions"][0]["items"][-1]["payload"]["tools"][0]
    assert started["status"] == "active"
    assert started["arguments"] == {"path": "auth.py", "api_key": "[REDACTED]"}
    assert CANARY not in repr(next(iter(glass.sessions.values())).sdk_tools)
    with path.open("a") as handle:
        handle.write("".join(json.dumps(item) + "\n" for item in records[5:]))
    recorder.scan()
    completed = glass.snapshot()["sessions"][0]["items"][-1]["payload"]["tools"][0]
    assert completed["status"] == "ok"
    assert completed["started_at"] == started["started_at"]
    assert completed["duration_ms"] == 1000.0
    assert completed["arguments"] == {"path": "auth.py", "api_key": "[REDACTED]"}
    assert completed["result"] == {
        "content": "reported tool output", "api_key": "[REDACTED]",
    }
    assert CANARY not in json.dumps(glass.snapshot())
    assert len(glass.clear_completed()) == 1
    assert not glass.sessions


def test_live_sdk_preview_survives_bounded_batches_and_restart(settings, sdk, monkeypatch):
    monkeypatch.setattr("sitrails.sdk_tail.MAX_BATCH_RECORDS", 2)
    path = sdk / "events.jsonl"
    records = [item for item in sdk_records() if item["type"] != "assistant.turn_end"]
    write_log(path, records)
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    drain(recorder)
    preview = glass.snapshot()["sessions"][0]
    assert preview["status"] == "active"
    assert preview["title"] == "Hello [REDACTED]"
    assert "I will call a tool" in json.dumps(preview)
    new_glass = AgentGlass(True, settings.max_body_bytes)
    resumed = collector(settings, sdk, glass=new_glass)
    resumed.scan()
    assert new_glass.snapshot()["sessions"][0]["title"] == "Hello [REDACTED]"
    with path.open("a") as handle:
        handle.write(json.dumps(record("assistant.turn_end", {"turnId": "turn-1"}, 9)) + "\n")
    resumed.scan()
    assert new_glass.snapshot()["sessions"][0]["status"] == "ok"


def test_sdk_live_preview_without_retention_stays_in_memory(settings, sdk, monkeypatch):
    monkeypatch.setattr("sitrails.sdk_tail.MAX_BATCH_RECORDS", 2)
    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    records = sdk_records()
    records[1]["data"]["content"] = "Synthetic private input"
    write_log(sdk / "events.jsonl", records)
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    drain(recorder)

    session = glass.snapshot()["sessions"][0]
    payload = session["items"][-1]["payload"]
    assert payload["input"] == "Synthetic private input"
    assert "I will call a tool" in payload["response"]
    assert payload["tools"][0]["status"] == "ok"
    assert recorder.store.trails()["total"] == 1
    with sqlite3.connect(recorder.store.db) as db:
        assert db.execute("SELECT count(*) FROM trails").fetchone()[0] == 0
    assert all(
        b"Synthetic private input" not in file.read_bytes()
        for file in settings.home.rglob("*") if file.is_file()
    )
    assert recorder._tailer._live_bytes <= settings.max_body_bytes
    assert len(recorder._tailer._live_events) <= 256

    new_glass = AgentGlass(True, settings.max_body_bytes)
    resumed = collector(settings, sdk, glass=new_glass)
    resumed.scan()
    assert new_glass.snapshot()["sessions"] == []


@pytest.mark.parametrize("content", [True, False])
@pytest.mark.parametrize("redaction", [True, False])
def test_sdk_live_preview_keeps_temporary_context_after_retention_resumes(
    settings, sdk, content, redaction
):
    preferences = {"audit_trails_enabled": False, "redaction_enabled": redaction}
    Store(settings.home).save_preferences(preferences)
    path = sdk / "events.jsonl"
    records = sdk_records()
    records[1]["data"]["content"] = f"Synthetic temporary request {CANARY}"
    write_log(path, records[:5])
    glass = AgentGlass(content, settings.max_body_bytes)
    recorder = collector(settings, sdk, content=content, glass=glass)
    drain(recorder)
    assert not recorder.state.errors
    assert glass.snapshot()["sessions"][0]["status"] == "active"

    resumed = CopilotCollector(
        sdk, recorder.store, content, settings.max_body_bytes,
        on_session_update=glass.sync_copilot,
    )
    recorder.store.save_preferences({**preferences, "audit_trails_enabled": True})
    resumed_records = records[5:]
    for index, item in enumerate(resumed_records):
        item["timestamp"] = (datetime.now(UTC) + timedelta(seconds=index + 1)).isoformat()
    with path.open("a") as handle:
        handle.write("".join(json.dumps(item) + "\n" for item in resumed_records))
    drain(resumed)
    assert not resumed.state.errors

    session = glass.snapshot()["sessions"][0]
    assert session["status"] == "ok"
    assert session["active_requests"] == 0
    payload = session["items"][-1]["payload"]
    if content:
        assert payload["input"] == "Synthetic temporary request [REDACTED]"
        assert "I will call a tool" in payload["response"]
        assert payload["tools"][0]["arguments"] == {"path": "auth.py"}
        assert payload["tools"][0]["result"] == {"content": "reported tool output"}
    else:
        assert "input" not in payload and "response" not in payload and "tools" not in payload

    with sqlite3.connect(recorder.store.db) as db:
        saved = db.execute("SELECT envelope FROM events").fetchall()
    assert saved
    assert "Synthetic temporary request" not in json.dumps(saved)
    assert all(
        b"Synthetic temporary request" not in file.read_bytes()
        for file in settings.home.rglob("*") if file.is_file()
    )

    fresh_glass = AgentGlass(content, settings.max_body_bytes)
    fresh = CopilotCollector(
        sdk, recorder.store, content, settings.max_body_bytes,
        on_session_update=fresh_glass.sync_copilot,
    )
    fresh.scan()
    assert not fresh.state.errors
    assert fresh_glass.snapshot()["sessions"][0]["items"][-1]["payload"] == payload

    restarted_glass = AgentGlass(content, settings.max_body_bytes)
    restarted = collector(settings, sdk, content=content, glass=restarted_glass)
    restarted.scan()
    assert not restarted.state.errors
    assert "Synthetic temporary request" not in json.dumps(restarted_glass.snapshot())


def test_sdk_resumed_preview_prefers_saved_payload_over_temporary_metadata(settings, sdk):
    path = sdk / "events.jsonl"
    records = sdk_records()[:3]
    write_log(path, records)
    store = Store(settings.home)
    first = CopilotCollector(sdk, store, True, settings.max_body_bytes)
    drain(first)
    assert not first.state.errors
    store.save_preferences({"audit_trails_enabled": False})
    temporary = CopilotCollector(sdk, store, False, settings.max_body_bytes)
    drain(temporary)
    assert not temporary.state.errors
    assert store._temporary is not None
    with store._temporary.connection() as db:
        assert db.execute(
            "SELECT count(*) FROM events WHERE kind='user.message'"
        ).fetchone()[0] == 1
    glass = AgentGlass(True, settings.max_body_bytes)
    resumed = CopilotCollector(
        sdk, store, True, settings.max_body_bytes, on_session_update=glass.sync_copilot,
    )
    store.save_preferences({"audit_trails_enabled": True})
    drain(resumed)
    assert not resumed.state.errors
    assert glass.snapshot()["sessions"][0]["items"][-1]["payload"]["input"] == "Hello [REDACTED]"


def test_sdk_resumed_preview_uses_temporary_payload_for_saved_metadata(settings, sdk):
    path = sdk / "events.jsonl"
    write_log(path, sdk_records()[:3])
    store = Store(settings.home)
    first = CopilotCollector(sdk, store, False, settings.max_body_bytes)
    drain(first)
    assert not first.state.errors
    with store.connection() as db:
        row = db.execute(
            "SELECT envelope FROM events WHERE kind='user.message'"
        ).fetchone()
    assert json.loads(row["envelope"])["payload_ref"] is None
    store.save_preferences({"audit_trails_enabled": False})
    temporary = CopilotCollector(sdk, store, True, settings.max_body_bytes)
    drain(temporary)
    assert not temporary.state.errors
    glass = AgentGlass(True, settings.max_body_bytes)
    resumed = CopilotCollector(
        sdk, store, True, settings.max_body_bytes, on_session_update=glass.sync_copilot,
    )
    store.save_preferences({"audit_trails_enabled": True})
    drain(resumed)
    assert not resumed.state.errors
    assert glass.snapshot()["sessions"][0]["items"][-1]["payload"]["input"] == "Hello [REDACTED]"
    with store.connection() as db:
        row = db.execute("SELECT envelope FROM events WHERE kind='user.message'").fetchone()
    assert json.loads(row["envelope"])["payload_ref"] is None


def test_sdk_resumed_mixed_preview_keeps_bounded_active_context(settings, sdk):
    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    records = sdk_records()[:3]
    for index in range(300):
        item = record("assistant.message", {"content": "Synthetic response"}, 3, "event-2")
        item["id"] = f"synthetic-response-{index}"
        records.append(item)
    path = sdk / "events.jsonl"
    write_log(path, records)
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    drain(recorder)
    assert not recorder.state.errors
    recorder.store.save_preferences({"audit_trails_enabled": True})
    extra = record("assistant.message", {"content": "Saved continuation"}, 4, "event-2")
    extra["timestamp"] = (datetime.now(UTC) + timedelta(seconds=1)).isoformat()
    with path.open("a") as handle:
        handle.write(json.dumps(extra) + "\n")
    drain(recorder)
    assert not recorder.state.errors
    session = glass.snapshot()["sessions"][0]
    assert session["truncated"]
    assert session["status"] == "active"
    assert session["items"][-1]["payload"]["input"] == "Hello [REDACTED]"
    assert "Saved continuation" in session["items"][-1]["payload"]["response"]


def test_sdk_live_preview_with_out_of_order_timestamps(settings, sdk):
    path = sdk / "events.jsonl"
    records = sdk_records()
    write_log(path, records[:2])
    glass = AgentGlass(True, settings.max_body_bytes)
    batches = []

    def update(batch):
        batches.append(batch)
        glass.sync_copilot(batch)

    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    recorder = CopilotCollector(
        sdk, Store(settings.home), True, settings.max_body_bytes, on_session_update=update,
    )
    drain(recorder)
    assert not recorder.state.errors
    for index, item in enumerate(records[2:5]):
        item["timestamp"] = (datetime.now(UTC) + timedelta(seconds=[2, 4, 3][index])).isoformat()
    with path.open("a") as handle:
        handle.write("".join(json.dumps(item) + "\n" for item in records[2:5]))
    drain(recorder)
    assert not recorder.state.errors
    recorder.store.save_preferences({"audit_trails_enabled": True})
    for index, item in enumerate(records[5:]):
        item["timestamp"] = (datetime.now(UTC) + timedelta(seconds=index + 5)).isoformat()
    with path.open("a") as handle:
        handle.write("".join(json.dumps(item) + "\n" for item in records[5:]))
    drain(recorder)
    assert not recorder.state.errors
    original_ids = [
        event.attributes.get("original_event_id") for event, _ in batches[-1].events
        if event.attributes.get("original_event_id")
    ]
    assert original_ids == [item["id"] for item in records[:7]]
    session = glass.snapshot()["sessions"][0]
    assert session["status"] == "ok"
    payload = session["items"][-1]["payload"]
    assert payload["input"] == "Hello [REDACTED]"
    assert payload["response"] == "I will call a tool"
    assert len(payload["tools"]) == 1
    assert payload["tools"][0]["arguments"] == {"path": "auth.py"}
    assert payload["tools"][0]["result"] == {"content": "reported tool output"}


def test_sdk_continues_saved_turn_while_retention_is_disabled(settings, sdk):
    path = sdk / "events.jsonl"
    records = sdk_records()
    write_log(path, records[:2])
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    drain(recorder)
    assert not recorder.state.errors
    recorder.store.save_preferences({"audit_trails_enabled": False})
    for index, item in enumerate(records[2:5]):
        item["timestamp"] = (datetime.now(UTC) + timedelta(seconds=index + 1)).isoformat()
    with path.open("a") as handle:
        handle.write("".join(json.dumps(item) + "\n" for item in records[2:5]))
    drain(recorder)
    assert not recorder.state.errors
    with recorder.store.review_connection() as db:
        assert db.execute(
            "SELECT count(*) FROM relationships r JOIN events a "
            "ON a.event_id=r.source_event_id JOIN events b ON b.event_id=r.target_event_id "
            "WHERE json_extract(a.envelope,'$.attributes.original_event_id')='event-2' "
            "AND json_extract(b.envelope,'$.attributes.original_event_id')='event-1'"
        ).fetchone()[0] == 1
    recorder.store.save_preferences({"audit_trails_enabled": True})
    for index, item in enumerate(records[5:]):
        item["timestamp"] = (datetime.now(UTC) + timedelta(seconds=index + 5)).isoformat()
    with path.open("a") as handle:
        handle.write("".join(json.dumps(item) + "\n" for item in records[5:]))
    drain(recorder)
    assert not recorder.state.errors
    payload = glass.snapshot()["sessions"][0]["items"][-1]["payload"]
    assert payload["input"] == "Hello [REDACTED]"
    assert payload["response"] == "I will call a tool"
    assert payload["tools"][0]["result"] == {"content": "reported tool output"}
    with recorder.store.connection() as db:
        assert db.execute(
            "SELECT count(*) FROM events WHERE "
            "json_extract(envelope,'$.attributes.original_event_id') IN "
            "('event-2','event-3','event-4')"
        ).fetchone()[0] == 0


def test_sdk_resumed_mixed_preview_obeys_combined_payload_budget(settings, sdk):
    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    path = sdk / "events.jsonl"
    records = sdk_records()[:3]
    records[1]["data"]["content"] = "a" * 700
    write_log(path, records)
    batches = []
    recorder = CopilotCollector(
        sdk, Store(settings.home), True, 1024, on_session_update=batches.append,
    )
    drain(recorder)
    assert not recorder.state.errors
    recorder.store.save_preferences({"audit_trails_enabled": True})
    extra = record("assistant.message", {"content": "b" * 700}, 3, "event-2")
    extra["timestamp"] = (datetime.now(UTC) + timedelta(seconds=1)).isoformat()
    with path.open("a") as handle:
        handle.write(json.dumps(extra) + "\n")
    drain(recorder)
    assert not recorder.state.errors
    live = batches[-1]
    assert live.truncated
    assert sum(len(canonical(payload)) for _, payload in live.events) <= 1024
    assert any(event.kind == "user.message" and payload for event, payload in live.events)
    assert any(event.kind == "assistant.message" and payload is None
               for event, payload in live.events)


def test_sdk_resumed_preview_does_not_restore_discarded_temporary_evidence(settings, sdk):
    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    path = sdk / "events.jsonl"
    records = sdk_records()
    records[1]["data"]["content"] = "Discarded synthetic input"
    write_log(path, records[:5])
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    drain(recorder)
    assert not recorder.state.errors
    recorder.store.save_preferences({"audit_trails_enabled": True})
    recorder.store.close_temporary()
    fresh_glass = AgentGlass(True, settings.max_body_bytes)
    recorder.on_session_update = fresh_glass.sync_copilot
    for index, item in enumerate(records[5:]):
        item["timestamp"] = (datetime.now(UTC) + timedelta(seconds=index + 1)).isoformat()
    with path.open("a") as handle:
        handle.write("".join(json.dumps(item) + "\n" for item in records[5:]))
    drain(recorder)
    assert not recorder.state.errors
    assert "Discarded synthetic input" not in json.dumps(fresh_glass.snapshot())


def test_sdk_live_preview_without_retention_is_bounded(settings, sdk):
    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    records = [sdk_records()[0]]
    for index in range(300):
        item = record("user.message", {"content": f"Synthetic request {index}"}, 1)
        item["id"] = f"bounded-{index}"
        records.append(item)
    write_log(sdk / "events.jsonl", records)
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    drain(recorder)

    assert len(recorder._tailer._live_events) <= 256
    assert recorder._tailer._live_bytes <= settings.max_body_bytes
    session = glass.snapshot()["sessions"][0]
    assert session["truncated"] is True
    assert session["items"][-1]["payload"]["input"] == "Synthetic request 299"
    assert recorder.store.trails()["total"] == 1
    with sqlite3.connect(recorder.store.db) as db:
        assert db.execute("SELECT count(*) FROM trails").fetchone()[0] == 0


def test_capture_policy_change_replays_bounded_history_for_payload_recovery(settings, sdk):
    first = collector(settings, sdk, content=False)
    first.scan()
    trail = first.store.trails()["items"][0]
    assert not first.store.export(trail["trail_id"])["payloads"]
    resumed = collector(settings, sdk, content=True)
    drain(resumed)
    exported = resumed.store.export(trail["trail_id"])
    assert exported["trail"]["request_count"] == 1
    assert any(event["kind"] == "capture.payload" for event in exported["events"])
    assert CANARY not in json.dumps(exported)


def test_symlink_and_nonregular_sdk_sources_are_rejected(settings, sdk, tmp_path):
    path = sdk / "events.jsonl"
    recorder = collector(settings, sdk)
    path.unlink()
    elsewhere = tmp_path / "other"
    elsewhere.write_text("must not read this source")
    path.symlink_to(elsewhere)
    recorder.scan()
    assert recorder.state.status == "degraded"
    assert "Symlinked" in recorder.state.errors[0]
    if os.name != "nt":
        path.unlink()
        os.mkfifo(path)
        recorder.scan()
        assert recorder.state.status == "degraded"
        assert "regular file" in recorder.state.errors[0]


def test_independent_new_session_after_replacement_is_a_new_trail(settings, sdk):
    recorder = collector(settings, sdk)
    recorder.scan()
    records = sdk_records()
    records[0]["data"]["sessionId"] = str(uuid4())
    path = sdk / "events.jsonl"
    path.unlink()
    write_log(path, records)
    recorder.scan()
    assert recorder.store.trails()["total"] == 2
    assert not recorder.state.errors


def test_duplicate_record_id_across_batches_is_explicit_and_does_not_advance(settings, sdk):
    recorder = collector(settings, sdk)
    drain(recorder)
    path = sdk / "events.jsonl"
    checkpoint = recorder.store.source_checkpoint(checkpoint_key(path))
    with path.open("a") as handle:
        handle.write(json.dumps(sdk_records()[1]) + "\n")
    recorder.scan()
    assert "Duplicate SDK event ID" in recorder.state.errors[0]
    assert recorder.store.source_checkpoint(checkpoint_key(path)) == checkpoint
    assert recorder.store.trails()["items"][0]["request_count"] == 1


def test_normalized_event_batches_obey_strict_limit(settings, sdk):
    path = sdk / "events.jsonl"
    records = [sdk_records()[0]]
    for index in range(1, 7):
        records.append(record("session.shutdown", {
            "modelMetrics": {
                f"model-{model}": {"usage": {"inputTokens": model, "outputTokens": 1}}
                for model in range(200)
            }
        }, index))
    write_log(path, records)
    recorder = collector(settings, sdk)
    previous = 0
    for _ in range(10):
        recorder.scan()
        assert recorder.state.imported_events - previous <= 1000
        previous = recorder.state.imported_events
        assert not recorder.state.errors
        if not recorder.state.backlog_files:
            break
    else:
        pytest.fail("Normalized batches did not complete")
    assert previous == 1 + 6 * 201


def test_missing_rotated_backlog_is_disclosed_as_capture_gap(settings, sdk, monkeypatch):
    monkeypatch.setattr("sitrails.sdk_tail.MAX_BATCH_RECORDS", 2)
    recorder = collector(settings, sdk)
    recorder.scan()
    path = sdk / "events.jsonl"
    replacement = sdk / "new.jsonl"
    write_log(replacement, [sdk_records()[0]])
    replacement.replace(path)
    drain(recorder)
    trail = recorder.store.trails()["items"][0]
    gaps = [event for event in recorder.store.export(trail["trail_id"])["events"]
            if event["kind"] == "capture.gap"]
    assert len(gaps) == 1
    assert "Unread prior SDK tail unavailable" in gaps[0]["attributes"]["reason"]
    assert recorder.state.status == "degraded"


def test_commit_before_live_callback_failure_is_rehydrated_without_duplicate_imports(
    settings, sdk
):
    path = sdk / "events.jsonl"
    write_log(path, [item for item in sdk_records() if item["type"] != "assistant.turn_end"])
    recorder = collector(settings, sdk)

    def fail(batch):
        raise ValueError("synthetic callback failure")

    recorder.on_session_update = fail
    recorder.scan()
    assert recorder.state.status == "degraded"
    checkpoint = recorder.store.source_checkpoint(checkpoint_key(path))
    assert checkpoint["offset"] == path.stat().st_size
    before = recorder.state.imported_events
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder.on_session_update = glass.sync_copilot
    recorder.scan()
    assert recorder.state.imported_events == before
    assert glass.snapshot()["sessions"][0]["status"] == "active"
    assert recorder.state.status == "watching"


def test_idle_cursor_does_not_rewrite_storage(settings, sdk, monkeypatch):
    recorder = collector(settings, sdk)
    recorder.scan()
    monkeypatch.setattr(
        Store, "_checkpoint",
        staticmethod(lambda *args: pytest.fail("Idle cursor must not be written again")),
    )
    recorder.scan()
    assert recorder.state.status == "watching"


def test_oversized_partial_record_can_resume_draining_after_restart(settings, sdk, monkeypatch):
    monkeypatch.setattr("sitrails.sdk_tail.MAX_RECORD_BYTES", 512)
    monkeypatch.setattr("sitrails.sdk_tail.MAX_BATCH_BYTES", 1024)
    path = sdk / "events.jsonl"
    write_log(path, [sdk_records()[0]])
    with path.open("a") as handle:
        handle.write("x" * 3000)
    recorder = collector(settings, sdk)
    drain(recorder)
    checkpoint = recorder.store.source_checkpoint(checkpoint_key(path))
    assert checkpoint["discarding"] is not None
    with path.open("a") as handle:
        handle.write("\n" + json.dumps(record("user.message", {"content": "After gap"}, 9)) + "\n")
    resumed = collector(settings, sdk)
    drain(resumed)
    trail = resumed.store.trails()["items"][0]
    assert trail["request_count"] == 1
    assert sum(event["kind"] == "capture.gap"
               for event in resumed.store.export(trail["trail_id"])["events"]) == 1


def test_elapsed_time_budget_stops_between_records_and_resumes(settings, sdk, monkeypatch):
    ticks = iter([0.0, 0.1, 1.1])
    recorder = collector(settings, sdk)
    with monkeypatch.context() as patch:
        patch.setattr("sitrails.sdk_tail.time", SimpleNamespace(monotonic=lambda: next(ticks)))
        recorder.scan()
    assert recorder.state.status == "catching_up"
    assert recorder.state.imported_events == 1
    drain(recorder)
    assert recorder.store.trails()["items"][0]["request_count"] == 1


def test_in_place_truncation_during_catchup_reports_unavailable_tail(settings, sdk, monkeypatch):
    monkeypatch.setattr("sitrails.sdk_tail.MAX_BATCH_RECORDS", 2)
    recorder = collector(settings, sdk)
    recorder.scan()
    write_log(sdk / "events.jsonl", [sdk_records()[0]])
    drain(recorder)
    trail = recorder.store.trails()["items"][0]
    assert any(event["kind"] == "capture.gap"
               for event in recorder.store.export(trail["trail_id"])["events"])
    assert recorder.state.status == "degraded"


def test_rotation_can_continue_known_session_without_start_record(settings, sdk):
    recorder = collector(settings, sdk)
    drain(recorder)
    path = sdk / "events.jsonl"
    path.rename(sdk / "old.jsonl")
    write_log(path, [
        record("user.message", {"content": "Continued session"}, 9),
        record("assistant.turn_start", {"turnId": "new-turn"}, 10),
    ])
    recorder.scan()
    assert not recorder.state.errors
    trail = recorder.store.trails()["items"][0]
    assert trail["request_count"] == 2 and trail["status"] == "active"


def test_long_active_preview_is_bounded_and_marked_truncated(settings, sdk):
    path = sdk / "events.jsonl"
    records = [item for item in sdk_records() if item["type"] != "assistant.turn_end"]
    for index in range(300):
        item = record("assistant.message", {"content": "Current response"}, 9)
        item["id"] = f"response-{index}"
        records.append(item)
    write_log(path, records)
    glass = AgentGlass(True, settings.max_body_bytes)
    recorder = collector(settings, sdk, glass=glass)
    drain(recorder)
    preview = glass.snapshot()["sessions"][0]
    assert preview["status"] == "active"
    assert preview["title"] == "Hello [REDACTED]"
    assert preview["truncated"]
    assert recorder.store.trails()["items"][0]["event_count"] > 300
