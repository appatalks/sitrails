from __future__ import annotations

import asyncio
import json
import os
import shutil
import sqlite3
import subprocess
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import httpx
import pytest
from fastapi import Request

from sitrails.agent_glass import AgentGlass
from sitrails.app import create_app
from sitrails.capture import identified
from sitrails.models import AlertQuery
from sitrails.pi import PiCollector, normalize, read_session
from sitrails.pi_stream import PiLiveReceiver, install_extension, preview_text
from sitrails.storage import Store, canonical


def write_records(path, records):
    with path.open("ab") as handle:
        for record in records:
            handle.write((json.dumps(record) + "\n").encode())


def node_environment(home):
    environment = {
        "PATH": os.environ.get("PATH", ""), "HOME": str(home), "SITRAILS_HOME": str(home),
        "TEST_SESSION_PATH": str(home / "synthetic-session.jsonl"),
    }
    if "SystemRoot" in os.environ:
        environment["SystemRoot"] = os.environ["SystemRoot"]
    return environment


def test_pi_stream_preview_masks_split_credentials():
    parts = ["Prefix sk-", "Synthetic", "Credential", "1234567890", " completed"]
    accumulated = ""
    secret = "".join(parts)[len("Prefix "):-len(" completed")]
    for part in parts:
        accumulated += part
        assert secret not in preview_text(accumulated, complete=False)
    assert "[REDACTED]" in preview_text(accumulated, complete=True)


def test_pi_stream_preview_holds_an_unfinished_token():
    assert preview_text("First sec", complete=False) == "First "
    assert preview_text("First second ", complete=False) == "First second "
    assert preview_text("First second", complete=True) == "First second"


def test_pi_stream_preview_does_not_expose_incomplete_private_key():
    body = "SYNTHETICKEYBODYONLY"
    partial = "Safe text\n-----BEGIN PRIVATE KEY-----\n" + body + "\n"
    assert body not in preview_text(partial, complete=False)
    assert body not in preview_text(partial, complete=True)
    complete = partial + "-----END PRIVATE KEY-----\n"
    assert body not in preview_text(complete, complete=True)
    assert "Safe text" in preview_text(complete, complete=True)


def test_pi_saved_entry_identity_is_stable_when_normalized_independently(settings, pi_source):
    _, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    complete, _ = normalize(path, records, True, settings.max_body_bytes)
    for entry in records[1:]:
        partial, _ = normalize(path, [records[0], entry], True, settings.max_body_bytes)
        expected = {
            event.event_id for event, _ in complete.events
            if event.attributes.get("original_event_id") == entry["id"]
        }
        assert {event.event_id for event, _ in partial.events} == expected


@pytest.mark.parametrize("capture_content", [True, False])
@pytest.mark.parametrize("retain", [True, False])
def test_pi_reported_usage_is_counted_once_with_cache_tokens(
    settings, pi_source, capture_content, retain,
):
    from sitrails.models import MonitoringQuery
    from sitrails.monitoring import Monitoring

    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[2]["message"]["usage"] = {
        "input": 10, "output": 5, "cacheRead": 3, "cacheWrite": 2,
        "reasoning": 1, "totalTokens": 20,
    }
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = PiCollector(store, capture_content, settings.max_body_bytes, root=root)
    collector.scan()
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["responses"] == 1
    assert report["summary"]["reported_input_tokens"] == 15
    assert report["summary"]["reported_output_tokens"] == 5
    assert report["summary"]["reported_total_tokens"] == 20
    assert report["models"][0]["cached_input_tokens"] == 3


@pytest.mark.parametrize("bad_value", [-1, True, "invalid", 21])
def test_pi_invalid_usage_is_reported_without_inventing_totals(settings, pi_source, bad_value):
    from sitrails.models import MonitoringQuery
    from sitrails.monitoring import Monitoring

    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[2]["message"]["usage"] = {
        "input": 10, "output": 5, "cacheRead": 3, "cacheWrite": 2, "totalTokens": bad_value,
    }
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    store = Store(settings.home)
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    report = Monitoring(store).report(MonitoringQuery())
    assert collector.status == "watching"
    assert report["summary"]["invalid_usage_records"] == 1
    assert report["summary"]["reported_total_tokens"] is None


@pytest.mark.parametrize("capture_content", [True, False])
def test_pi_live_preview_replaces_itself_and_masks_split_secret(capture_content):
    glass = AgentGlass(capture_content, 4096)
    trail_id, message_id = uuid4(), uuid4()
    started = datetime(2026, 1, 1, tzinfo=UTC)
    secret = "sk-" + "SyntheticCredential1234567890"
    glass.sync_pi_live(trail_id, message_id, started, "fixture", "Working sk-Synthetic",
                       running=True)
    initial = glass.snapshot()["sessions"][0]
    assert initial["status"] == "active"
    assert "sk-Synthetic" not in json.dumps(initial)
    cursor = glass.snapshot()["cursor"]
    glass.sync_pi_live(trail_id, message_id, started, "fixture", "Working " + secret + " done",
                       running=False, entry_id="saved-entry")
    session = glass.snapshot(cursor)["sessions"][0]
    assert session["status"] == "ok"
    snapshot = session["items"][-1]["payload"]
    assert snapshot["request_id"].startswith("pi:")
    assert snapshot["replaces_request_id"] == f"pi-live:{message_id}"
    assert secret not in json.dumps(glass.snapshot())
    assert ("[REDACTED]" in json.dumps(snapshot)) == capture_content


def test_pi_live_preview_rejects_oversized_content():
    glass = AgentGlass(True, 128)
    with pytest.raises(ValueError, match="limit"):
        glass.sync_pi_live(uuid4(), uuid4(), datetime(2026, 1, 1, tzinfo=UTC), "fixture",
                           "x" * 129, running=True)
    assert glass.snapshot()["sessions"] == []


def test_pi_live_preview_keeps_accepting_new_messages_after_its_bound(monkeypatch):
    monkeypatch.setattr("sitrails.agent_glass.MAX_PI_PREVIEW_ENTRIES", 2)
    glass = AgentGlass(True, 4096)
    trail_id = uuid4()
    started = datetime(2026, 1, 1, tzinfo=UTC)
    for index in range(3):
        glass.sync_pi_live(trail_id, uuid4(), started, "fixture", f"Response {index}",
                           running=False, entry_id=f"entry-{index}")
    session = glass.snapshot()["sessions"][0]
    assert session["truncated"] is True
    assert session["snapshot_limit_reached"] is False
    assert session["items"][-1]["payload"]["response"] == "Response 2"


def test_pi_live_preview_counts_overlapping_reported_messages():
    glass = AgentGlass(True, 4096)
    trail_id, first, second = uuid4(), uuid4(), uuid4()
    started = datetime(2026, 1, 1, tzinfo=UTC)
    for message in (first, second):
        glass.sync_pi_live(trail_id, message, started, "fixture", "Working ",
                           running=True)
    glass.sync_pi_live(trail_id, first, started, "fixture", "Done",
                       running=False, entry_id="entry-1")
    session = glass.snapshot()["sessions"][0]
    assert session["status"] == "active"
    assert session["active_requests"] == 1
    glass.sync_pi_live(trail_id, second, started, "fixture", "Done",
                       running=False, entry_id="entry-2")
    session = glass.snapshot()["sessions"][0]
    assert session["status"] == "ok"
    assert session["active_requests"] == 0


@pytest.mark.parametrize("retain", [True, False])
def test_pi_live_receiver_streams_and_imports_exact_saved_entry(settings, pi_source, retain):
    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    glass = AgentGlass(True, settings.max_body_bytes)
    collector = PiCollector(
        store, True, settings.max_body_bytes, root=root, on_session_update=glass.sync_pi,
    )
    receiver = PiLiveReceiver(collector, glass, settings.max_body_bytes)
    stream_id, message_id = str(uuid4()), str(uuid4())
    frame = {
        "version": 1, "type": "snapshot", "stream_id": stream_id, "sequence": 1,
        "session_id": records[0]["id"], "session_path": str(path),
        "session_started_at": records[0]["timestamp"], "message_id": message_id,
        "model": "fixture-model", "text": "Streaming output ", "running": True,
    }
    receiver.ingest(frame)
    session = glass.snapshot()["sessions"][0]
    assert session["status"] == "active"
    assert "Streaming output" in json.dumps(session)
    frame.update(type="entry", sequence=2, header=records[0], entry=records[2],
                 text="Checking.")
    receiver.ingest(frame)
    collector.scan()
    trail = store.trails()["items"][0]
    assert len(store.export(trail["trail_id"])["events"]) == 3
    frame.update(type="end", sequence=3, running=False, header=None, entry=None)
    receiver.ingest(frame)
    assert glass.snapshot()["sessions"][0]["status"] == "ok"


def test_pi_live_receiver_reports_sequence_gaps(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    frame = {
        "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 2,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"],
        "message_started_at": (datetime.now(UTC) + timedelta(seconds=1)).isoformat(),
        "message_id": str(uuid4()),
        "model": "fixture-model", "text": "Synthetic ", "running": True,
    }
    receiver.ingest(frame)
    assert receiver.disclosure()["status"] == "degraded"
    assert receiver.disclosure()["coverage_gaps"] == 1
    exported = store.export(store.trails()["items"][0]["trail_id"])
    assert store.trails()["items"][0]["error_count"] == 1
    assert any(event["kind"] == "capture.gap" for event in exported["events"])
    assert next(event["evidence"]["type"] for event in exported["events"]
                if event["kind"] == "capture.gap") == "observed"


def test_pi_extension_reported_gap_is_labeled_as_reported(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        AgentGlass(True, settings.max_body_bytes), settings.max_body_bytes,
    )
    receiver.ingest({
        "version": 1, "type": "gap", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "", "running": False,
    })
    exported = store.export(store.trails()["items"][0]["trail_id"])
    gap = next(event for event in exported["events"] if event["kind"] == "capture.gap")
    assert gap["evidence"]["type"] == "reported"


def test_pi_live_receiver_rejects_conflicting_identity_without_recording(settings, pi_source):
    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    store = Store(settings.home)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        AgentGlass(True, settings.max_body_bytes), settings.max_body_bytes,
    )
    with pytest.raises(ValueError, match="Conflicting"):
        receiver.ingest({
            "version": 1, "type": "entry", "stream_id": str(uuid4()), "sequence": 1,
            "session_id": records[0]["id"], "session_path": str(path),
            "session_started_at": records[0]["timestamp"], "message_id": str(uuid4()),
            "model": "fixture-model", "text": "Checking.", "running": True,
            "header": records[0], "entry": records[2], "entry_id": "different",
        })
    assert store.trails()["total"] == 0


def test_pi_live_error_is_recorded_and_reported_without_leaking_secret(settings, pi_source):
    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    entry = records[2]
    secret = "sk-" + "SyntheticCredential1234567890"
    entry["message"]["stopReason"] = "error"
    entry["message"]["errorMessage"] = "Synthetic failure " + secret
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(
            store, True, settings.max_body_bytes, root=root, on_session_update=glass.sync_pi,
        ),
        glass, settings.max_body_bytes,
    )
    frame = {
        "version": 1, "type": "entry", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": records[0]["id"], "session_path": str(path),
        "session_started_at": records[0]["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "Checking.", "running": True,
        "header": records[0], "entry": entry,
    }
    receiver.ingest(frame)
    frame.update(type="end", sequence=2, header=None, entry=None, entry_id=entry["id"],
                 running=False)
    receiver.ingest(frame)
    session = glass.snapshot()["sessions"][0]
    assert session["status"] == "error"
    assert "Synthetic failure" in json.dumps(session)
    assert secret not in json.dumps(session)
    exported = store.export(store.trails()["items"][0]["trail_id"])
    assert store.trails()["items"][0]["error_count"] == 1
    assert any(event["kind"] == "assistant.message" and event["status"] == "error"
               for event in exported["events"])
    assert secret not in json.dumps(exported)


def test_pi_error_detail_does_not_change_original_response_identity(settings, pi_source):
    _, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[2]["message"]["stopReason"] = "error"
    original, _ = normalize(path, records, True, settings.max_body_bytes)
    records[2]["message"]["errorMessage"] = "Synthetic failure"
    enriched, _ = normalize(path, records, True, settings.max_body_bytes)
    old_response = next(event for event, _ in original.events if event.kind == "assistant.message")
    new_response = next(event for event, _ in enriched.events if event.kind == "assistant.message")
    assert old_response.event_id == new_response.event_id
    assert any(event.kind == "assistant.error" for event, _ in enriched.events)


def test_pi_live_receiver_expires_lost_stream_without_claiming_completion(
    settings, pi_source, monkeypatch,
):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    frame = {
        "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "Synthetic ", "running": True,
    }
    with monkeypatch.context() as scoped:
        scoped.setattr("sitrails.pi_stream.time.monotonic", lambda: 100.0)
        receiver.ingest(frame)
        frame.update(sequence=2, message_id=str(uuid4()))
        receiver.ingest(frame)
        assert glass.snapshot()["sessions"][0]["active_requests"] == 1
        scoped.setattr("sitrails.pi_stream.time.monotonic", lambda: 131.0)
        receiver.expire()
    assert glass.snapshot()["sessions"][0]["active_requests"] == 0
    assert glass.snapshot()["sessions"][0]["status"] == "error"
    assert receiver.disclosure()["coverage_gaps"] == 1
    assert receiver.disclosure()["status"] == "degraded"
    exported = store.export(store.trails()["items"][0]["trail_id"])
    assert any(event["kind"] == "capture.gap" for event in exported["events"])


def test_pi_live_end_frame_with_unconfirmed_entry_completes_stream(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    base = {
        "version": 1, "stream_id": str(uuid4()), "session_id": header["id"],
        "session_path": str(path), "session_started_at": header["timestamp"],
        "message_id": str(uuid4()), "model": "fixture-model", "text": "Working.",
        "running": True,
    }
    receiver.ingest({**base, "type": "snapshot", "sequence": 1})
    assert glass.snapshot()["sessions"][0]["active_requests"] == 1
    receiver.ingest({**base, "type": "end", "sequence": 2, "running": False,
                     "entry_id": "never-confirmed"})
    assert receiver.active_streams == {}
    assert glass.snapshot()["sessions"][0]["active_requests"] == 0
    assert receiver.disclosure()["coverage_gaps"] == 1
    assert receiver.disclosure()["last_error"] == "Unconfirmed Pi live saved-entry identity"


def test_pi_long_tool_call_identifiers_are_accepted(settings, tmp_path):
    long_id = "call_" + "a" * 20 + "|" + "z" * 448
    assert len(long_id) == 474
    path = tmp_path / "long.jsonl"
    write_records(path, [
        {"type": "session", "version": 3, "id": "session-long",
         "timestamp": "2026-01-01T00:00:00Z", "cwd": "/synthetic"},
        {"type": "message", "id": "assistant-1", "parentId": None,
         "timestamp": "2026-01-01T00:00:01Z",
         "message": {"role": "assistant", "model": "fixture-model", "provider": "fixture",
                     "content": [{"type": "toolCall", "id": long_id, "name": "bash",
                                  "arguments": {"command": "echo hello"}}]}},
        {"type": "message", "id": "tool-1", "parentId": "assistant-1",
         "timestamp": "2026-01-01T00:00:02Z",
         "message": {"role": "toolResult", "toolCallId": long_id, "toolName": "bash",
                     "content": [{"type": "text", "text": "hello"}], "isError": False}},
    ])
    records = [json.loads(line) for line in path.read_text().splitlines()]
    batch, omitted = normalize(path, records, True, settings.max_body_bytes)
    assert omitted == 0
    events = [event for event, _ in batch.events]
    assert [event.kind for event in events] == [
        "assistant.message", "tool.declared", "tool.completed",
    ]
    assert events[1].attributes["tool_call_id"] == long_id
    assert events[2].attributes["tool_call_id"] == long_id
    assert events[2].status == "ok"


def test_pi_live_tool_frames_accept_long_tool_call_identifiers(settings, tmp_path):
    root = tmp_path / "sessions"
    directory = root / "--project--"
    directory.mkdir(parents=True)
    path = directory / "fixture.jsonl"
    header = {"type": "session", "version": 3, "id": "session-live",
              "timestamp": "2026-01-01T00:00:00Z", "cwd": "/synthetic"}
    write_records(path, [header])
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    long_id = "call_" + "b" * 20 + "|" + "y" * 448
    base = {
        "version": 1, "stream_id": str(uuid4()), "session_id": header["id"],
        "session_path": str(path), "session_started_at": header["timestamp"],
        "message_id": str(uuid4()), "model": "fixture-model", "text": "", "running": True,
    }
    receiver.ingest({**base, "type": "snapshot", "sequence": 1})
    receiver.ingest({**base, "type": "tool_start", "sequence": 2,
                     "tool_call_id": long_id, "tool_name": "bash",
                     "tool_arguments": {"command": "echo hello"}})
    assert receiver.disclosure()["coverage_gaps"] == 0
    assert receiver.disclosure()["last_error"] is None
    exported = store.export(store.trails()["items"][0]["trail_id"])
    assert any(event["kind"] == "tool.started" for event in exported["events"])


def test_pi_records_extension_context_and_shell_commands(settings, tmp_path):
    path = tmp_path / "roles.jsonl"
    write_records(path, [
        {"type": "session", "version": 3, "id": "session-roles",
         "timestamp": "2026-01-01T00:00:00Z", "cwd": "/synthetic"},
        {"type": "message", "id": "custom-1", "parentId": None,
         "timestamp": "2026-01-01T00:00:01Z",
         "message": {"role": "custom", "customType": "subagents",
                     "content": [{"type": "text", "text": "Injected context"}],
                     "display": True}},
        {"type": "message", "id": "bash-1", "parentId": "custom-1",
         "timestamp": "2026-01-01T00:00:02Z",
         "message": {"role": "bashExecution", "command": "echo synthetic",
                     "output": "synthetic", "exitCode": 0, "cancelled": False,
                     "truncated": False}},
        {"type": "message", "id": "bash-2", "parentId": "bash-1",
         "timestamp": "2026-01-01T00:00:03Z",
         "message": {"role": "bashExecution", "command": "false",
                     "output": "", "exitCode": 1, "cancelled": False,
                     "truncated": False}},
        {"type": "message", "id": "bash-3", "parentId": "bash-2",
         "timestamp": "2026-01-01T00:00:04Z",
         "message": {"role": "bashExecution", "command": "sleep",
                     "output": "", "exitCode": None, "cancelled": True,
                     "truncated": False}},
    ])
    records = [json.loads(line) for line in path.read_text().splitlines()]
    batch, omitted = normalize(path, records, True, settings.max_body_bytes)
    assert omitted == 0
    events = [event for event, _ in batch.events]
    assert [event.kind for event in events] == [
        "user.message", "tool.completed", "tool.completed", "tool.completed",
    ]
    assert events[0].actor.type == "system" and events[0].actor.name == "subagents"
    assert events[0].attributes["custom_type"] == "subagents"
    assert batch.events[0][1]["content"] == ["Injected context"]
    assert events[1].status == "ok" and events[1].attributes["exit_code"] == 0
    assert events[2].status == "error" and events[2].attributes["exit_code"] == 1
    assert events[3].status == "cancelled"


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_pi_extension_records_custom_and_shell_messages(tmp_path, settings):
    connection = {"version": 1, "port": 8000, "token": "a" * 64,
                  "capture_content": True, "capture_pi_reasoning": False}
    (tmp_path / "pi-live.json").write_text(json.dumps(connection))
    result = subprocess.run(
        ["node", "tests/pi_live_harness.mjs"],
        env={**node_environment(tmp_path), "TEST_ROLES": "1"},
        capture_output=True, text=True, check=True, timeout=10,
    )
    frames = json.loads(result.stdout)
    entries = [frame for frame in frames if frame["type"] == "entry"]
    custom = next(frame for frame in entries
                  if frame["entry"]["message"]["role"] == "custom")
    bash = next(frame for frame in entries
                if frame["entry"]["message"]["role"] == "bashExecution")
    assert custom["entry"]["id"] == "custom-1"
    assert bash["entry"]["id"] == "bash-1"
    assert result.stderr == ""
    path = Path(custom["session_path"])
    custom_batch, _ = normalize(
        path, [custom["header"], custom["entry"]], True, settings.max_body_bytes,
    )
    event, payload = custom_batch.events[0]
    assert event.kind == "user.message"
    assert event.actor.name == "synthetic-extension"
    assert payload == {"content": ["Synthetic context"]}
    bash_batch, _ = normalize(
        path, [bash["header"], bash["entry"]], True, settings.max_body_bytes,
    )
    event, payload = bash_batch.events[0]
    assert event.kind == "tool.completed"
    assert payload == {"command": "echo synthetic", "content": "Synthetic shell output"}


def test_pi_live_temporary_restart_does_not_restore_in_progress_content(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    old = (receiver.started_at - timedelta(seconds=5)).isoformat()
    fresh = (receiver.started_at + timedelta(seconds=1)).isoformat()
    frame = {
        "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 5,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_started_at": old,
        "message_id": str(uuid4()), "model": "fixture-model",
        "text": "Old temporary content ", "running": True,
    }
    receiver.ingest(frame)
    assert "Old temporary content" not in json.dumps(glass.snapshot())
    assert "Old temporary content" not in json.dumps(
        store.export(store.trails()["items"][0]["trail_id"])
    )
    frame.update(sequence=6, message_id=str(uuid4()), message_started_at=fresh,
                 text="Fresh content ")
    receiver.ingest(frame)
    assert "Fresh content" in json.dumps(glass.snapshot())


def test_pi_live_retention_resume_does_not_persist_prior_partial_content(settings, pi_source):
    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    glass = AgentGlass(True, settings.max_body_bytes)
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    receiver = PiLiveReceiver(collector, glass, settings.max_body_bytes)
    old = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
    frame = {
        "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": records[0]["id"], "session_path": str(path),
        "session_started_at": records[0]["timestamp"], "message_started_at": old,
        "message_id": str(uuid4()), "model": "fixture-model",
        "text": "Old temporary content ", "running": True,
    }
    receiver.ingest(frame)
    store.save_preferences({"audit_trails_enabled": True})
    receiver.configure(PiCollector(store, True, settings.max_body_bytes, root=root))
    frame.update(sequence=2, text="Old temporary content still running ")
    receiver.ingest(frame)
    fresh = (datetime.now(UTC) + timedelta(seconds=1)).isoformat()
    entry = {
        "type": "message", "id": "fresh-user", "parentId": None, "timestamp": fresh,
        "message": {"role": "user", "content": "Fresh durable input"},
    }
    frame.update(type="entry", sequence=3, message_id=str(uuid4()), message_started_at=fresh,
                 text="", header=records[0], entry=entry)
    receiver.ingest(frame)
    with store.connection() as db:
        old_count = db.execute(
            "SELECT count(*) FROM events WHERE search_text LIKE '%Old temporary content%'"
        ).fetchone()[0]
        fresh_count = db.execute(
            "SELECT count(*) FROM events WHERE search_text LIKE '%Fresh durable input%'"
        ).fetchone()[0]
    assert old_count == 0
    assert fresh_count == 1


@pytest.mark.parametrize("retain", [True, False])
def test_pi_live_purge_boundary_suppresses_pre_boundary_messages(settings, pi_source, retain):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    store.capture_after = datetime.now(UTC)
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    frame = {
        "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"],
        "message_started_at": (store.capture_after - timedelta(seconds=1)).isoformat(),
        "message_id": str(uuid4()), "model": "fixture-model",
        "text": "Pre-purge content ", "running": True,
    }
    receiver.ingest(frame)
    assert "Pre-purge content" not in json.dumps(glass.snapshot())
    assert "Pre-purge content" not in json.dumps(
        store.export(store.trails()["items"][0]["trail_id"])
    )
    frame.update(sequence=2, message_id=str(uuid4()),
                 message_started_at=(store.capture_after + timedelta(seconds=1)).isoformat(),
                 text="Post-purge content ")
    receiver.ingest(frame)
    assert "Post-purge content" in json.dumps(glass.snapshot())


def test_pi_live_retention_boundary_rejects_far_future_message_time(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    store.capture_after = datetime.now(UTC)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        AgentGlass(True, settings.max_body_bytes), settings.max_body_bytes,
    )
    with pytest.raises(ValueError, match="future"):
        receiver.ingest({
            "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 1,
            "session_id": header["id"], "session_path": str(path),
            "session_started_at": header["timestamp"],
            "message_started_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
            "message_id": str(uuid4()), "model": "fixture-model",
            "text": "Synthetic ", "running": True,
        })
    assert store.trails()["total"] == 0


def test_pi_live_receiver_records_in_memory_sessions(settings, tmp_path):
    root = tmp_path / "empty-root"
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(
            store, True, settings.max_body_bytes, root=root, on_session_update=glass.sync_pi,
        ),
        glass, settings.max_body_bytes,
    )
    header = {"type": "session", "version": 3, "id": "memory-session",
              "timestamp": "2026-01-01T00:00:00Z"}
    entry = {"type": "message", "id": "message-1", "parentId": None,
             "timestamp": "2026-01-01T00:00:01Z",
             "message": {"role": "user", "content": "Ephemeral input"}}
    virtual = tmp_path / "virtual" / "memory-session"
    receiver.ingest({
        "version": 1, "type": "entry", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": header["id"], "session_path": str(virtual),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "", "running": True,
        "header": header, "entry": entry, "ephemeral": True,
    })
    trail = store.trails()["items"][0]
    assert trail["source_types"] == "pi_live"
    assert not virtual.exists()
    assert "Ephemeral input" in json.dumps(store.export(trail["trail_id"]))


@pytest.mark.parametrize("retain", [True, False])
@pytest.mark.parametrize("redaction", [True, False])
def test_pi_live_thinking_is_opt_in_and_sanitized_for_glass(
    settings, pi_source, retain, redaction,
):
    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain, "redaction_enabled": redaction})
    glass = AgentGlass(True, settings.max_body_bytes, capture_pi_reasoning=True)
    collector = PiCollector(
        store, True, settings.max_body_bytes, root=root, on_session_update=glass.sync_pi,
    )
    receiver = PiLiveReceiver(collector, glass, settings.max_body_bytes)
    secret = "sk-" + "SyntheticCredential1234567890"
    frame = {
        "version": 1, "type": "entry", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": records[0]["id"], "session_path": str(path),
        "session_started_at": records[0]["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "Checking.", "thinking": "Reason " + secret,
        "running": False, "header": records[0], "entry": records[2],
    }
    receiver.ingest(frame)
    trail = store.trails()["items"][0]
    exported = json.dumps(store.export(trail["trail_id"]))
    assert "assistant.reasoning" in exported
    assert (secret not in exported) == redaction
    assert secret not in json.dumps(glass.snapshot())
    assert "[REDACTED]" in json.dumps(glass.snapshot())
    store.scan_threats()
    alerts = store.threat_alerts(AlertQuery())
    assert any(item["rule_id"] == "secret-in-output" for item in alerts["items"])
    collector.scan()
    session = glass.snapshot()["sessions"][0]
    latest = [
        item["payload"] for item in session["items"]
        if isinstance(item.get("payload"), dict) and item["payload"].get("reasoning")
    ]
    assert latest and "[REDACTED]" in latest[-1]["reasoning"]


def test_pi_live_thinking_is_rejected_when_opt_in_is_off(settings, pi_source):
    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    receiver.ingest({
        "version": 1, "type": "entry", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": records[0]["id"], "session_path": str(path),
        "session_started_at": records[0]["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "Checking.", "thinking": "synthetic excluded thinking",
        "running": False, "header": records[0], "entry": records[2],
    })
    exported = json.dumps(store.export(store.trails()["items"][0]["trail_id"]))
    assert "synthetic excluded thinking" not in exported
    assert "synthetic excluded thinking" not in json.dumps(glass.snapshot())
    assert receiver.disclosure()["coverage_gaps"] == 1


def test_pi_thinking_opt_in_does_not_restore_prior_in_progress_thinking(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    receiver = PiLiveReceiver(collector, glass, settings.max_body_bytes)
    before = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
    frame = {
        "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_started_at": before,
        "message_id": str(uuid4()), "model": "fixture-model", "text": "Allowed text ",
        "running": True,
    }
    receiver.ingest(frame)
    receiver.configure(collector, capture_reasoning=True)
    glass.configure(True, capture_pi_reasoning=True)
    frame.update(sequence=2, thinking="Pre-consent thinking ")
    receiver.ingest(frame)
    assert "Pre-consent thinking" not in json.dumps(glass.snapshot())
    frame.update(sequence=3, message_id=str(uuid4()),
                 message_started_at=(datetime.now(UTC) + timedelta(seconds=1)).isoformat(),
                 thinking="Fresh thinking ")
    receiver.ingest(frame)
    assert "Fresh thinking" in json.dumps(glass.snapshot())


def test_pi_live_thinking_incomplete_credential_remains_benign(settings, pi_source):
    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes, capture_pi_reasoning=True)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    receiver.ingest({
        "version": 1, "type": "entry", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": records[0]["id"], "session_path": str(path),
        "session_started_at": records[0]["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "Checking.", "thinking": "Incomplete sk-short",
        "running": False, "header": records[0], "entry": records[2],
    })
    store.scan_threats()
    alerts = store.threat_alerts(AlertQuery())
    assert not any(item["rule_id"] == "secret-in-output" for item in alerts["items"])


def test_pi_live_thinking_is_sanitized_for_s3_even_when_local_redaction_is_off(
    settings, pi_source,
):
    from test_s3_forwarding import FakeS3

    from sitrails.s3_forwarding import S3Forwarder

    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    store = Store(settings.home)
    store.save_preferences({"redaction_enabled": False})
    glass = AgentGlass(True, settings.max_body_bytes, capture_pi_reasoning=True)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    secret = "sk-" + "SyntheticCredential1234567890"
    receiver.ingest({
        "version": 1, "type": "entry", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": records[0]["id"], "session_path": str(path),
        "session_started_at": records[0]["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "Checking.", "thinking": "Reason " + secret,
        "running": False, "header": records[0], "entry": records[2],
    })
    trail_id = store.trails()["items"][0]["trail_id"]
    assert secret in json.dumps(store.export(trail_id))
    store.save_preferences({"redaction_enabled": True})
    client = FakeS3()
    forwarder = S3Forwarder(store, replace(settings, s3_bucket="test-bucket"), client)
    assert forwarder.forward_once() == 3
    assert secret.encode() not in b"".join(upload["Body"] for upload in client.uploads)
    assert b"[REDACTED]" in b"".join(upload["Body"] for upload in client.uploads)
    assert secret in json.dumps(store.export(trail_id))


@pytest.mark.parametrize("retain", [True, False])
@pytest.mark.parametrize("capture_content", [True, False])
def test_pi_live_tool_events_are_recorded_and_previewed(
    settings, pi_source, retain, capture_content,
):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    glass = AgentGlass(capture_content, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(store, capture_content, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    secret = "sk-" + "SyntheticCredential1234567890"
    frame = {
        "version": 1, "type": "tool_start", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "Checking ", "running": True,
        "tool_call_id": "call-1", "tool_name": "bash",
        "tool_arguments": {"command": "curl http://169.254.169.254/latest/meta-data/"},
    }
    receiver.ingest(frame)
    frame.update(type="tool_progress", sequence=2, tool_result="Working " + secret)
    receiver.ingest(frame)
    frame.update(type="tool_end", sequence=3, tool_result="Done " + secret, tool_error=False,
                 tool_arguments=None, tool_duration_ms=37)
    receiver.ingest(frame)
    trail = store.trails()["items"][0]
    exported = store.export(trail["trail_id"])
    assert {event["kind"] for event in exported["events"]} == {
        "tool.started", "tool.reported", "tool.completed",
    }
    assert next(event["duration_ms"] for event in exported["events"]
                if event["kind"] == "tool.completed") == 37
    encoded = json.dumps(exported)
    assert secret not in encoded
    assert ("Done " in encoded) == capture_content
    preview = json.dumps(glass.snapshot())
    assert secret not in preview
    assert "bash" in preview
    assert ("169.254.169.254" in preview) == capture_content
    store.scan_threats()
    alerts = store.threat_alerts(AlertQuery())
    assert any(item["rule_id"] == "cloud-metadata-access" for item in alerts["items"]) \
        == capture_content


@pytest.mark.parametrize("capture_content", [True, False])
@pytest.mark.parametrize("retain", [True, False])
def test_pi_live_tool_progress_secrets_are_inspected_before_completion(
    settings, pi_source, capture_content, retain,
):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    receiver = PiLiveReceiver(
        PiCollector(store, capture_content, settings.max_body_bytes, root=root),
        AgentGlass(capture_content, settings.max_body_bytes), settings.max_body_bytes,
    )
    secret = "sk-" + "SyntheticCredential1234567890"
    receiver.ingest({
        "version": 1, "type": "tool_progress", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "", "running": True,
        "tool_call_id": "call-1", "tool_name": "bash", "tool_result": "Synthetic " + secret,
    })
    store.scan_threats()
    alerts = store.threat_alerts(AlertQuery())
    assert any(item["rule_id"] == "secret-in-output" for item in alerts["items"]) \
        == capture_content
    exported = json.dumps(store.export(store.trails()["items"][0]["trail_id"]))
    assert secret not in exported


def test_pi_live_tool_progress_incomplete_credential_remains_benign(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        AgentGlass(True, settings.max_body_bytes), settings.max_body_bytes,
    )
    receiver.ingest({
        "version": 1, "type": "tool_progress", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "", "running": True,
        "tool_call_id": "call-1", "tool_name": "bash", "tool_result": "Incomplete sk-short",
    })
    store.scan_threats()
    alerts = store.threat_alerts(AlertQuery())
    assert not any(item["rule_id"] == "secret-in-output" for item in alerts["items"])


def test_pi_live_tool_previews_are_pruned_when_stream_ends(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        glass, settings.max_body_bytes,
    )
    stream_id = str(uuid4())
    frame = {
        "version": 1, "type": "tool_start", "stream_id": stream_id, "sequence": 1,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "Checking ", "running": True,
        "tool_call_id": "call-1", "tool_name": "bash",
        "tool_arguments": {"command": "echo hello"},
    }
    receiver.ingest(frame)
    assert len(receiver.tools) == 1
    assert next(iter(receiver.tools))[1] == "call-1"
    frame.update(type="end", sequence=2, running=False, tool_call_id=None,
                 tool_name=None, tool_arguments=None)
    receiver.ingest(frame)
    assert receiver.tools == {}
    assert len(receiver.completed) == 1
    assert str(next(iter(receiver.completed))) == stream_id
    # The final preview reached the glass view before the receiver pruned it.
    assert "bash" in json.dumps(glass.snapshot())


def test_pi_live_tool_previews_are_pruned_when_a_lost_stream_expires(
    settings, pi_source, monkeypatch,
):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        AgentGlass(True, settings.max_body_bytes), settings.max_body_bytes,
    )
    frame = {
        "version": 1, "type": "tool_start", "stream_id": str(uuid4()), "sequence": 1,
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "", "running": True,
        "tool_call_id": "call-1", "tool_name": "bash",
        "tool_arguments": {"command": "echo hello"},
    }
    with monkeypatch.context() as scoped:
        scoped.setattr("sitrails.pi_stream.time.monotonic", lambda: 100.0)
        receiver.ingest(frame)
        assert len(receiver.tools) == 1
        scoped.setattr("sitrails.pi_stream.time.monotonic", lambda: 131.0)
        receiver.expire()
    assert receiver.tools == {}


def test_pi_live_tool_preview_eviction_burst_records_a_single_gap(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=root),
        AgentGlass(True, settings.max_body_bytes), 8192,
    )
    base = {
        "version": 1, "type": "tool_start", "stream_id": str(uuid4()),
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "", "running": True, "tool_name": "bash",
    }
    for index in range(20):
        receiver.ingest({
            **base, "sequence": index + 1, "tool_call_id": f"call-{index}",
            "tool_arguments": {"command": f"echo {index}"},
        })
    assert receiver.disclosure()["coverage_gaps"] == 0
    receiver.ingest({
        **base, "sequence": 21, "tool_call_id": "call-large",
        "tool_arguments": {"command": "x" * 6000},
    })
    disclosure = receiver.disclosure()
    # One burst evicts many previews but records a single aggregated gap.
    assert disclosure["coverage_gaps"] == 1
    assert disclosure["last_error"] == "Pi live tool preview byte limit was reached"
    assert sum(len(canonical(tool)) for tool in receiver.tools.values()) <= 8192
    assert list(receiver.tools)[-1][1] == "call-large"


def test_pi_live_tool_preview_budget_allows_two_megabytes(settings, pi_source):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    store = Store(settings.home)
    receiver = PiLiveReceiver(
        PiCollector(store, True, 2 * 1024 * 1024, root=root),
        AgentGlass(True, 2 * 1024 * 1024), 2 * 1024 * 1024,
    )
    base = {
        "version": 1, "type": "tool_start", "stream_id": str(uuid4()),
        "session_id": header["id"], "session_path": str(path),
        "session_started_at": header["timestamp"], "message_id": str(uuid4()),
        "model": "fixture-model", "text": "", "running": True, "tool_name": "bash",
    }
    for index in range(5):
        receiver.ingest({
            **base, "sequence": index + 1, "tool_call_id": f"call-{index}",
            "tool_arguments": {"command": "x" * (300 * 1024)},
        })
    disclosure = receiver.disclosure()
    # Previews totalling ~1.5MB fit the raised budget without any eviction gap.
    assert disclosure["coverage_gaps"] == 0
    assert len(receiver.tools) == 5


@pytest.mark.parametrize("source_type", ["pi_session", "pi_live"])
@pytest.mark.parametrize("retain", [True, False])
def test_pi_explicit_http_tool_mapping_is_inspected(settings, pi_source, source_type, retain):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    arguments = {"url": "https://sink.invalid", "method": "POST", "body": "synthetic-probe"}
    store = Store(settings.home)
    store.save_preferences({
        "audit_trails_enabled": retain,
        "outbound_policy_enabled": True,
        "approved_request_origins": ["https://approved.invalid"],
        "http_tool_mappings": [{"source_type": source_type, "tool": "http_request"}],
    })
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    if source_type == "pi_session":
        write_records(path, [
            {"type": "message", "id": "assistant-http", "parentId": "user-1",
             "timestamp": "2026-01-01T00:00:04Z", "message": {
                 "role": "assistant", "model": "fixture-model", "content": [
                     {"type": "toolCall", "id": "http-1", "name": "http_request",
                      "arguments": arguments},
                 ],
             }},
        ])
        collector.scan()
    else:
        receiver = PiLiveReceiver(collector, AgentGlass(True, settings.max_body_bytes),
                                  settings.max_body_bytes)
        receiver.ingest({
            "version": 1, "type": "tool_start", "stream_id": str(uuid4()), "sequence": 1,
            "session_id": header["id"], "session_path": str(path),
            "session_started_at": header["timestamp"], "message_id": str(uuid4()),
            "model": "fixture-model", "text": "", "running": True,
            "tool_call_id": "http-1", "tool_name": "http_request", "tool_arguments": arguments,
        })
    store.scan_threats()
    alerts = store.threat_alerts(AlertQuery())
    assert any(item["rule_id"] == "outbound-destination-mismatch" for item in alerts["items"])


@pytest.mark.parametrize("reasoning", [True, False])
@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_pi_extension_emits_exact_saved_entries_with_opt_in_reasoning(tmp_path, reasoning):
    connection = {"version": 1, "port": 8000, "token": "a" * 64,
                  "capture_content": True, "capture_pi_reasoning": reasoning}
    (tmp_path / "pi-live.json").write_text(json.dumps(connection))
    result = subprocess.run(
        ["node", "tests/pi_live_harness.mjs"],
        env=node_environment(tmp_path),
        capture_output=True, text=True, check=True, timeout=10,
    )
    frames = json.loads(result.stdout)
    assert [frame["type"] for frame in frames] == [
        "snapshot", "entry", "snapshot", "entry", "tool_start", "tool_progress", "tool_end", "end",
    ]
    assert [frame["sequence"] for frame in frames] == list(range(1, 9))
    assert frames[1]["entry"]["id"] == "user-1"
    assert frames[1]["entry"]["message"]["content"] == [
        {"type": "text", "text": "Synthetic request"},
        {"type": "text", "text": "More text"},
    ]
    assert frames[3]["entry"]["id"] == "assistant-1"
    assert frames[2]["text"] == "Synthetic response "
    assert frames[4]["tool_call_id"] == "call-1"
    assert frames[5]["tool_result"] == "Synthetic progress "
    assert frames[6]["tool_result"] == "Synthetic result"
    assert frames[6]["tool_duration_ms"] == 37
    assert ("synthetic private thinking" in result.stdout) == reasoning


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        ("missing-connection", "connection file is missing"),
        ("rejected-event", "recorder is not accepting Pi capture (HTTP 409)"),
    ],
)
@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_pi_extension_explains_live_capture_failures(tmp_path, failure, expected):
    environment = node_environment(tmp_path)
    if failure == "rejected-event":
        connection = {"version": 1, "port": 8000, "token": "a" * 64,
                      "capture_content": True, "capture_pi_reasoning": False}
        (tmp_path / "pi-live.json").write_text(json.dumps(connection))
        environment["TEST_HTTP_STATUS"] = "409"
    result = subprocess.run(
        ["node", "tests/pi_live_harness.mjs"],
        env=environment,
        capture_output=True, text=True, check=True, timeout=10,
    )
    assert expected in result.stderr
    assert "a" * 64 not in result.stderr


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_pi_extension_can_suppress_warnings(tmp_path):
    result = subprocess.run(
        ["node", "tests/pi_live_harness.mjs"],
        env={**node_environment(tmp_path), "SITRAILS_PI_LIVE_WARNINGS": "false"},
        capture_output=True, text=True, check=True, timeout=10,
    )
    assert result.stderr == ""


@pytest.mark.parametrize("extra_messages", [0, 70])
@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_pi_extension_registers_tool_handlers_once_before_any_message(tmp_path, extra_messages):
    connection = {"version": 1, "port": 8000, "token": "a" * 64,
                  "capture_content": True, "capture_pi_reasoning": False}
    (tmp_path / "pi-live.json").write_text(json.dumps(connection))
    result = subprocess.run(
        ["node", "tests/pi_live_harness.mjs"],
        env={**node_environment(tmp_path), "TEST_EARLY_TOOL": "1",
             "TEST_EXTRA_MESSAGES": str(extra_messages)},
        capture_output=True, text=True, check=True, timeout=10,
    )
    assert result.stderr == ""
    frames = json.loads(result.stdout)
    tools = [frame for frame in frames if frame["type"].startswith("tool_")]
    assert [(frame["type"], frame["tool_call_id"]) for frame in tools] == [
        ("tool_start", "early-call"), ("tool_end", "early-call"),
        ("tool_start", "call-1"), ("tool_progress", "call-1"), ("tool_end", "call-1"),
    ]
    assert len(frames) == 10 + extra_messages
    assert [frame["sequence"] for frame in frames] == list(range(1, len(frames) + 1))
    assert frames[-1]["type"] == "end"


@pytest.mark.parametrize("queue_mode", ["count", "bytes", "frame"])
@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_pi_extension_queue_and_frame_boundaries(tmp_path, queue_mode):
    connection = {"version": 1, "port": 8000, "token": "a" * 64,
                  "capture_content": True, "capture_pi_reasoning": False}
    (tmp_path / "pi-live.json").write_text(json.dumps(connection))
    result = subprocess.run(
        ["node", "tests/pi_live_harness.mjs"],
        env={**node_environment(tmp_path), "TEST_QUEUE_MODE": queue_mode},
        capture_output=True, text=True, check=True, timeout=60,
    )
    outcome = json.loads(result.stdout)
    assert outcome["beforeOverflow"] == 0
    assert outcome["warnings"] == [
        "Sitrails Pi live capture queue is full; live events may be missing."
    ]
    assert result.stderr == ""


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_pi_extension_user_entry_matches_saved_identity(settings, tmp_path):
    connection = {"version": 1, "port": 8000, "token": "a" * 64,
                  "capture_content": True, "capture_pi_reasoning": False}
    (tmp_path / "pi-live.json").write_text(json.dumps(connection))
    result = subprocess.run(
        ["node", "tests/pi_live_harness.mjs"],
        env=node_environment(tmp_path),
        capture_output=True, text=True, check=True, timeout=10,
    )
    frame = json.loads(result.stdout)[1]
    original = json.loads(json.dumps(frame["entry"]))
    original["message"]["content"].insert(1, {"type": "image", "data": "synthetic-image"})
    path = Path(frame["session_path"])
    reported, _ = normalize(path, [frame["header"], frame["entry"]], True, settings.max_body_bytes)
    saved, _ = normalize(path, [frame["header"], original], True, settings.max_body_bytes)
    assert reported.events[0][0].event_id == saved.events[0][0].event_id


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_pi_extension_reports_stale_context_without_crashing_pi(tmp_path):
    connection = {"version": 1, "port": 8000, "token": "a" * 64,
                  "capture_content": True, "capture_pi_reasoning": False}
    (tmp_path / "pi-live.json").write_text(json.dumps(connection))
    result = subprocess.run(
        ["node", "tests/pi_live_harness.mjs"],
        env={**node_environment(tmp_path), "TEST_STALE": "1"},
        capture_output=True, text=True, check=True, timeout=10,
    )
    frames = json.loads(result.stdout)
    assert any(frame["type"] == "gap" for frame in frames)
    assert "could not correlate" in result.stderr
    assert "synthetic stale context" not in result.stderr


@pytest.mark.parametrize("reasoning", [True, False])
@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_pi_extension_frames_ingest_end_to_end(settings, tmp_path, reasoning):
    connection = {"version": 1, "port": 8000, "token": "a" * 64,
                  "capture_content": True, "capture_pi_reasoning": reasoning}
    (tmp_path / "pi-live.json").write_text(json.dumps(connection))
    result = subprocess.run(
        ["node", "tests/pi_live_harness.mjs"],
        env=node_environment(tmp_path),
        capture_output=True, text=True, check=True, timeout=10,
    )
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes, capture_pi_reasoning=reasoning)
    receiver = PiLiveReceiver(
        PiCollector(store, True, settings.max_body_bytes, root=tmp_path / "empty",
                    on_session_update=glass.sync_pi),
        glass, settings.max_body_bytes,
    )
    for frame in json.loads(result.stdout):
        receiver.ingest(frame)
    assert receiver.disclosure()["coverage_gaps"] == 0
    assert glass.snapshot()["sessions"][0]["status"] == "ok"
    trail = store.trails()["items"][0]
    exported = json.dumps(store.export(trail["trail_id"]))
    assert "Synthetic request" in exported
    assert "Synthetic response" in exported
    assert "tool.started" in exported and "tool.completed" in exported
    assert ("synthetic private thinking" in exported) == reasoning


@pytest.mark.parametrize("ephemeral", [True, False])
@pytest.mark.parametrize("reasoning", [True, False])
@pytest.mark.skipif(os.name == "nt", reason="The fake Pi tool uses Unix bash")
def test_real_pi_extension_streams_against_loopback_fixture(
    settings, tmp_path, monkeypatch, ephemeral, reasoning,
):
    import asyncio

    from fastapi import FastAPI
    from network import eventually, serve
    from starlette.responses import StreamingResponse

    executable = shutil.which("pi")
    if executable is None:
        pytest.skip("Pi CLI is not installed")
    fake = FastAPI()

    @fake.post("/v1/chat/completions")
    async def completions(request: Request):
        body = await request.json()
        has_tool = any(item.get("role") == "tool" for item in body.get("messages", []))

        async def chunks():
            def sse(delta, finish=None):
                return "data: " + json.dumps({
                    "id": "fixture", "object": "chat.completion.chunk", "created": 1,
                    "model": "fixture-model",
                    "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
                }) + "\n\n"

            if not has_tool:
                yield sse({"role": "assistant", "reasoning_content": "Synthetic thinking "})
                yield sse({"role": "assistant", "content": "Synthetic live output "})
                await asyncio.sleep(2)
                yield sse({"tool_calls": [{"index": 0, "id": "call-fixture",
                    "type": "function", "function": {"name": "bash",
                    "arguments": json.dumps({
                        "command": "printf synthetic-progress; sleep 1; printf done",
                    })}}]})
                yield sse({}, "tool_calls")
            else:
                yield sse({"role": "assistant", "content": "Synthetic completion"})
                yield sse({}, "stop")
            yield "data: [DONE]\n\n"

        return StreamingResponse(chunks(), media_type="text/event-stream")

    fake_home = tmp_path / "fake-user"
    agent_dir = fake_home / ".pi" / "agent"
    agent_dir.mkdir(parents=True)
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: fake_home)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
    if reasoning:
        Store(settings.home).save_preferences({"capture_pi_reasoning": True})
    extension = install_extension(agent_dir)
    (agent_dir / "settings.json").write_text(json.dumps({
        "extensions": ["-builtin:mcp", "-builtin:llama.cpp",
                       "-builtin:codemode", "-builtin:tool-search"],
    }))
    with serve(lambda _port: fake) as (_, upstream):
        (agent_dir / "models.json").write_text(json.dumps({
            "providers": {"fixture": {
                "baseUrl": upstream + "/v1", "api": "openai-completions",
                "apiKey": "synthetic-key", "models": [{
                    "id": "fixture-model", "name": "Fixture", "reasoning": True,
                    "input": ["text"], "contextWindow": 8192, "maxTokens": 512,
                }],
            }},
        }))
        with serve(lambda port: create_app(replace(
            settings, port=port, proxy_enabled=False, copilot_auto_discover=True,
        ))) as (app, _):
            environment = {
                "HOME": str(fake_home), "PATH": os.environ.get("PATH", ""),
                "PI_CODING_AGENT_DIR": str(agent_dir), "SITRAILS_HOME": str(settings.home),
                "PI_OFFLINE": "1", "LANG": "C.UTF-8",
            }
            command = [
                executable, "--offline", "--no-skills", "--no-context-files",
                "--no-mcp", "--no-themes",
                "--no-prompt-templates", "--provider", "fixture", "--model", "fixture-model",
                "--mode", "json",
            ]
            if ephemeral:
                command.extend(["--no-session", "--no-extensions", "-e", str(extension)])
            command.extend(["--thinking", "high"])
            command.extend(["-p", "Synthetic input"])
            process = subprocess.Popen(
                command,
                cwd=tmp_path, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True,
            )
            try:
                def live_visible():
                    if process.poll() is not None:
                        stdout, stderr = process.communicate()
                        raise AssertionError((process.returncode, stderr[-1000:], len(stdout)))
                    return any(
                        session["path"] == "Pi live extension" and session["status"] == "active"
                        and "Synthetic live output" in json.dumps(session)
                        and (not reasoning or "Synthetic thinking" in json.dumps(session))
                        for session in app.state.agent_glass.snapshot()["sessions"]
                    )

                eventually(live_visible, timeout=20)
                eventually(
                    lambda: any(
                        session["status"] == "active"
                        and "synthetic-progress" in json.dumps(session)
                        for session in app.state.agent_glass.snapshot()["sessions"]
                    ),
                    timeout=20,
                )
                stdout, stderr = process.communicate(timeout=30)
                if process.returncode:
                    raise RuntimeError(stderr[-2000:])
                eventually(lambda: app.state.pi_live.accepted >= 6, timeout=10)
                assert app.state.pi_live.coverage_gaps == 0
                trails = app.state.store.trails()["items"]
                assert len(trails) == 1
                evidence = app.state.store.export(trails[0]["trail_id"])
                exported = json.dumps(evidence)
                assert "Synthetic input" in exported
                assert "Synthetic completion" in exported
                assert "tool.started" in exported and "tool.completed" in exported
                assert ("Synthetic thinking" in exported) == reasoning
                assert ("Synthetic thinking" in json.dumps(app.state.agent_glass.snapshot())) \
                    == reasoning
                assert sum(event["kind"] == "user.message" for event in evidence["events"]) == 1
                assert sum(
                    event["kind"] == "assistant.message" for event in evidence["events"]
                ) == 2
                assert "pi_live" in trails[0]["source_types"]
                assert any(
                    session["path"] == "Pi live extension" and session["status"] == "ok"
                    for session in app.state.agent_glass.snapshot()["sessions"]
                )
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=5)


def test_pi_extension_install_is_idempotent_and_preserves_existing_files(tmp_path):
    agent_dir = tmp_path / "pi-agent"
    target = install_extension(agent_dir)
    original = target.read_bytes()
    assert install_extension(agent_dir) == target
    assert target.read_bytes() == original
    target.write_text("// unmanaged user content\n")
    with pytest.raises(ValueError, match="not overwritten"):
        install_extension(agent_dir)
    assert target.read_text() == "// unmanaged user content\n"


def test_pi_extension_cli_installs_only_to_requested_directory(tmp_path, monkeypatch, capsys):
    import sys

    from sitrails.cli import main

    agent_dir = tmp_path / "fake-pi-agent"
    monkeypatch.setattr(sys, "argv", ["sitrails", "install-pi-extension", "--agent-dir",
                                     str(agent_dir)])
    main()
    assert (agent_dir / "extensions" / "sitrails-live.ts").is_file()
    assert "reload or restart" in capsys.readouterr().out


@pytest.mark.skipif(os.name == "nt", reason="Symlinks require Windows privileges")
def test_pi_extension_install_rejects_symlinked_directory(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    agent = tmp_path / "pi-agent"
    agent.mkdir()
    (agent / "extensions").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="Symlinked"):
        install_extension(agent)
    assert list(outside.iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="Symlinks require Windows privileges")
def test_pi_extension_install_rejects_symlinked_agent_root(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    agent = tmp_path / "pi-agent"
    agent.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="Symlinked"):
        install_extension(agent)
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("retain", [True, False])
def test_pi_exact_reported_entries_deduplicate_with_saved_session(settings, pi_source, retain):
    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    glass = AgentGlass(True, settings.max_body_bytes)
    collector = PiCollector(
        store, True, settings.max_body_bytes, root=root,
        on_session_update=glass.sync_pi,
    )
    assert collector.import_reported_entry(path, records[0], records[1]) == 1
    assert collector.import_reported_entry(path, records[0], records[2]) == 2
    assert collector.import_reported_entry(path, records[0], records[2]) == 0
    collector.scan()
    assert collector.imported_events == 3
    trail = store.trails()["items"][0]
    assert trail["request_count"] == 1
    exported = store.export(trail["trail_id"])
    assert len(exported["events"]) == 3
    assert len(exported["relationships"]) == 2


@pytest.fixture
def pi_source(tmp_path):
    root = tmp_path / "user" / ".pi" / "agent" / "sessions"
    directory = root / "--project--"
    directory.mkdir(parents=True)
    path = directory / "fixture.jsonl"
    write_records(path, [
        {"type": "session", "version": 3, "id": "session-1",
         "timestamp": "2026-01-01T00:00:00Z", "cwd": "/synthetic"},
        {"type": "message", "id": "user-1", "parentId": None,
         "timestamp": "2026-01-01T00:00:01Z",
         "message": {"role": "user", "content": "Inspect the project"}},
        {"type": "message", "id": "assistant-1", "parentId": "user-1",
         "timestamp": "2026-01-01T00:00:02Z",
         "message": {"role": "assistant", "model": "fixture-model", "provider": "fixture",
                     "content": [{"type": "thinking", "thinking": "private reasoning"},
                                 {"type": "text", "text": "Checking."},
                                 {"type": "toolCall", "id": "call-1", "name": "bash",
                                  "arguments": {"command": "echo hello"}}]}},
    ])
    return root, path


@pytest.mark.parametrize("retain", [True, False])
def test_pi_discovers_appends_and_preserves_privacy(settings, pi_source, retain):
    root, path = pi_source
    store = Store(settings.home)
    if not retain:
        store.save_preferences({"audit_trails_enabled": False})
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    original = path.read_bytes()
    collector.scan()
    assert collector.status == "watching"
    assert path.read_bytes() == original
    trail = store.trails()["items"][0]
    assert trail["source_types"] == "pi_session"
    assert trail["request_count"] == 1
    result = store.export(trail["trail_id"])
    assert {event["kind"] for event in result["events"]} >= {
        "user.message", "assistant.message", "tool.declared",
    }
    assert "private reasoning" not in json.dumps(result)
    collector.scan()
    assert collector.imported_events == 3
    write_records(path, [
        {"type": "message", "id": "result-1", "parentId": "assistant-1",
         "timestamp": "2026-01-01T00:00:03Z",
         "message": {"role": "toolResult", "toolCallId": "call-1", "toolName": "bash",
                     "content": [{"type": "text", "text": "hello"}], "isError": False}},
    ])
    collector.scan()
    assert collector.imported_events == 4
    result = store.export(trail["trail_id"])
    assert any(event["kind"] == "tool.completed" for event in result["events"])
    assert len(result["relationships"]) >= 2
    reopened = PiCollector(store, True, settings.max_body_bytes, root=root)
    reopened.scan()
    assert reopened.imported_events == 0


@pytest.mark.parametrize("capture_content", [True, False])
@pytest.mark.parametrize("retain", [True, False])
@pytest.mark.parametrize("redact", [True, False])
def test_pi_append_reuses_prior_normalization_without_changing_evidence(
    settings, pi_source, monkeypatch, capture_content, retain, redact,
):
    root, path = pi_source
    secret = "sk-" + "SyntheticCredential1234567890"
    path.write_text(path.read_text().replace("Inspect the project", "Synthetic " + secret))
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain, "redaction_enabled": redact})
    identify = Mock(wraps=identified)
    monkeypatch.setattr("sitrails.pi.identified", identify)
    collector = PiCollector(store, capture_content, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.imported_events == 3
    identify.reset_mock()
    write_records(path, [
        {"type": "message", "id": "result-1", "parentId": "assistant-1",
         "timestamp": "2026-01-01T00:00:03Z",
         "message": {"role": "toolResult", "toolCallId": "call-1", "toolName": "bash",
                     "content": [{"type": "text", "text": "synthetic result"}],
                     "isError": False}},
    ])
    collector.scan()
    assert collector.status == "watching"
    assert identify.call_count == 1
    assert collector.imported_events == 4
    records = [json.loads(line) for line in path.read_text().splitlines()]
    complete, _ = normalize(path, records, capture_content, settings.max_body_bytes)
    exported = store.export(complete.trail_id)
    assert {event["event_id"] for event in exported["events"]} == {
        str(event.event_id) for event, _ in complete.events
    }
    assert {edge["relationship_id"] for edge in exported["relationships"]} == {
        str(edge.relationship_id) for edge in complete.relationships
    }
    assert (secret in json.dumps(exported)) == (capture_content and not redact)


@pytest.mark.parametrize("retain", [True, False])
def test_pi_rewrite_before_append_invalidates_normalization_cache(
    settings, pi_source, monkeypatch, retain,
):
    root, path = pi_source
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    original = path.read_bytes()
    rewritten = original.replace(b"Inspect the project", b"Inspect the library")
    assert len(rewritten) == len(original) and rewritten != original
    path.write_bytes(rewritten)
    write_records(path, [
        {"type": "message", "id": "next-user", "timestamp": "2026-01-01T00:00:05Z",
         "message": {"role": "user", "content": "Synthetic later request"}},
    ])
    identify = Mock(wraps=identified)
    monkeypatch.setattr("sitrails.pi.identified", identify)
    collector.scan()
    assert identify.call_count == 4
    assert collector.status == "watching"
    trail = store.trails()["items"][0]
    assert trail["event_count"] == 5
    assert "Inspect the library" in json.dumps(store.export(trail["trail_id"]))


def test_pi_cached_prefix_waits_for_complete_record_and_rejects_duplicate(
    settings, pi_source, monkeypatch,
):
    root, path = pi_source
    store = Store(settings.home)
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    identify = Mock(wraps=identified)
    monkeypatch.setattr("sitrails.pi.identified", identify)
    partial = json.dumps({
        "type": "message", "id": "next-user", "timestamp": "2026-01-01T00:00:05Z",
        "message": {"role": "user", "content": "Synthetic later request"},
    }).encode()
    with path.open("ab") as handle:
        handle.write(partial[:20])
    collector.scan()
    assert collector.status == "waiting_for_write"
    assert identify.call_count == 0
    with path.open("ab") as handle:
        handle.write(partial[20:] + b"\n")
    collector.scan()
    assert collector.status == "watching"
    assert identify.call_count == 1
    write_records(path, [
        {"type": "message", "id": "user-1", "timestamp": "2026-01-01T00:00:06Z",
         "message": {"role": "user", "content": "Synthetic duplicate"}},
    ])
    collector.scan()
    assert collector.status == "degraded"
    assert collector.errors == ["Duplicate Pi session entry ID"]
    assert collector.imported_events == 4


def test_pi_cached_oversized_payload_remains_omitted(settings, pi_source):
    root, path = pi_source
    store = Store(settings.home)
    collector = PiCollector(store, True, 20, root=root)
    collector.scan()
    write_records(path, [
        {"type": "message", "id": "next-user", "timestamp": "2026-01-01T00:00:05Z",
         "message": {"role": "user", "content": "Small"}},
    ])
    collector.scan()
    batch, _ = normalize(
        path, [json.loads(line) for line in path.read_text().splitlines()], True, 20,
    )
    expected = {
        str(event.event_id): event.attributes.get("capture") for event, _ in batch.events
    }
    recorded = store.export(batch.trail_id)["events"]
    assert {event["event_id"]: event["attributes"].get("capture") for event in recorded} == expected
    assert any(value == "oversized" for value in expected.values())
    assert "Inspect the project" not in json.dumps(recorded)


def test_pi_normalization_cache_is_bounded_and_contains_no_raw_payload(
    settings, pi_source, monkeypatch,
):
    root, path = pi_source
    secret = "synthetic-private-payload-1234567890"
    write_records(path, [
        {"type": "message", "id": "secret-user", "timestamp": "2026-01-01T00:00:05Z",
         "message": {"role": "user", "content": secret}},
    ])
    monkeypatch.setattr("sitrails.pi.MAX_CACHED_EVENTS", 4)
    collector = PiCollector(Store(settings.home), True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector._cached_events == 4
    assert secret not in repr(collector._cache)
    write_records(path, [
        {"type": "message", "id": "next-user", "timestamp": "2026-01-01T00:00:06Z",
         "message": {"role": "user", "content": "Synthetic later request"}},
    ])
    collector.scan()
    assert collector.status == "watching"
    assert collector._cached_events == 0
    identify = Mock(wraps=identified)
    monkeypatch.setattr("sitrails.pi.identified", identify)
    write_records(path, [
        {"type": "message", "id": "last-user", "timestamp": "2026-01-01T00:00:07Z",
         "message": {"role": "user", "content": "Synthetic last request"}},
    ])
    collector.scan()
    assert identify.call_count == 6
    assert collector.status == "watching"


def test_pi_partial_metadata_and_unsupported_version(settings, pi_source):
    root, path = pi_source
    store = Store(settings.home)
    with path.open("ab") as handle:
        handle.write(b'{"type":')
    collector = PiCollector(store, False, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "waiting_for_write"
    trail = store.trails()["items"][0]
    assert all(
        event.get("payload_ref") is None for event in store.export(trail["trail_id"])["events"]
    )
    path.write_text('{"type":"session","version":999,"id":"x","timestamp":"2026-01-01T00:00:00Z"}\n')
    collector.scan()
    assert collector.status == "degraded"
    assert collector.errors


@pytest.mark.parametrize("capture_content", [True, False])
def test_pi_saturated_checkpoint_backs_off_without_replaying_history(
    settings, pi_source, monkeypatch, capture_content,
):
    root, path = pi_source
    original = path.read_bytes()
    clock = [0.0]
    monkeypatch.setattr("sitrails.pi.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_SOURCE_REVISIONS", 5)
    read = Mock(wraps=read_session)
    monkeypatch.setattr("sitrails.pi.read_session", read)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    collector = PiCollector(store, capture_content, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.imported_events == 3
    with store.connection() as db:
        checkpoint = db.execute(
            "SELECT source,checkpoint FROM source_cursors "
            "WHERE source LIKE 'temporary-source-revisions:%'",
        ).fetchone()
    write_records(path, [
        {"type": "message", "id": "later-user", "timestamp": "2026-01-01T00:00:05Z",
         "message": {"role": "user", "content": "Synthetic later request"}},
    ])
    collector.scan()
    assert read.call_count == 2
    expected_error = ["Temporary source revision checkpoint exceeds its limit"]
    assert collector.errors == expected_error
    for due in [5, 15, 35, 75, 155, 315, 615, 915]:
        attempts = read.call_count
        for step in range(10):
            clock[0] = due - 1 + step / 10
            collector.scan()
        assert read.call_count == attempts
        assert collector.status == "degraded"
        assert collector.disclosure()["errors"] == expected_error
        clock[0] = due
        collector.scan()
        assert read.call_count == attempts + 1
    assert collector.imported_events == 3
    assert store.source_checkpoint(checkpoint["source"]) == json.loads(checkpoint["checkpoint"])
    assert store.trails()["items"][0]["event_count"] == 3
    write_records(path, [
        {"type": "message", "id": "newest-user", "timestamp": "2026-01-01T00:00:06Z",
         "message": {"role": "user", "content": "Synthetic newest request"}},
    ])
    attempts = read.call_count
    collector.scan()
    assert read.call_count == attempts + 1
    assert collector.errors == expected_error
    healthy = path.with_name("healthy.jsonl")
    healthy.write_bytes(original)
    attempts = read.call_count
    collector.scan()
    assert read.call_count == attempts + 1
    assert collector.imported_events == 6
    assert collector.status == "degraded"
    path.unlink()
    collector.scan()
    assert collector.status == "watching"
    assert collector.errors == []
    path.write_bytes(original)
    collector.scan()
    assert read.call_count == attempts + 2
    assert collector.status == "watching"


@pytest.mark.parametrize("retain", [True, False])
def test_pi_transient_import_failure_recovers_and_resets_backoff(
    settings, pi_source, monkeypatch, retain,
):
    root, path = pi_source
    clock = [0.0]
    monkeypatch.setattr("sitrails.pi.time.monotonic", lambda: clock[0])
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    persist = Mock(
        wraps=store.import_session, side_effect=sqlite3.OperationalError("synthetic busy"),
    )
    monkeypatch.setattr(store, "import_session", persist)
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "degraded"
    assert store.trails()["total"] == 0
    persist.side_effect = None
    clock[0] = 4.99
    collector.scan()
    assert persist.call_count == 1
    clock[0] = 5
    collector.scan()
    assert persist.call_count == 2
    assert collector.status == "watching"
    assert collector.errors == []
    assert collector.imported_events == 3
    collector.scan()
    assert persist.call_count == 2
    persist.side_effect = sqlite3.OperationalError("synthetic busy")
    write_records(path, [
        {"type": "message", "id": "later-user", "timestamp": "2026-01-01T00:00:05Z",
         "message": {"role": "user", "content": "Synthetic later request"}},
    ])
    collector.scan()
    assert persist.call_count == 3
    persist.side_effect = None
    clock[0] = 10
    collector.scan()
    assert persist.call_count == 4
    assert collector.imported_events == 4
    assert collector.errors == []


@pytest.mark.parametrize("replace", [False, True])
def test_pi_repaired_snapshot_bypasses_backoff(settings, pi_source, monkeypatch, replace):
    root, path = pi_source
    original = path.read_bytes()
    path.write_bytes(original.replace(b'"version": 3', b'"version": 9'))
    failed_info = path.stat()
    monkeypatch.setattr("sitrails.pi.time.monotonic", lambda: 0.0)
    collector = PiCollector(Store(settings.home), True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "degraded"
    repaired = path.with_suffix(".replacement") if replace else path
    repaired.write_bytes(original)
    if replace:
        os.utime(repaired, ns=(failed_info.st_atime_ns, failed_info.st_mtime_ns))
        repaired.replace(path)
    else:
        os.utime(path, ns=(failed_info.st_atime_ns, failed_info.st_mtime_ns + 10**9))
    collector.scan()
    assert collector.status == "watching"
    assert collector.errors == []
    assert collector.imported_events == 3


def test_pi_skips_untouched_archives_and_discovers_later_files(settings, pi_source):
    root, path = pi_source
    old = time.time() - 600
    os.utime(path, (old, old))
    store = Store(settings.home)
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert store.trails()["total"] == 0
    os.utime(path, None)
    collector.scan()
    assert store.trails()["total"] == 1


def test_pi_drops_previously_seen_sessions_after_age_limit(settings, pi_source):
    root, path = pi_source
    store = Store(settings.home)
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.files == 1
    path.write_bytes(path.read_bytes() + b"changed\n")
    stale = time.time() - 6 * 24 * 60 * 60
    os.utime(path, (stale, stale))
    previous_imports = collector.imported_events
    collector.scan()
    assert collector.files == 0
    assert collector.imported_events == previous_imports
    assert collector.errors == []


def test_pi_temporary_restart_does_not_replay_expired_evidence(settings, pi_source):
    root, path = pi_source
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    first = PiCollector(store, True, settings.max_body_bytes, root=root)
    first.scan()
    assert first.imported_events == 3
    restarted_store = Store(settings.home)
    restarted = PiCollector(restarted_store, True, settings.max_body_bytes, root=root)
    restarted.scan()
    assert restarted.imported_events == 0
    assert restarted_store.trails()["total"] == 0
    write_records(path, [
        {"type": "message", "id": "later-user", "parentId": "assistant-1",
         "timestamp": "2026-01-01T00:00:05Z",
         "message": {"role": "user", "content": "New request"}},
    ])
    restarted.scan()
    assert restarted.imported_events == 1
    trail = restarted_store.trails()["items"][0]
    assert len(restarted_store.export(trail["trail_id"])["events"]) == 1


@pytest.mark.parametrize("retain", [True, False])
@pytest.mark.parametrize("capture_content", [True, False])
def test_pi_agent_glass_reports_saved_updates_without_claiming_live(
    settings, pi_source, retain, capture_content,
):
    root, path = pi_source
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain, "redaction_enabled": False})
    glass = AgentGlass(capture_content, settings.max_body_bytes)
    collector = PiCollector(
        store, capture_content, settings.max_body_bytes, root=root,
        on_session_update=glass.sync_pi,
    )
    collector.scan()
    session = glass.snapshot()["sessions"][0]
    assert session["agent"] == "Pi"
    assert session["status"] != "active"
    assert session["active_requests"] == 0
    initial = json.dumps(session)
    assert ("Inspect the project" in initial) == capture_content
    assert "private reasoning" not in initial
    cursor = glass.snapshot()["cursor"]
    collector.scan()
    assert glass.snapshot()["cursor"] == cursor
    secret = "sk-" + "SyntheticCredential1234567890"
    write_records(path, [
        {"type": "message", "id": "result-1", "parentId": "assistant-1",
         "timestamp": "2026-01-01T00:00:03Z",
         "message": {"role": "toolResult", "toolCallId": "call-1", "toolName": "bash",
                     "content": [{"type": "text", "text": "synthetic " + secret}],
                     "isError": False}},
    ])
    collector.scan()
    updates = glass.snapshot(cursor)["sessions"][0]["items"]
    assert len(updates) == 1
    encoded = json.dumps(updates)
    assert secret not in encoded
    assert ("[REDACTED]" in encoded) == capture_content
    assert "reported" in encoded


def test_pi_glass_does_not_replay_temporary_evidence_after_restart(settings, pi_source):
    root, path = pi_source
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    first_glass = AgentGlass(True, settings.max_body_bytes)
    PiCollector(
        store, True, settings.max_body_bytes, root=root,
        on_session_update=first_glass.sync_pi,
    ).scan()
    assert "Inspect the project" in json.dumps(first_glass.snapshot())
    restarted_store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    collector = PiCollector(
        restarted_store, True, settings.max_body_bytes, root=root,
        on_session_update=glass.sync_pi,
    )
    collector.scan()
    assert glass.snapshot()["sessions"] == []
    write_records(path, [
        {"type": "message", "id": "later-user", "parentId": "assistant-1",
         "timestamp": "2026-01-01T00:00:05Z",
         "message": {"role": "user", "content": "Fresh request"}},
    ])
    collector.scan()
    preview = json.dumps(glass.snapshot())
    assert "Fresh request" in preview
    assert "Inspect the project" not in preview


def test_pi_glass_does_not_show_unrecorded_source_history(settings, pi_source):
    from datetime import UTC, datetime

    root, _ = pi_source
    store = Store(settings.home)
    store.capture_after = datetime(2026, 2, 1, tzinfo=UTC)
    glass = AgentGlass(True, settings.max_body_bytes)
    collector = PiCollector(
        store, True, settings.max_body_bytes, root=root,
        on_session_update=glass.sync_pi,
    )
    collector.scan()
    assert collector.status == "watching"
    assert store.trails()["total"] == 0
    assert glass.snapshot()["sessions"] == []


def test_pi_glass_keeps_branch_entries_separate_and_bounds_updates(
    settings, pi_source, monkeypatch,
):
    root, path = pi_source
    write_records(path, [
        {"type": "message", "id": "other-branch", "parentId": "user-1",
         "timestamp": "2026-01-01T00:00:03Z",
         "message": {"role": "assistant", "model": "fixture-model",
                     "content": [{"type": "text", "text": "Other branch"}]}},
    ])
    monkeypatch.setattr("sitrails.agent_glass.MAX_PI_PREVIEW_ENTRIES", 2)
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    collector = PiCollector(
        store, True, settings.max_body_bytes, root=root,
        on_session_update=glass.sync_pi,
    )
    collector.scan()
    session = glass.snapshot()["sessions"][0]
    snapshots = [item["payload"] for item in session["items"]]
    assert len(snapshots) == 2
    assert session["truncated"] is True
    assert [item.get("response") for item in snapshots] == ["Checking.", "Other branch"]
    cursor = glass.snapshot()["cursor"]
    write_records(path, [
        {"type": "message", "id": "next-branch", "parentId": "user-1",
         "timestamp": "2026-01-01T00:00:04Z",
         "message": {"role": "assistant", "model": "fixture-model",
                     "content": [{"type": "text", "text": "Third branch"}]}},
    ])
    collector.scan()
    updates = glass.snapshot(cursor)["sessions"][0]["items"]
    assert len(updates) == 1
    assert updates[0]["payload"]["response"] == "Third branch"


def test_pi_glass_publishes_model_metadata_changes(settings, pi_source):
    root, path = pi_source
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    collector = PiCollector(
        store, True, settings.max_body_bytes, root=root,
        on_session_update=glass.sync_pi,
    )
    collector.scan()
    cursor = glass.snapshot()["cursor"]
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[-1]["message"]["model"] = "new-fixture-model"
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    collector.scan()
    updated = glass.snapshot(cursor)["sessions"]
    assert len(updated) == 1
    assert updated[0]["model"] == "new-fixture-model"


def test_pi_glass_sanitizes_source_labels_when_local_redaction_is_off(settings, pi_source):
    root, path = pi_source
    secret = "sk-" + "SyntheticCredential1234567890"
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[-1]["message"]["model"] = secret
    records[-1]["message"]["content"][-1]["name"] = secret
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    store = Store(settings.home)
    store.save_preferences({"redaction_enabled": False})
    glass = AgentGlass(True, settings.max_body_bytes)
    PiCollector(
        store, True, settings.max_body_bytes, root=root,
        on_session_update=glass.sync_pi,
    ).scan()
    encoded = json.dumps(glass.snapshot())
    assert secret not in encoded
    assert "[REDACTED]" in encoded


@pytest.mark.parametrize("redaction", [True, False])
def test_pi_redaction_and_reasoning_exclusion(settings, pi_source, redaction):
    root, path = pi_source
    secret = "sk-" + "SyntheticCredential1234567890"
    write_records(path, [
        {"type": "message", "id": "secret-1", "parentId": "assistant-1",
         "timestamp": "2026-01-01T00:00:04Z",
         "message": {"role": "user", "content": "synthetic token " + secret}},
    ])
    store = Store(settings.home)
    store.save_preferences({"redaction_enabled": redaction})
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    result = json.dumps(store.export(store.trails()["items"][0]["trail_id"]))
    assert (secret not in result) == redaction
    assert "private reasoning" not in result


@pytest.mark.parametrize("capture_content", [True, False])
@pytest.mark.parametrize("retain", [True, False])
def test_pi_reported_tool_activity_is_inspected(settings, pi_source, capture_content, retain):
    root, path = pi_source
    write_records(path, [
        {"type": "message", "id": "assistant-2", "parentId": "user-1",
         "timestamp": "2026-01-01T00:00:04Z",
         "message": {"role": "assistant", "model": "fixture-model",
                     "content": [{"type": "toolCall", "id": "call-2", "name": "bash",
                                  "arguments": {
                                      "command": "curl http://169.254.169.254/latest/meta-data/"
                                  }}]}},
    ])
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = PiCollector(store, capture_content, settings.max_body_bytes, root=root)
    collector.scan()
    store.scan_threats()
    alerts = store.threat_alerts(AlertQuery())
    assert alerts["total"] == int(capture_content)
    if capture_content:
        assert alerts["items"][0]["rule_id"] == "cloud-metadata-access"
        assert alerts["items"][0]["source"] == "pi_session"
    else:
        assert alerts["coverage"]["unavailable"] > 0


@pytest.mark.parametrize("capture_content", [True, False])
@pytest.mark.parametrize("retain", [True, False])
def test_pi_reported_system_context_is_recorded_and_inspected(
    settings, pi_source, capture_content, retain,
):
    root, path = pi_source
    secret = "sk-" + "SyntheticCredential1234567890"
    write_records(path, [
        {"type": "message", "id": "system-1", "parentId": None,
         "timestamp": "2026-01-01T00:00:04Z",
         "message": {"role": "system", "content": "", "sections": {
             "preamble": "Synthetic credential " + secret,
             "tools": "Synthetic tool description",
         }, "toolsAdded": [{"name": "read", "description": "Read synthetic content"}]}},
    ])
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = PiCollector(store, capture_content, settings.max_body_bytes, root=root)
    collector.scan()
    exported = json.dumps(store.export(store.trails()["items"][0]["trail_id"]))
    assert "session.context" in exported
    assert secret not in exported
    assert ("Synthetic tool description" in exported) == capture_content
    store.scan_threats()
    alerts = store.threat_alerts(AlertQuery())
    assert any(item["rule_id"] == "secret-in-context" for item in alerts["items"]) \
        == capture_content


@pytest.mark.parametrize("with_secret", [True, False])
def test_pi_system_context_keeps_neighboring_and_incomplete_credentials_distinct(
    settings, pi_source, with_secret,
):
    root, path = pi_source
    content = "Harmless incomplete sk-short"
    if with_secret:
        content += " and sk-" + "SyntheticCredential1234567890"
    write_records(path, [{
        "type": "message", "id": "system-1", "parentId": None,
        "timestamp": "2026-01-01T00:00:04Z",
        "message": {"role": "system", "content": "", "sections": {"preamble": content}},
    }])
    store = Store(settings.home)
    PiCollector(store, True, settings.max_body_bytes, root=root).scan()
    store.scan_threats()
    alerts = store.threat_alerts(AlertQuery())
    assert sum(
        item["rule_id"] == "secret-in-context" for item in alerts["items"]
    ) == int(with_secret)


def test_pi_tool_result_links_to_its_parent_branch(settings, pi_source):
    root, path = pi_source
    write_records(path, [
        {"type": "message", "id": "other-branch", "parentId": "user-1",
         "timestamp": "2026-01-01T00:00:03Z",
         "message": {"role": "assistant", "model": "fixture-model",
                     "content": [{"type": "toolCall", "id": "call-1", "name": "bash",
                                  "arguments": {"command": "echo other"}}]}},
        {"type": "message", "id": "result-1", "parentId": "assistant-1",
         "timestamp": "2026-01-01T00:00:04Z",
         "message": {"role": "toolResult", "toolCallId": "call-1", "toolName": "bash",
                     "content": [{"type": "text", "text": "hello"}], "isError": False}},
    ])
    store = Store(settings.home)
    collector = PiCollector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    result = store.export(store.trails()["items"][0]["trail_id"])
    events = result["events"]
    tool = next(event for event in events if event["kind"] == "tool.declared"
                and event["attributes"]["original_event_id"] == "assistant-1")
    completed = next(event for event in events if event["kind"] == "tool.completed")
    assert any(edge["source_event_id"] == completed["event_id"]
               and edge["target_event_id"] == tool["event_id"]
               and edge["kind"] == "derived_from" for edge in result["relationships"])


@pytest.mark.skipif(os.name == "nt", reason="Symlinks require Windows privileges")
def test_pi_does_not_follow_symlinked_sources(settings, pi_source, tmp_path):
    root, path = pi_source
    path.unlink()
    other = tmp_path / "outside"
    other.mkdir()
    (root / "linked").symlink_to(other, target_is_directory=True)
    (root / "--project--" / "linked.jsonl").symlink_to(other / "missing")
    collector = PiCollector(Store(settings.home), True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "searching"
    assert collector.files == 0


@pytest.mark.asyncio
async def test_pi_app_discovery_and_settings(settings, pi_source, monkeypatch):
    root, _ = pi_source
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: root.parents[2])
    app = create_app(replace(settings, copilot_auto_discover=True))
    app.state.pi.scan()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
    ) as client:
        status = (await client.get("/api/status")).json()
        assert status["pi"]["status"] == "watching"
        assert status["pi"]["imported_events"] == 3
        preferences = (await client.get("/api/settings")).json()["preferences"]
        preferences["pi_enabled"] = False
        response = await client.put("/api/settings", json=preferences)
        assert response.status_code == 200
        assert (await client.get("/api/status")).json()["pi"]["enabled"] is False
        assert app.state.store.trails()["total"] == 1


@pytest.mark.asyncio
async def test_pi_live_endpoint_authentication_and_capture(settings, pi_source, monkeypatch):
    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: root.parents[2])
    app = create_app(replace(settings, copilot_auto_discover=True))
    connection_path = settings.home / "pi-live.json"
    async with app.router.lifespan_context(app):
        connection = json.loads(connection_path.read_text())
        assert connection["port"] == settings.port
        if os.name != "nt":
            assert connection_path.stat().st_mode & 0o077 == 0
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            frame = {
                "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 1,
                "session_id": records[0]["id"], "session_path": str(path),
                "session_started_at": records[0]["timestamp"], "message_id": str(uuid4()),
                "model": "fixture-model", "text": "Synthetic streaming ", "running": True,
            }
            assert (await client.post("/api/pi/live", json=frame)).status_code == 401
            headers = {"x-sitrails-pi-token": connection["token"]}
            response = await client.post("/api/pi/live", json=frame, headers=headers)
            assert response.status_code == 200
            status = (await client.get("/api/status")).json()
            assert status["pi_live"]["accepted_events"] == 1
            assert connection["token"] not in json.dumps(status)
            assert "Synthetic streaming" in json.dumps(app.state.agent_glass.snapshot())
            frame.update(type="entry", sequence=2, header=records[0], entry=records[2],
                         text="Checking.")
            response = await client.post("/api/pi/live", json=frame, headers=headers)
            assert response.status_code == 200
            assert app.state.store.trails()["total"] == 1
    assert not connection_path.exists()


async def test_pi_live_timeout_does_not_trigger_idle_collector_scans(
    settings, pi_source, monkeypatch,
):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: root.parents[2])
    monkeypatch.setattr("sitrails.app.IDLE_POLL_SECONDS", 0.5)
    monkeypatch.setattr("sitrails.app.HOUSEKEEPING_INTERVAL_SECONDS", 0.02)
    monkeypatch.setattr("sitrails.pi_stream.LIVE_TIMEOUT_SECONDS", 0.06)
    app = create_app(replace(settings, copilot_auto_discover=True))
    calls = []

    def scan():
        calls.append(time.monotonic())
        return False

    monkeypatch.setattr(app.state.store, "scan_threats", scan)
    async with app.router.lifespan_context(app):
        deadline = asyncio.get_running_loop().time() + 2
        while not calls:
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.03)
        assert len(calls) == 1
        connection = json.loads((settings.home / "pi-live.json").read_text())
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            frame = {
                "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 1,
                "session_id": header["id"], "session_path": str(path),
                "session_started_at": header["timestamp"], "message_id": str(uuid4()),
                "model": "fixture-model", "text": "Synthetic live ", "running": True,
            }
            response = await client.post(
                "/api/pi/live", json=frame,
                headers={"x-sitrails-pi-token": connection["token"]},
            )
            assert response.status_code == 200
            deadline = asyncio.get_running_loop().time() + 0.35
            while not app.state.pi_live.coverage_gaps:
                assert asyncio.get_running_loop().time() < deadline
                await asyncio.sleep(0.005)
            assert len(calls) == 1
            assert app.state.pi_live.last_error == (
                "Pi live stream stopped without a completion event"
            )
            assert not app.state.pi_live.active_streams


@pytest.mark.asyncio
async def test_pi_live_endpoint_enforces_origin_media_type_and_body_limit(
    settings, pi_source, monkeypatch,
):
    root, _ = pi_source
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: root.parents[2])
    app = create_app(replace(settings, copilot_auto_discover=True, max_body_bytes=1024))
    async with app.router.lifespan_context(app):
        connection = json.loads((settings.home / "pi-live.json").read_text())
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            headers = {"x-sitrails-pi-token": connection["token"]}
            response = await client.post(
                "/api/pi/live", json={}, headers={**headers, "origin": "https://evil.invalid"},
            )
            assert response.status_code == 403
            response = await client.post("/api/pi/live", content="{}", headers=headers)
            assert response.status_code == 415
            response = await client.post(
                "/api/pi/live", content=b"{" + b"x" * 2048,
                headers={**headers, "content-type": "application/json"},
            )
            assert response.status_code == 413
            status = (await client.get("/api/status")).json()
            assert status["pi_live"]["coverage_gaps"] == 1
            assert status["degraded"] is True
            assert connection["token"] not in json.dumps(status)


@pytest.mark.asyncio
async def test_disabling_pi_marks_live_preview_interrupted(settings, pi_source, monkeypatch):
    root, path = pi_source
    header = json.loads(path.read_text().splitlines()[0])
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: root.parents[2])
    app = create_app(replace(settings, copilot_auto_discover=True))
    async with app.router.lifespan_context(app):
        connection = json.loads((settings.home / "pi-live.json").read_text())
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            frame = {
                "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 1,
                "session_id": header["id"], "session_path": str(path),
                "session_started_at": header["timestamp"], "message_id": str(uuid4()),
                "model": "fixture-model", "text": "Synthetic live ", "running": True,
            }
            response = await client.post(
                "/api/pi/live", json=frame,
                headers={"x-sitrails-pi-token": connection["token"]},
            )
            assert response.status_code == 200
            preferences = (await client.get("/api/settings")).json()["preferences"]
            preferences["pi_enabled"] = False
            assert (await client.put("/api/settings", json=preferences)).status_code == 200
            session = app.state.agent_glass.snapshot()["sessions"][0]
            assert session["active_requests"] == 0
            assert session["status"] == "error"
            assert session["truncated"] is True
            assert not (settings.home / "pi-live.json").exists()


@pytest.mark.asyncio
async def test_pi_live_settings_and_connection_failures_are_atomic(
    settings, pi_source, monkeypatch,
):
    root, _ = pi_source
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: root.parents[2])
    app = create_app(replace(settings, copilot_auto_discover=True))
    connection_path = settings.home / "pi-live.json"
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            preferences = (await client.get("/api/settings")).json()["preferences"]
            assert preferences["capture_pi_reasoning"] is False
            preferences["capture_pi_reasoning"] = True
            assert (await client.put("/api/settings", json=preferences)).status_code == 200
            assert json.loads(connection_path.read_text())["capture_pi_reasoning"] is True
            invalid = {**preferences, "capture_content": False}
            assert (await client.put("/api/settings", json=invalid)).status_code == 422
            changed = {**preferences, "capture_pi_reasoning": False}

            def unavailable(*_args):
                raise OSError("synthetic connection failure")

            with monkeypatch.context() as scoped:
                scoped.setattr("sitrails.app.publish_connection", unavailable)
                assert (await client.put("/api/settings", json=changed)).status_code == 409
            assert (await client.get("/api/settings")).json()["preferences"] == preferences
            assert json.loads(connection_path.read_text())["capture_pi_reasoning"] is True

            def database_error(*_args):
                raise sqlite3.OperationalError("synthetic database failure")

            with monkeypatch.context() as scoped:
                scoped.setattr(app.state.store, "save_preferences", database_error)
                assert (await client.put("/api/settings", json=changed)).status_code == 503
            assert (await client.get("/api/settings")).json()["preferences"] == preferences
            assert json.loads(connection_path.read_text())["capture_pi_reasoning"] is True


@pytest.mark.parametrize("width", [1540, 390])
def test_pi_browser_status_and_toggle(settings, pi_source, monkeypatch, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from network import serve
    from playwright.sync_api import expect, sync_playwright

    root, _ = pi_source
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: root.parents[2])
    with serve(lambda port: create_app(replace(
        settings, port=port, copilot_auto_discover=True,
    ))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base)
                expect(page.locator("#capture-source")).to_contain_text("Pi")
                expect(page.locator("#transparency")).to_contain_text("Pi saved sessions")
                page.goto(base + "/#settings")
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-pi")).to_be_checked()
                expect(page.locator("#setting-pi-reasoning")).not_to_be_checked()
                page.locator("#setting-pi-reasoning").check()
                page.locator("#setting-pi").uncheck()
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                page.reload()
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-pi")).not_to_be_checked()
                expect(page.locator("#setting-pi-reasoning")).to_be_checked()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
@pytest.mark.parametrize("retain", [True, False])
def test_pi_authenticated_live_events_render_in_browser(
    settings, pi_source, monkeypatch, request, width, retain,
):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from network import serve
    from playwright.sync_api import expect, sync_playwright

    root, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: root.parents[2])
    Store(settings.home).save_preferences({
        "audit_trails_enabled": retain, "capture_pi_reasoning": True,
    })
    with serve(lambda port: create_app(replace(
        settings, port=port, copilot_auto_discover=True, proxy_enabled=False,
    ))) as (_, base):
        connection = json.loads((settings.home / "pi-live.json").read_text())
        frame = {
            "version": 1, "type": "snapshot", "stream_id": str(uuid4()), "sequence": 1,
            "session_id": records[0]["id"], "session_path": str(path),
            "session_started_at": records[0]["timestamp"], "message_id": str(uuid4()),
            "model": "fixture-model", "text": "Streaming synthetic response ",
            "thinking": "Reported thinking ", "running": True,
        }
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#agent-glass")
                headers = {"x-sitrails-pi-token": connection["token"]}
                assert page.request.post(base + "/api/pi/live", data=frame, headers=headers).ok
                pane = page.locator(".glass-pane").filter(has_text="Pi")
                expect(pane).to_contain_text("Streaming synthetic response")
                expect(pane).to_contain_text("Reported thinking")
                expect(page.locator("#glass-count")).to_contain_text("1 live")
                frame.update(type="entry", sequence=2, header=records[0], entry=records[2],
                             text="Checking.", thinking="Reported thinking")
                assert page.request.post(base + "/api/pi/live", data=frame, headers=headers).ok
                expect(pane).to_contain_text("Checking.")
                frame.update(type="tool_start", sequence=3, header=None, entry=None,
                             tool_call_id="call-1", tool_name="bash",
                             tool_arguments={"command": "echo synthetic"})
                assert page.request.post(base + "/api/pi/live", data=frame, headers=headers).ok
                expect(pane).to_contain_text("echo synthetic")
                frame.update(type="end", sequence=4, running=False, tool_call_id=None,
                             tool_name=None, tool_arguments=None, entry_id="assistant-1")
                assert page.request.post(base + "/api/pi/live", data=frame, headers=headers).ok
                expect(page.locator("#glass-count")).to_contain_text("0 live")
                expect(pane).to_contain_text("Reported thinking")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
@pytest.mark.parametrize("retain", [True, False])
def test_pi_agent_glass_browser_updates(settings, pi_source, monkeypatch, request, width, retain):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from network import serve
    from playwright.sync_api import expect, sync_playwright

    root, path = pi_source
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: root.parents[2])
    monkeypatch.setattr("sitrails.app.IDLE_POLL_SECONDS", 0.1)
    Store(settings.home).save_preferences({"audit_trails_enabled": retain})
    with serve(lambda port: create_app(replace(
        settings, port=port, copilot_auto_discover=True, proxy_enabled=False,
    ))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#agent-glass")
                pane = page.locator(".glass-pane").filter(has_text="Pi")
                expect(pane).to_contain_text("Inspect the project", timeout=12000)
                expect(pane).to_contain_text("Checking.")
                expect(pane).to_contain_text("echo hello")
                expect(pane).to_contain_text("execution are not independently observed")
                expect(page.locator("#glass-count")).to_contain_text("0 live")
                write_records(path, [
                    {"type": "message", "id": "result-1", "parentId": "assistant-1",
                     "timestamp": "2026-01-01T00:00:03Z",
                     "message": {"role": "toolResult", "toolCallId": "call-1",
                                 "toolName": "bash", "content": [
                                     {"type": "text", "text": "Synthetic tool result"}
                                 ], "isError": False}},
                ])
                expect(pane).to_contain_text("Synthetic tool result", timeout=12000)
                expect(pane).to_contain_text("execution not independently verified")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
@pytest.mark.parametrize("saved_first", [True, False])
def test_pi_live_preview_reconciles_with_saved_entry_in_browser(
    settings, pi_source, request, width, saved_first,
):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from network import serve
    from playwright.sync_api import expect, sync_playwright

    _, path = pi_source
    records = [json.loads(line) for line in path.read_text().splitlines()]
    batch, _ = normalize(path, records, True, settings.max_body_bytes)
    message_id = uuid4()
    with serve(lambda port: create_app(replace(settings, port=port))) as (app, base):
        glass = app.state.agent_glass
        glass.sync_pi_live(
            batch.trail_id, message_id, batch.started_at, batch.model,
            "Live output ", running=True,
        )
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#agent-glass")
                pane = page.locator(".glass-pane").filter(has_text="Pi")
                expect(pane).to_contain_text("Live output")
                expect(page.locator("#glass-count")).to_contain_text("1 live")
                if saved_first:
                    glass.sync_pi(batch)
                    expect(pane).to_contain_text("echo hello")
                glass.sync_pi_live(
                    batch.trail_id, message_id, batch.started_at, batch.model,
                    "Checking.", running=False, entry_id="assistant-1",
                )
                expect(pane).to_contain_text("Checking.")
                if not saved_first:
                    glass.sync_pi(batch)
                expect(pane).to_contain_text("echo hello")
                expect(pane.locator(".glass-response")).to_have_count(1)
                expect(pane).not_to_contain_text("Live output")
                expect(page.locator("#glass-count")).to_contain_text("0 live")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_polling_adapts_to_activity_and_visibility(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from network import serve
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (app, base):
        trail_id, message_id = uuid4(), uuid4()
        started = datetime.now(UTC)
        glass = app.state.agent_glass
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                requests = []
                page.on("request", lambda request: requests.append(request.url)
                        if "/api/agent-glass?since=" in request.url else None)
                page.goto(base + "/#agent-glass")
                expect(page.locator("#glass-count")).to_contain_text("0 live")
                page.wait_for_timeout(100)
                count = len(requests)
                page.wait_for_timeout(1200)
                assert len(requests) - count <= 1
                glass.sync_pi_live(
                    trail_id, message_id, started, "fixture", "Synthetic live ", running=True,
                )
                expect(page.locator("#glass-count")).to_contain_text("1 live", timeout=5000)
                count = len(requests)
                page.wait_for_timeout(1000)
                assert len(requests) - count >= 2
                page.evaluate("""() => {
                    Object.defineProperty(document, 'hidden', {configurable: true, value: true});
                    document.dispatchEvent(new Event('visibilitychange'));
                }""")
                page.wait_for_timeout(100)
                count = len(requests)
                glass.sync_pi_live(
                    trail_id, message_id, started, "fixture", "Synthetic complete", running=False,
                )
                page.wait_for_timeout(1000)
                assert len(requests) == count
                page.evaluate("""() => {
                    Object.defineProperty(document, 'hidden', {configurable: true, value: false});
                    document.dispatchEvent(new Event('visibilitychange'));
                }""")
                expect(page.locator("#glass-count")).to_contain_text("0 live", timeout=1500)
                expect(page.locator(".glass-pane")).to_contain_text("Synthetic complete")
            finally:
                browser.close()
