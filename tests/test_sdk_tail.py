from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from test_copilot import CANARY, record, sdk_records, write_log

from sitrails.agent_glass import AgentGlass
from sitrails.collector import CopilotCollector
from sitrails.copilot import MAX_SESSION_BYTES, CopilotAdapter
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
