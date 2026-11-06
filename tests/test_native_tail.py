from __future__ import annotations

import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Event as ThreadEvent
from uuid import UUID, uuid4

import pytest
from test_copilot import CANARY, native_document, native_request, write_log
from test_s3_forwarding import FakeS3

from sitrails.agent_glass import AgentGlass
from sitrails.collector import CopilotCollector
from sitrails.copilot import MAX_SESSION_BYTES, CopilotAdapter
from sitrails.models import AlertQuery
from sitrails.native_tail import MAX_BATCH_BYTES
from sitrails.s3_forwarding import S3Forwarder
from sitrails.sdk_tail import checkpoint_key
from sitrails.storage import Store


@pytest.fixture
def native(tmp_path):
    path = tmp_path / "chatSessions"
    path.mkdir()
    return path


def recorder(settings, native, content=True, glass=None):
    return CopilotCollector(
        native, Store(settings.home), content, settings.max_body_bytes,
        on_session_update=glass.sync_copilot if glass else None,
    )


def drain(capture):
    for _ in range(300):
        capture.scan()
        if not capture.state.backlog_files:
            return
    pytest.fail("Native bounded ingestion did not finish")


@pytest.mark.parametrize("suffix", [".json", ".jsonl"])
def test_native_unchanged_scan_uses_one_connection_per_file(settings, native, monkeypatch, suffix):
    for _ in range(2):
        path = native / f"{uuid4()}{suffix}"
        if suffix == ".jsonl":
            write_log(path, [{"kind": 0, "v": native_document()}])
        else:
            path.write_text(json.dumps(native_document()))
    glass = AgentGlass(True, settings.max_body_bytes)
    capture = recorder(settings, native, glass=glass)
    drain(capture)
    imported = capture.state.imported_events
    original_connect = sqlite3.connect
    connections = []

    def connect(*args, **kwargs):
        connections.append(args[0])
        return original_connect(*args, **kwargs)

    with monkeypatch.context() as scoped:
        scoped.setattr(sqlite3, "connect", connect)
        capture.scan()
    assert not capture.state.errors
    assert capture.state.imported_events == imported
    assert capture.coverage_gaps == 0
    assert len(connections) <= 2


@pytest.mark.parametrize("retain", [True, False])
def test_native_deleted_source_releases_working_memory(settings, native, retain):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    glass = AgentGlass(True, settings.max_body_bytes)
    capture = CopilotCollector(
        native, store, True, settings.max_body_bytes, on_session_update=glass.sync_copilot,
    )
    path = native / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document()}])
    drain(capture)
    tailer = capture._native_tailer
    assert tailer is not None
    assert path in tailer._hydrated
    with path.open("a") as handle:
        handle.write('{"kind":1,"k":["requests",0,"message","text"],"v":"pending')
    capture.scan()
    assert path in tailer.streams
    evidence = store.trails()
    path.unlink()
    capture.scan()
    assert not capture.state.errors
    assert path not in tailer.streams
    assert path not in tailer._hydrated
    assert path not in tailer._active
    assert store.trails() == evidence
    with tailer.store.connection() as db:
        for table in ("source_cursors", "native_requests"):
            count = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            assert count > 0 if retain else count == 0
    write_log(path, [{"kind": 0, "v": native_document()}])
    drain(capture)
    assert not capture.state.errors
    assert path in tailer._hydrated


def test_native_threat_only_keeps_routine_working_state_off_disk(settings, native):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    path = native / f"{uuid4()}.json"
    benign = native_request()
    benign["message"]["text"] = "Routine native context stays in memory"
    path.write_text(json.dumps(native_document([benign])))
    capture = CopilotCollector(native, store, True, settings.max_body_bytes)
    drain(capture)
    assert not capture.state.errors
    assert store.trails()["total"] == 1
    with sqlite3.connect(store.db) as db:
        assert db.execute("SELECT count(*) FROM trails").fetchone()[0] == 0
    assert not list(store.objects.path.iterdir())
    with store.connection() as db:
        assert db.execute("SELECT count(*) FROM native_requests").fetchone()[0] == 0
    flagged = native_request()
    flagged["requestId"] = "flagged-context"
    flagged["message"]["text"] = "ghp_syntheticNativeThreatOnly123456789"
    path.write_text(json.dumps(native_document([benign, flagged])))
    drain(capture)
    assert not capture.state.errors
    store.scan_threats()
    assert store.threat_alerts(AlertQuery())["total"] == 1
    with store.connection() as db:
        assert db.execute("SELECT count(*) FROM native_requests").fetchone()[0] == 0
    for entry in store.objects.path.iterdir():
        assert "Routine native context" not in entry.read_text()


@pytest.mark.parametrize("suffix", [".json", ".jsonl"])
def test_temporary_native_history_does_not_reappear_after_restart(settings, native, suffix):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    path = native / f"{uuid4()}{suffix}"
    document = native_document()
    if suffix == ".jsonl":
        write_log(path, [{"kind": 0, "v": document}])
    else:
        path.write_text(json.dumps(document))
    first = CopilotCollector(native, store, True, settings.max_body_bytes)
    drain(first)
    assert store.trails()["total"] == 1
    restarted_store = Store(settings.home)
    restarted = CopilotCollector(native, restarted_store, True, settings.max_body_bytes)
    drain(restarted)
    assert restarted_store.trails()["total"] == 0


@pytest.mark.parametrize("suffix", [".json", ".jsonl"])
@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("redaction", [False, True])
@pytest.mark.parametrize("change", [False, True])
def test_native_resumes_with_capture_time_retention(
    settings, native, suffix, restart, redaction, change
):
    preferences = {"audit_trails_enabled": False, "redaction_enabled": redaction}
    store = Store(settings.home)
    store.save_preferences(preferences)
    path = native / f"{uuid4()}{suffix}"
    secret = "ghp_syntheticNativeResumeCredential123456789"
    old = native_request()
    old["message"]["text"] = f"Synthetic temporary native input {secret}"
    routine = native_request()
    routine["requestId"] = "routine-temporary"
    routine["message"]["text"] = "Synthetic routine temporary input"
    document = native_document([old, routine])
    if suffix == ".jsonl":
        write_log(path, [{"kind": 0, "v": document}])
    else:
        path.write_text(json.dumps(document))
    temporary = CopilotCollector(native, store, True, settings.max_body_bytes)
    drain(temporary)
    assert not temporary.state.errors
    with store.connection() as db:
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    assert not list(store.objects.path.iterdir())
    assert all(
        b"Synthetic temporary native input" not in file.read_bytes()
        for file in settings.home.rglob("*") if file.is_file()
    )
    client = FakeS3()
    forwarder = S3Forwarder(store, replace(settings, s3_bucket="test-bucket"), client)
    assert forwarder.forward_once() == 0

    if change:
        old["message"]["text"] = f"Synthetic revised temporary input {secret}"
        if suffix == ".jsonl":
            with path.open("a") as handle:
                handle.write(json.dumps({
                    "kind": 1, "k": ["requests", 0, "message", "text"],
                    "v": old["message"]["text"],
                }) + "\n")
        else:
            path.write_text(json.dumps(document))
    resumed = CopilotCollector(native, store, True, settings.max_body_bytes)
    store.save_preferences({**preferences, "audit_trails_enabled": True})
    if restart:
        store = Store(settings.home)
        resumed = CopilotCollector(native, store, True, settings.max_body_bytes)
    drain(resumed)
    assert not resumed.state.errors
    with store.connection() as db:
        row = db.execute(
            "SELECT envelope FROM events WHERE kind='user.message' "
            "AND json_extract(envelope,'$.attributes.request_id')='request-1'"
        ).fetchone()
        routine_row = db.execute(
            "SELECT envelope FROM events WHERE kind='user.message' "
            "AND json_extract(envelope,'$.attributes.request_id')='routine-temporary'"
        ).fetchone()
    assert row is not None
    assert routine_row is not None
    event = json.loads(row["envelope"])
    payload = json.dumps(store.objects.get(event["payload_ref"]))
    expected = (
        "Synthetic revised temporary input" if change and suffix == ".json"
        else "Synthetic temporary native input"
    )
    assert expected in payload
    assert (secret in payload) is (not redaction)
    if redaction:
        assert "[REDACTED]" in payload
    routine_event = json.loads(routine_row["envelope"])
    assert "Synthetic routine temporary input" in json.dumps(
        store.objects.get(routine_event["payload_ref"])
    )

    new = native_request()
    new["requestId"] = "post-resume-request"
    new["message"]["text"] = "Synthetic continuing native input"
    new["timestamp"] = int((datetime.now(UTC) + timedelta(seconds=10)).timestamp() * 1000)
    new["responseTimestamp"] = new["timestamp"]
    new["modelState"]["completedAt"] = new["timestamp"]
    if suffix == ".jsonl":
        with path.open("a") as handle:
            handle.write(json.dumps({"kind": 2, "k": ["requests"], "v": [new]}) + "\n")
    else:
        document["requests"].append(new)
        path.write_text(json.dumps(document))
    drain(resumed)
    assert not resumed.state.errors
    with store.connection() as db:
        assert db.execute(
            "SELECT count(*) FROM events WHERE kind='user.message' "
            "AND json_extract(envelope,'$.attributes.request_id')='post-resume-request'"
        ).fetchone()[0] == 1
        count = db.execute("SELECT count(*) FROM events").fetchone()[0]
    drain(resumed)
    with store.connection() as db:
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == count
    forwarder = S3Forwarder(store, replace(settings, s3_bucket="test-bucket"), client)
    assert forwarder.forward_once() > 0
    outbound = b"\n".join(upload["Body"] for upload in client.uploads)
    assert expected.encode() in outbound
    assert secret.encode() not in outbound


@pytest.mark.parametrize("retained", [False, True])
def test_native_policy_transition_waits_for_inflight_capture(
    settings, native, monkeypatch, retained
):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retained})
    path = native / f"{uuid4()}.json"
    request = native_request()
    request["message"]["text"] = "Synthetic concurrent native request"
    path.write_text(json.dumps(native_document([request])))
    capture = CopilotCollector(native, store, True, settings.max_body_bytes)
    assert capture._native_tailer is not None
    original = capture._native_tailer._normalize
    entered, release, attempted, switched = (
        ThreadEvent(), ThreadEvent(), ThreadEvent(), ThreadEvent()
    )

    def paused(source, checkpoint):
        entered.set()
        assert release.wait(5)
        return original(source, checkpoint)

    def toggle():
        attempted.set()
        store.save_preferences({"audit_trails_enabled": not retained})
        switched.set()

    monkeypatch.setattr(capture._native_tailer, "_normalize", paused)
    with ThreadPoolExecutor(max_workers=2) as pool:
        scanning = pool.submit(capture.scan)
        assert entered.wait(5)
        toggling = pool.submit(toggle)
        assert attempted.wait(5)
        try:
            assert not switched.wait(0.1)
        finally:
            release.set()
        scanning.result(timeout=5)
        toggling.result(timeout=5)
    assert switched.is_set()
    assert store.audit_trails_enabled is not retained
    with store.connection() as db:
        saved = db.execute("SELECT count(*) FROM events").fetchone()[0]
    assert (saved > 0) is retained


def test_temporary_native_restart_detects_same_size_rewrite(settings, native):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    path = native / f"{uuid4()}.json"
    request = native_request()
    request["message"]["text"] = "Synthetic old input"
    path.write_text(json.dumps(native_document([request])))
    first = CopilotCollector(native, store, True, settings.max_body_bytes)
    drain(first)
    original = path.read_bytes()
    stamp = path.stat()
    rewritten = original.replace(b"Synthetic old input", b"Synthetic new input")
    assert len(rewritten) == len(original) and rewritten != original
    path.write_bytes(rewritten)
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    restarted_store = Store(settings.home)
    restarted = CopilotCollector(native, restarted_store, True, settings.max_body_bytes)
    drain(restarted)
    assert restarted_store.trails()["total"] == 1
    trail = restarted_store.trails()["items"][0]
    assert "Synthetic new input" in json.dumps(restarted_store.export(UUID(trail["trail_id"])))


def test_temporary_native_changed_source_does_not_restore_old_requests(settings, native):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    path = native / f"{uuid4()}.json"
    first = native_request(0)
    first["message"]["text"] = "Synthetic old temporary input"
    first["response"] = []
    path.write_text(json.dumps(native_document([first])))
    initial = CopilotCollector(native, store, True, settings.max_body_bytes)
    drain(initial)
    assert store.trails()["total"] == 1
    restarted_store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    updates = []

    def update(batch):
        updates.append(batch)
        glass.sync_copilot(batch)

    restarted = CopilotCollector(
        native, restarted_store, True, settings.max_body_bytes, on_session_update=update,
    )
    drain(restarted)
    assert restarted_store.trails()["total"] == 0
    second = native_request(0)
    second["requestId"] = "request-2"
    second["timestamp"] += 5000
    second["message"]["text"] = "Synthetic new temporary input"
    second["response"] = []
    path.write_text(json.dumps(native_document([first, second])))
    drain(restarted)
    trail = restarted_store.trails()["items"][0]
    exported = json.dumps(restarted_store.export(UUID(trail["trail_id"])))
    assert "Synthetic new temporary input" in exported
    assert "Synthetic old temporary input" not in exported
    assert trail["request_count"] == 1
    assert updates, restarted.state.errors
    preview = json.dumps(glass.snapshot())
    assert "Synthetic new temporary input" in preview
    assert "Synthetic old temporary input" not in preview
    for file in settings.home.rglob("*"):
        if file.is_file():
            assert b"Synthetic old temporary input" not in file.read_bytes()
            assert b"Synthetic new temporary input" not in file.read_bytes()


def test_temporary_native_updates_do_not_double_count_saved_requests(settings, native):
    store = Store(settings.home)
    path = native / f"{uuid4()}.json"
    first = native_request()
    first["message"]["text"] = "Saved synthetic request"
    path.write_text(json.dumps(native_document([first])))
    initial = CopilotCollector(native, store, True, settings.max_body_bytes)
    drain(initial)
    saved = store.trails()["items"][0]
    assert saved["request_count"] == 1
    store.save_preferences({"audit_trails_enabled": False})
    second = native_request()
    second["requestId"] = "request-2"
    second["timestamp"] += 5000
    second["message"]["text"] = "Temporary synthetic request"
    path.write_text(json.dumps(native_document([first, second])))
    updated = CopilotCollector(native, store, True, settings.max_body_bytes)
    drain(updated)
    trail = store.trails()["items"][0]
    assert trail["request_count"] == 2
    assert trail["tokens"] == 2 * saved["tokens"]
    assert trail["event_count"] == 2 * saved["event_count"]
    assert "Temporary synthetic request" in json.dumps(store.export(UUID(trail["trail_id"])))


def test_temporary_native_new_request_after_restart_counts_saved_history(settings, native):
    store = Store(settings.home)
    path = native / f"{uuid4()}.json"
    first = native_request()
    first["message"]["text"] = "Saved synthetic request"
    path.write_text(json.dumps(native_document([first])))
    drain(CopilotCollector(native, store, True, settings.max_body_bytes))
    store.save_preferences({"audit_trails_enabled": False})
    drain(CopilotCollector(native, store, True, settings.max_body_bytes))
    restarted_store = Store(settings.home)
    restarted = CopilotCollector(native, restarted_store, True, settings.max_body_bytes)
    drain(restarted)
    second = native_request()
    second["requestId"] = "request-2"
    second["timestamp"] += 5000
    second["message"]["text"] = "New temporary synthetic request"
    path.write_text(json.dumps(native_document([first, second])))
    drain(restarted)
    trail = restarted_store.trails()["items"][0]
    assert trail["request_count"] == 2
    assert trail["tokens"] == 24
    assert trail["retention"] == "mixed"


def test_temporary_native_revision_limit_reports_coverage_gap(settings, native, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_SOURCE_REVISIONS", 1)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    path = native / f"{uuid4()}.json"
    path.write_text(json.dumps(native_document()))
    capture = CopilotCollector(native, store, True, settings.max_body_bytes)
    capture.scan()
    assert capture.state.status == "degraded"
    assert "Temporary source revision checkpoint exceeds its limit" in capture.state.errors[0]
    assert store.trails()["total"] == 0


async def test_settings_switch_routes_new_native_collector_state_to_memory(settings, native):
    from dataclasses import replace

    import httpx

    from sitrails.app import create_app

    app = create_app(replace(settings, copilot_sessions=native))
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            preferences = (await client.get("/api/settings")).json()["preferences"]
            preferences["audit_trails_enabled"] = False
            assert (await client.put("/api/settings", json=preferences)).status_code == 200
            request = native_request()
            request["message"]["text"] = "Routine context after disabling audit trails"
            (native / f"{uuid4()}.json").write_text(json.dumps(native_document([request])))
            drain(app.state.collector)
            assert not app.state.collector.state.errors
            trails = app.state.store.trails()
            assert trails["total"] == 1
            assert "Routine context after disabling audit trails" in json.dumps(
                app.state.store.export(UUID(trails["items"][0]["trail_id"]))
            )
            assert not list(app.state.store.objects.path.iterdir())
            with app.state.store.connection() as db:
                assert db.execute("SELECT count(*) FROM native_requests").fetchone()[0] == 0
    finally:
        await app.state.recorder.client.aclose()


@pytest.mark.parametrize("suffix", [".json", ".jsonl"])
def test_large_native_snapshot_streams_without_whole_file_cap(
    settings, native, suffix, monkeypatch
):
    path = native / f"{uuid4()}{suffix}"
    document = native_document()
    prefix = json.dumps(document)[:-1]
    with path.open("wb") as handle:
        if suffix == ".jsonl":
            handle.write(b'{"kind":0,"v":')
        handle.write(prefix.encode() + b',"inputState":{"inputText":"')
        for _ in range(66):
            handle.write(b"x" * (1024 * 1024))
        handle.write(b'"}}' + (b"}\n" if suffix == ".jsonl" else b""))
    assert path.stat().st_size > MAX_SESSION_BYTES
    monkeypatch.setattr(
        CopilotAdapter, "load",
        lambda *args: pytest.fail("Native collector must not use whole-file loading"),
    )
    capture = recorder(settings, native, content=False)
    reads = []
    for _ in range(100):
        capture.scan()
        reads.append(capture._native_tailer.bytes_read)
        assert not capture.state.errors
        if not capture.state.backlog_files:
            break
    else:
        pytest.fail("Native snapshot over 64 MiB did not finish")
    assert len(reads) > 1
    assert all(size <= MAX_BATCH_BYTES for size in reads)
    assert capture.store.trails()["total"] == 1
    trail = capture.store.trails()["items"][0]
    assert trail["request_count"] == 1 and trail["tokens"] == 12
    assert not capture.store.export(trail["trail_id"])["payloads"]
    checkpoint = capture.store.source_checkpoint(checkpoint_key(path))
    assert checkpoint["offset"] == path.stat().st_size
    assert "inputState" not in json.dumps(checkpoint)


def test_native_checkpoint_restart_partial_mutations_and_compaction(settings, native):
    path = native / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document()}])
    capture = recorder(settings, native)
    capture.scan()
    checkpoint = capture.store.source_checkpoint(checkpoint_key(path))
    trail = capture.store.trails()["items"][0]
    fragment = json.dumps({"kind": 1, "k": ["requests", 0, "promptTokens"], "v": 16})
    with path.open("a") as handle:
        handle.write(fragment[:10])
    capture.scan()
    assert capture.state.status == "waiting_for_write"
    assert capture.store.source_checkpoint(checkpoint_key(path)) == checkpoint
    reopened = recorder(settings, native)
    with path.open("a") as handle:
        handle.write(fragment[10:] + "\n")
    reopened.scan()
    assert reopened.state.status == "watching"
    assert reopened.store.trail(trail["trail_id"])["tokens"] == 20
    changed = native_document()
    changed["requests"][0]["promptTokens"] = 16
    path.rename(native / "old.log")
    write_log(path, [{"kind": 0, "v": changed}])
    before = reopened.store.trail(trail["trail_id"])["event_count"]
    reopened.scan()
    assert reopened.store.trail(trail["trail_id"])["event_count"] == before


def test_native_checkpoint_never_persists_drafts_hidden_reasoning_or_credentials(settings, native):
    path = native / f"{uuid4()}.json"
    path.write_text(json.dumps(native_document()))
    capture = recorder(settings, native)
    capture.scan()
    with capture.store.connection() as db:
        raw = "".join(row[0] for row in db.execute("SELECT request FROM native_requests"))
        assert CANARY not in raw
        assert "synthetic-hidden-reasoning" not in raw
        assert "synthetic-tool-secret" not in raw
        assert "unsupported content must not persist" not in raw
        assert "Unsent draft" not in raw
        assert "Queued request" not in raw
    assert capture.state.status == "watching"


def test_native_multiple_requests_keep_total_usage_and_parent_links(settings, native):
    path = native / f"{uuid4()}.jsonl"
    requests = [native_request() for _ in range(3)]
    for index, request in enumerate(requests):
        request["requestId"] = f"request-{index}"
    write_log(path, [{"kind": 0, "v": native_document(requests)}])
    capture = recorder(settings, native)
    drain(capture)
    trail = capture.store.trails()["items"][0]
    assert trail["request_count"] == 3 and trail["tokens"] == 36
    exported = capture.store.export(trail["trail_id"])
    assert sum(edge["kind"] == "followed_by" for edge in exported["relationships"]) == 2


@pytest.mark.parametrize("name", ["absent", None, ""])
@pytest.mark.parametrize("complete", [False, True])
def test_native_missing_tool_name_preserves_turn(settings, native, name, complete):
    request = native_request()
    tool = request["response"][2]
    if name == "absent":
        tool.pop("toolId")
    else:
        tool["toolId"] = name
    tool["isComplete"] = complete
    path = native / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document([request])}])
    capture = recorder(settings, native)
    drain(capture)
    assert capture.state.status == "watching"
    assert not capture.state.errors
    trail = capture.store.trails()["items"][0]
    exported = capture.store.export(trail["trail_id"])
    reported = [event for event in exported["events"] if event["kind"] == "tool.reported"]
    assert len(reported) == 1
    assert reported[0]["actor"]["name"] == "Unidentified tool"
    assert reported[0]["attributes"]["tool_name_evidence"] == "not_reported"
    assert reported[0]["attributes"]["tool_call_id"] == "call-1"
    assert any(event["kind"] == "assistant.message" for event in exported["events"])
    assert CANARY not in json.dumps(exported)
    with path.open("a") as handle:
        handle.write(json.dumps({
            "kind": 1,
            "k": ["requests", 0, "response", 2, "toolId"],
            "v": "read_file",
        }) + "\n")
    drain(capture)
    assert not capture.state.errors
    enriched = capture.store.export(trail["trail_id"])
    tools = [event for event in enriched["events"] if event["kind"] == "tool.reported"]
    assert any(event["actor"]["name"] == "Unidentified tool" for event in tools)
    assert any(
        event["actor"]["name"] == "read_file"
        and "tool_name_evidence" not in event["attributes"]
        for event in tools
    )


@pytest.mark.parametrize("call_id", [None, ""])
def test_native_missing_tool_call_id_is_still_rejected(settings, native, call_id):
    request = native_request()
    request["response"][2]["toolCallId"] = call_id
    path = native / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document([request])}])
    capture = recorder(settings, native)
    drain(capture)
    assert capture.state.status == "degraded"
    assert capture.state.errors
    assert capture.store.trails()["total"] == 0


@pytest.mark.parametrize("complete", [False, True])
def test_native_tool_placeholder_discloses_coverage_without_rejecting_turn(
    settings, native, complete
):
    request = native_request()
    request["response"][2] = {"kind": "toolInvocationSerialized", "isComplete": complete}
    path = native / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document([request])}])
    capture = recorder(settings, native)
    drain(capture)
    assert capture.state.status == "watching"
    assert not capture.state.errors
    trail = capture.store.trails()["items"][0]
    exported = capture.store.export(trail["trail_id"])
    assert any(event["kind"] == "assistant.message" for event in exported["events"])
    assert not any(event["kind"] == "tool.reported" for event in exported["events"])
    coverage = next(event for event in exported["events"] if event["kind"] == "capture.coverage")
    assert coverage["attributes"]["unsupported_parts_omitted"][
        "toolInvocationSerialized.missing_identity"
    ] == 1


def test_native_oversized_values_keep_metadata_and_explicit_gap(settings, native, monkeypatch):
    monkeypatch.setattr("sitrails.native_tail.MAX_SCALAR_BYTES", 512)
    request = native_request()
    request["message"]["text"] = CANARY * 1000
    path = native / f"{uuid4()}.json"
    path.write_text(json.dumps(native_document([request])))
    capture = recorder(settings, native)
    drain(capture)
    assert capture.state.status == "watching"
    assert not capture.state.errors
    assert capture.disclosure()["coverage_gaps"] == 1
    assert capture.disclosure()["coverage_warnings"]
    trail = capture.store.trails()["items"][0]
    exported = capture.store.export(trail["trail_id"])
    assert trail["tokens"] == 12
    assert any(event["kind"] == "capture.gap" for event in exported["events"])
    assert CANARY not in json.dumps(exported)
    assert not exported["payloads"]
    reopened = recorder(settings, native)
    drain(reopened)
    assert reopened.state.status == "watching"
    assert reopened.disclosure()["coverage_gaps"] == 1
    path.unlink()
    reopened.scan()
    assert reopened.disclosure()["coverage_gaps"] == 0
    assert capture.store.export(trail["trail_id"])["events"]


def test_native_metadata_only_nested_body_mutations_do_not_require_raw_checkpoint(settings, native):
    path = native / f"{uuid4()}.jsonl"
    write_log(path, [
        {"kind": 0, "v": native_document()},
        {"kind": 1, "k": [
            "requests", 0, "response", 2, "toolSpecificData", "rawInput",
        ], "v": '{"password":"never persist this secret"}'},
    ])
    capture = recorder(settings, native, content=False)
    drain(capture)
    assert not capture.state.errors
    assert not capture.store.export(capture.store.trails()["items"][0]["trail_id"])["payloads"]


@pytest.mark.parametrize("suffix", [".json", ".jsonl"])
@pytest.mark.parametrize("limit_kind", ["scalar_bytes", "request_budget_bytes", "request_nodes"])
def test_native_gap_reports_precise_limit_without_content(
    settings, native, monkeypatch, suffix, limit_kind
):
    request = native_request()
    if limit_kind == "scalar_bytes":
        monkeypatch.setattr("sitrails.native_tail.MAX_SCALAR_BYTES", 512)
        request["message"]["text"] = CANARY * 1000
    elif limit_kind == "request_budget_bytes":
        monkeypatch.setattr("sitrails.native_tail.MAX_REQUEST_BYTES", 512)
    else:
        monkeypatch.setattr("sitrails.native_tail.MAX_REQUEST_NODES", 20)
    path = native / f"{uuid4()}{suffix}"
    if suffix == ".json":
        path.write_text(json.dumps(native_document([request])))
    else:
        write_log(path, [{"kind": 0, "v": native_document([request])}])
    capture = recorder(settings, native)
    drain(capture)
    assert not capture.state.errors
    trail = capture.store.trails()["items"][0]
    exported = capture.store.export(trail["trail_id"])
    gap = next(event for event in exported["events"] if event["kind"] == "capture.gap")
    diagnostics = gap["attributes"]["limit_diagnostics"]
    diagnostic = next(item for item in diagnostics if item["kind"] == limit_kind)
    assert diagnostic["observed"] > diagnostic["limit"]
    if limit_kind == "scalar_bytes":
        assert diagnostic["observed"] == len(request["message"]["text"].encode())
    assert gap["attributes"]["omitted"] == "request_content"
    assert CANARY not in json.dumps(diagnostics)
    assert not exported["payloads"]


def test_native_duplicate_request_ids_fail_before_evidence_import(settings, native):
    path = native / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document([native_request(), native_request()])}])
    capture = recorder(settings, native)
    capture.scan()
    assert capture.state.status == "degraded"
    assert capture.store.trails()["total"] == 0
    assert "Duplicate request ID" in capture.state.errors[0]


@pytest.mark.parametrize("length", [512, 513])
def test_native_scalar_boundary_and_gap_checkpoint_lifecycle(settings, native, monkeypatch, length):
    monkeypatch.setattr("sitrails.native_tail.MAX_SCALAR_BYTES", 512)
    request = native_request()
    request["message"]["text"] = "x" * length
    path = native / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document([request])}])
    capture = recorder(settings, native)
    drain(capture)
    assert capture.disclosure()["coverage_gaps"] == int(length > 512)
    trail = capture.store.trails()["items"][0]
    if length == 512:
        assert request["message"]["text"] in json.dumps(capture.store.export(trail["trail_id"]))
    with path.open("a") as handle:
        handle.write(json.dumps({
            "kind": 1, "k": ["requests", 0, "promptTokens"], "v": 16,
        }) + "\n")
    drain(capture)
    assert capture.disclosure()["coverage_gaps"] == int(length > 512)
    assert capture.store.trail(trail["trail_id"])["tokens"] == 20
    repaired = native_request()
    repaired["message"]["text"] = "synthetic replacement body"
    with path.open("a") as handle:
        handle.write(json.dumps({
            "kind": 1, "k": ["requests", 0], "v": repaired,
        }) + "\n")
    drain(capture)
    assert capture.disclosure()["coverage_gaps"] == 0
    exported = capture.store.export(trail["trail_id"])
    assert "synthetic replacement body" in json.dumps(exported)
    assert any(event["kind"] == "capture.gap" for event in exported["events"]) is (length > 512)


def test_native_pending_normalization_replays_after_persist_failure(settings, native, monkeypatch):
    path = native / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document()}])
    capture = recorder(settings, native)
    def fail(*args, **kwargs):
        raise sqlite3.OperationalError("synthetic failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            capture.store, "import_session",
            fail,
        )
        capture.scan()
    assert capture.state.status == "degraded"
    assert "pending" in capture.store.source_checkpoint(checkpoint_key(path))
    reopened = recorder(settings, native)
    drain(reopened)
    assert reopened.store.trails()["items"][0]["request_count"] == 1
    assert not reopened.state.errors


def test_native_active_preview_rehydrates_from_projected_checkpoint(settings, native):
    path = native / f"{uuid4()}.jsonl"
    requests = [native_request(0), native_request(0)]
    requests[1]["requestId"] = "request-2"
    write_log(path, [{"kind": 0, "v": native_document(requests)}])
    glass = AgentGlass(True, settings.max_body_bytes)
    capture = recorder(settings, native, glass=glass)
    capture.scan()
    assert glass.snapshot()["sessions"][0]["active_requests"] == 2
    next_glass = AgentGlass(True, settings.max_body_bytes)
    reopened = recorder(settings, native, glass=next_glass)
    reopened.scan()
    assert next_glass.snapshot()["sessions"][0]["active_requests"] == 2


def test_native_fresh_epoch_skips_pre_purge_requests(settings, native):
    path = native / f"{uuid4()}.json"
    path.write_text(json.dumps(native_document()))
    store = Store(settings.home)
    store.purge_evidence()
    capture = CopilotCollector(native, store, True, settings.max_body_bytes)
    capture.scan()
    assert store.trails()["total"] == 0
    assert not list(store.objects.path.iterdir())
    with store.connection() as db:
        assert CANARY not in db.execute("SELECT request FROM native_requests LIMIT 1").fetchone()[0]


def test_native_fifos_are_rejected_without_blocking(settings, native):
    if os.name == "nt":
        pytest.skip("FIFO fixture is Unix-specific")
    path = native / f"{uuid4()}.json"
    os.mkfifo(path)
    capture = recorder(settings, native)
    capture.scan()
    assert capture.state.status == "degraded"
    assert "regular file" in capture.state.errors[0]


def test_compaction_during_partial_snapshot_resets_parser_state(settings, native, monkeypatch):
    monkeypatch.setattr("sitrails.native_tail.MAX_BATCH_BYTES", 128)
    path = native / f"{uuid4()}.json"
    path.write_text(json.dumps(native_document()))
    capture = recorder(settings, native)
    capture.scan()
    assert capture.state.status == "catching_up"
    original = path.stat()
    updated = native_document()
    updated["sessionId"] = "native-session-2"
    path.write_text(json.dumps(updated))
    os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
    drain(capture)
    assert not capture.state.errors
    expected = capture.adapter.native(updated).trail_id
    assert capture.store.trail(expected) is not None
    assert capture.store.trails()["total"] == 1


def test_native_session_error_and_cancellation_counts_cover_all_requests(settings, native):
    path = native / f"{uuid4()}.json"
    requests = [native_request(3), native_request(2), native_request(1)]
    for index, request in enumerate(requests):
        request["requestId"] = f"request-{index}"
    document = native_document(requests)
    path.write_text(json.dumps(document))
    expected = CopilotAdapter(native, True, settings.max_body_bytes).native(document)
    capture = recorder(settings, native)
    capture.scan()
    trail = capture.store.trails()["items"][0]
    assert trail["error_count"] == sum(
        event.status == "error" for event, _ in expected.events
    )
    assert trail["cancelled_count"] == sum(
        event.status == "cancelled" for event, _ in expected.events
    )
