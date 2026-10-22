from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import pytest
from test_copilot import sdk_records, write_log

from sitrails.collector import CopilotCollector
from sitrails.models import Actor, Event, Source, TrailImport, now
from sitrails.storage import SCHEMA_VERSION, Store
from sitrails.vscode_usage import VSCodeUsageCollector


def evidence():
    return Event(
        trail_id=uuid4(), kind="user.message", subject="Recorded input",
        actor=Actor(type="human", name="User"),
        source=Source(type="fixture", name="Fixture", instance="local"),
    )


def test_purge_frees_evidence_preserves_preferences_and_sets_fresh_epoch(settings):
    store = Store(settings.home)
    preferences = {"capture_content": False, "vscode_usage_enabled": True}
    store.save_preferences(preferences)
    event = store.append(evidence(), {"content": "synthetic old captured input"})
    result = store.purge_evidence()
    assert result["events"] == result["trails"] == result["objects"] == 1
    assert not list(store.objects.path.iterdir())
    assert store.trails()["total"] == 0
    assert store.preferences() == preferences
    reopened = Store(settings.home)
    assert reopened.capture_after is not None
    old = replace(
        TrailImport(
            event.trail_id, [(event, {"content": "old"})], [], "ok", 1,
            "fixture", event.timestamp, event.timestamp,
        ),
    )
    assert reopened.import_session(old) == 0
    assert reopened.trails()["total"] == 0
    fresh = evidence().model_copy(update={"timestamp": now() + timedelta(seconds=1)})
    batch = TrailImport(
        fresh.trail_id, [(fresh, {"content": "new"})], [], "ok", 1,
        "fixture", fresh.timestamp, fresh.timestamp,
    )
    assert reopened.import_session(batch) == 1


def test_purge_refuses_running_recorder_and_unexpected_files(settings):
    store = Store(settings.home)
    store.append(evidence(), {"content": "Keep until approved purge"})
    store.acquire()
    try:
        with pytest.raises(OSError, match="Another recorder"):
            Store(settings.home).purge_evidence()
    finally:
        store.release()
    unrelated = store.objects.path / "user-file"
    unrelated.write_text("not a captured object")
    with pytest.raises(OSError, match="Unexpected"):
        store.purge_evidence()
    assert store.trails()["total"] == 1
    assert unrelated.read_text() == "not a captured object"


def test_purge_epoch_does_not_reimport_old_sdk_archive(settings, tmp_path):
    sdk = tmp_path / "sdk"
    sdk.mkdir()
    write_log(sdk / "events.jsonl", sdk_records())
    store = Store(settings.home)
    store.purge_evidence()
    recorder = CopilotCollector(sdk, store, True, settings.max_body_bytes)
    recorder.scan()
    assert not recorder.state.errors
    assert store.trails()["total"] == 0
    assert not list(store.objects.path.iterdir())
    fresh = sdk_records()[1]
    fresh["id"] = str(uuid4())
    fresh["timestamp"] = (now() + timedelta(seconds=1)).isoformat()
    write_log(sdk / "events.jsonl", [*sdk_records(), fresh])
    recorder.scan()
    assert not recorder.state.errors
    assert store.trails()["total"] == 1
    assert store.trails()["items"][0]["request_count"] == 1


def test_auxiliary_resume_tables_do_not_upgrade_core_schema(settings):
    store = Store(settings.home)
    with store.connection() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert db.execute(
            "SELECT count(*) FROM sqlite_master WHERE name IN ('source_cursors','sdk_records')"
        ).fetchone()[0] == 2
    Store(settings.home)


def test_numeric_fresh_epoch_baselines_old_rows_but_accepts_late_exact_new_parent(
    settings, tmp_path
):
    from test_vscode_usage import database

    store = Store(settings.home)
    store.purge_evidence()
    root = tmp_path / "agentSessionData"
    database(root)
    reader = VSCodeUsageCollector(store, [root])
    reader.scan()
    assert reader.imported_events == 0
    fresh = evidence().model_copy(update={
        "source": Source(type="copilot_session", name="SDK", instance="local"),
        "attributes": {"original_event_id": "sdk-user-1"},
    })
    store.append(fresh, {"content": "New input after the purge"})
    reader.scan()
    assert reader.imported_events == 3
    reader.close()
