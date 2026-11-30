from __future__ import annotations

import asyncio
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import httpx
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


def test_retention_expires_inactive_trails_and_unshared_payloads(settings):
    store = Store(settings.home)
    anchor = now()
    old = evidence().model_copy(update={"timestamp": anchor - timedelta(days=8)})
    recent = evidence().model_copy(update={"timestamp": anchor - timedelta(days=2)})
    active = evidence().model_copy(update={"timestamp": old.timestamp})
    for event in (old, recent, active):
        store.import_session(TrailImport(
            event.trail_id, [(event, {"content": "shared synthetic payload"})], [],
            "active" if event == active else "ok", 1, "fixture",
            event.timestamp, event.timestamp,
        ))
    unique = evidence().model_copy(update={"timestamp": old.timestamp})
    store.import_session(TrailImport(
        unique.trail_id, [(unique, {"content": "expired synthetic payload"})], [],
        "ok", 1, "fixture", unique.timestamp, unique.timestamp,
    ))
    store.save_preferences({"retention_days": 7})
    assert store.expire_evidence(anchor)["trails"] == 2
    assert store.trails()["total"] == 2
    assert store.trail(recent.trail_id)
    assert store.trail(active.trail_id)
    assert len(list(store.objects.path.iterdir())) == 1
    assert store.preferences() == {"retention_days": 7}
    assert store.expire_evidence(anchor)["trails"] == 0
    assert store.import_session(TrailImport(
        old.trail_id, [(old, {"content": "shared synthetic payload"})], [],
        "ok", 1, "fixture", old.timestamp, old.timestamp,
    )) == 0


@pytest.mark.parametrize("days", [0, 1, 3, 7, 14, 30, 90])
def test_retention_period_preferences(days):
    from sitrails.models import UserPreferences

    assert UserPreferences(retention_days=days).retention_days == days
    with pytest.raises(ValueError):
        UserPreferences(retention_days=2)


def test_retention_unlimited_and_exact_cutoff(settings):
    store = Store(settings.home)
    anchor = now()
    for age in (7, 8):
        event = evidence().model_copy(update={"timestamp": anchor - timedelta(days=age)})
        store.import_session(TrailImport(
            event.trail_id, [(event, None)], [], "ok", 1, "fixture",
            event.timestamp, event.timestamp,
        ))
    assert store.expire_evidence(anchor)["trails"] == 0
    store.save_preferences({"retention_days": 7, "audit_trails_enabled": False})
    assert store.expire_evidence(anchor)["trails"] == 1
    assert store.trails()["total"] == 1


def test_time_retention_also_expires_temporary_trails(settings):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False, "retention_days": 7})
    anchor = now()
    old = evidence().model_copy(update={"timestamp": anchor - timedelta(days=8)})
    recent = evidence().model_copy(update={"timestamp": anchor - timedelta(days=2)})
    store.append(old, {"content": "old temporary payload"})
    store.append(recent, {"content": "recent temporary payload"})
    assert store.expire_evidence(anchor)["trails"] == 1
    assert store.trail(old.trail_id) is None
    assert store.trail(recent.trail_id) is not None
    assert not list(store.objects.path.iterdir())


def test_time_retention_removes_temporary_external_relationships():
    from sitrails.capture import relation
    from sitrails.storage import TemporaryStore

    store = TemporaryStore()
    anchor = now()
    source = evidence().model_copy(update={"timestamp": anchor - timedelta(days=8)})
    target = evidence()
    batch = TrailImport(source.trail_id, [(source, None)], [], "ok", 0, "fixture",
                        source.timestamp, source.timestamp)
    try:
        store.import_external_relationships(
            batch, [relation(source, target, "derived_from")], ("fixture", {}),
        )
        store.save_preferences({"retention_days": 7})
        assert store.expire_evidence(anchor)["trails"] == 1
        with store.connection() as db:
            assert db.execute("SELECT count(*) FROM external_relationships").fetchone()[0] == 0
    finally:
        store.close()


@pytest.mark.parametrize("enable_after_start", [False, True])
async def test_metric_retention_catches_up_between_housekeeping_scans(
    settings, monkeypatch, enable_after_start,
):
    from sitrails.app import create_app
    from sitrails.storage import MAX_EXPIRED_METRICS_PER_PASS

    app = create_app(settings)
    store = app.state.store
    anchor = now()
    old = evidence().model_copy(update={
        "kind": "metric.reported",
        "source": Source(type="copilot_otel", name="OTLP", instance="synthetic"),
        "timestamp": anchor - timedelta(days=8),
    })
    current = evidence().model_copy(update={"trail_id": old.trail_id, "timestamp": anchor})
    store.import_session(TrailImport(
        old.trail_id, [(current, None)], [], "active", 1, "fixture", anchor, anchor,
    ))
    with store.connection() as db:
        def rows():
            for _ in range(2 * MAX_EXPIRED_METRICS_PER_PASS + 1):
                item = old.model_copy(update={"event_id": uuid4()})
                yield (str(item.event_id), str(item.trail_id), item.timestamp.isoformat(),
                       item.kind, item.status, item.model_dump_json(), "")

        db.executemany(
            "INSERT INTO events(event_id,trail_id,timestamp,kind,status,envelope,search_text) "
            "VALUES (?,?,?,?,?,?,?)", rows(),
        )
    if not enable_after_start:
        store.save_preferences({"retention_days": 7})
    calls = []
    original_expire = store.expire_evidence

    def expire():
        result = original_expire()
        calls.append(("expire", result["events"]))
        return result

    monkeypatch.setattr(store, "expire_evidence", expire)
    monkeypatch.setattr(store, "scan_threats", lambda: calls.append(("scan", 0)))
    started = asyncio.get_running_loop().time()
    async with app.router.lifespan_context(app):
        if enable_after_start:
            import httpx
            from network import wait_for_catch_up

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
            ) as client:
                await wait_for_catch_up(client)
                preferences = (await client.get("/api/settings")).json()["preferences"]
                response = await client.put(
                    "/api/settings", json={**preferences, "retention_days": 7},
                )
                assert response.status_code == 200
        deadline = asyncio.get_running_loop().time() + 25
        while sum(count for kind, count in calls if kind == "expire") < (
            2 * MAX_EXPIRED_METRICS_PER_PASS + 1
        ):
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.02)
        assert asyncio.get_running_loop().time() - started < 60
        await asyncio.sleep(0.1)
        expired = [count for kind, count in calls if kind == "expire" and count]
        assert expired == [MAX_EXPIRED_METRICS_PER_PASS, MAX_EXPIRED_METRICS_PER_PASS, 1]
        assert len([1 for kind, _ in calls if kind == "expire"]) == 3 + enable_after_start
        first = next(i for i, call in enumerate(calls) if call == ("expire", expired[0]))
        last = next(i for i, call in enumerate(calls) if call == ("expire", 1))
        assert any(kind == "scan" for kind, _ in calls[first + 1:last])
        assert store.events(old.trail_id)["total"] == 1


async def test_retention_exact_batch_stops_after_empty_followup(settings, monkeypatch):
    from sitrails.app import create_app
    from sitrails.storage import MAX_EXPIRED_METRICS_PER_PASS

    monkeypatch.setattr("sitrails.app.HOUSEKEEPING_INTERVAL_SECONDS", 0.02)
    app = create_app(settings)
    calls = []

    def expire():
        count = MAX_EXPIRED_METRICS_PER_PASS if not calls else 0
        calls.append((count, time.monotonic()))
        return {"trails": 0, "events": count, "objects": 0}

    monkeypatch.setattr(app.state.store, "expire_evidence", expire)
    monkeypatch.setattr(app.state.store, "scan_threats", lambda: None)
    async with app.router.lifespan_context(app):
        deadline = asyncio.get_running_loop().time() + 2
        while len(calls) < 2:
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.1)
        assert [count for count, _ in calls] == [MAX_EXPIRED_METRICS_PER_PASS, 0]
        assert calls[1][1] - calls[0][1] >= 0.02


async def test_idle_polling_slows_after_threat_backlog_drains(settings, monkeypatch):
    from sitrails.app import create_app

    monkeypatch.setattr("sitrails.app.HOUSEKEEPING_INTERVAL_SECONDS", 0.02)
    monkeypatch.setattr("sitrails.app.IDLE_POLL_SECONDS", 0.3)
    app = create_app(settings)
    calls = []

    def scan():
        calls.append(time.monotonic())
        return len(calls) < 3

    monkeypatch.setattr(app.state.store, "scan_threats", scan)
    async with app.router.lifespan_context(app):
        deadline = asyncio.get_running_loop().time() + 2
        while len(calls) < 3:
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.005)
        assert calls[1] - calls[0] >= 0.02
        assert calls[2] - calls[1] >= 0.02
        await asyncio.sleep(0.1)
        assert len(calls) == 3
        while len(calls) < 4:
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.005)
        assert calls[3] - calls[2] >= 0.3


async def test_manual_scan_wakes_watcher_for_copilot_backlog(settings, tmp_path, monkeypatch):
    from sitrails.app import create_app

    source = tmp_path / "chatSessions"
    source.mkdir()
    monkeypatch.setattr("sitrails.app.HOUSEKEEPING_INTERVAL_SECONDS", 0.02)
    monkeypatch.setattr("sitrails.app.IDLE_POLL_SECONDS", 0.5)
    app = create_app(replace(settings, copilot_sessions=source))
    collector = app.state.collector
    calls = []

    def scan(**_kwargs):
        calls.append(time.monotonic())
        collector.state.backlog_files = 1 if len(calls) == 2 else 0

    monkeypatch.setattr(collector, "scan", scan)
    monkeypatch.setattr(app.state.store, "scan_threats", lambda: False)
    async with app.router.lifespan_context(app):
        deadline = asyncio.get_running_loop().time() + 2
        while not calls:
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.03)
        assert len(calls) == 1
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            response = await client.post("/api/collectors/copilot/scan")
            assert response.status_code == 200
            assert response.json()["backlog_files"] == 1
            deadline = asyncio.get_running_loop().time() + 0.3
            while len(calls) < 3:
                assert asyncio.get_running_loop().time() < deadline
                await asyncio.sleep(0.005)
            assert collector.state.backlog_files == 0


@pytest.mark.parametrize("retain", [True, False])
def test_threat_scan_reports_full_batches_for_fast_catchup(settings, retain):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    for _ in range(3):
        store.append(evidence())
    assert store.scan_threats(limit=2) is True
    assert store.scan_threats(limit=2) is False
    assert store.scan_threats(limit=2) is False


async def test_retention_settings_apply_immediately_and_survive_restart(client):
    http, app = client
    store = app.state.store
    event = evidence().model_copy(update={"timestamp": now() - timedelta(days=8)})
    store.import_session(TrailImport(
        event.trail_id, [(event, {"content": "expire via settings"})], [], "ok", 1,
        "fixture", event.timestamp, event.timestamp,
    ))
    preferences = (await http.get("/api/settings")).json()["preferences"]
    assert preferences["retention_days"] == 0
    invalid = await http.put("/api/settings", json={**preferences, "retention_days": 2})
    assert invalid.status_code == 422
    assert store.trails()["total"] == 1
    response = await http.put("/api/settings", json={**preferences, "retention_days": 7})
    assert response.status_code == 200
    assert response.json()["preferences"]["retention_days"] == 7
    assert store.trails()["total"] == 0
    assert Store(store.home).retention_days() == 7
    response = await http.put("/api/settings", json=preferences | {"theme": "dark"})
    assert response.status_code == 200
    legacy = dict(response.json()["preferences"])
    legacy.pop("retention_days")
    await http.put("/api/settings", json=legacy | {"retention_days": 3})
    response = await http.put("/api/settings", json=legacy)
    assert response.json()["preferences"]["retention_days"] == 3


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


def test_purge_preflight_avoids_repeated_path_metadata_reads(settings, monkeypatch):
    from pathlib import Path

    store = Store(settings.home)
    store.append(evidence(), {"content": "synthetic payload"})
    temporary = store.objects.path / ".write-synthetic"
    temporary.write_bytes(b"temporary")
    expected_bytes = sum(path.stat().st_size for path in store.objects.path.iterdir())
    original_stat = Path.stat
    metadata_reads = []

    def counted_stat(path, *args, **kwargs):
        if path.parent == store.objects.path:
            metadata_reads.append(path)
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", counted_stat)
    result = store.purge_evidence()
    assert result["objects"] == 2
    assert result["object_bytes"] == expected_bytes
    assert len(metadata_reads) <= result["objects"]
    assert not list(store.objects.path.iterdir())


@pytest.mark.parametrize("entry_type", ["symlink", "directory"])
def test_purge_preflight_rejects_nonregular_object_entries(settings, entry_type):
    store = Store(settings.home)
    event = store.append(evidence(), {"content": "synthetic retained payload"})
    payload = next(store.objects.path.iterdir())
    unexpected = store.objects.path / ".write-synthetic"
    if entry_type == "symlink":
        unexpected.symlink_to(payload)
    else:
        unexpected.mkdir()
    with pytest.raises(OSError, match="Unexpected object-store entry"):
        store.purge_evidence()
    assert store.trail(event.trail_id) is not None
    assert payload.is_file()
    assert Store(settings.home).capture_after is None


def test_purge_reports_warning_when_checkpoint_is_busy(settings, monkeypatch):
    store = Store(settings.home)
    store.append(evidence(), {"content": "synthetic checkpoint evidence"})
    original_connection = store.connection

    @contextmanager
    def short_connection():
        with original_connection() as db:
            db.execute("PRAGMA busy_timeout=1")
            yield db

    monkeypatch.setattr(store, "connection", short_connection)
    with sqlite3.connect(store.db) as reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT count(*) FROM events").fetchone()[0] == 1
        result = store.purge_evidence()
    assert result["status"] == "completed_with_warning"
    assert result["events"] == 1
    assert store.trails()["total"] == 0
    assert not list(store.objects.path.iterdir())
    assert Store(settings.home).capture_after is not None


def test_purge_records_failure_before_deletion(settings):
    store = Store(settings.home)
    event = store.append(evidence(), {"content": "synthetic preserved payload"})
    operation_id = str(uuid4())
    store.queue_purge(operation_id)
    unexpected = store.objects.path / "unexpected"
    unexpected.write_text("unrelated fixture")
    with pytest.raises(OSError, match="Unexpected object-store entry"):
        store.purge_evidence(operation_id)
    assert store.purge_status(operation_id)["status"] == "failed_before_deletion"
    assert store.pending_purge() is None
    unexpected.unlink()
    assert store.purge_evidence(operation_id)["status"] == "failed_before_deletion"
    assert store.trail(event.trail_id) is not None


def test_purge_recovery_preserves_operation_boundary(settings, monkeypatch):
    from pathlib import Path

    store = Store(settings.home)
    store.append(evidence(), {"content": "synthetic old payload"})
    operation_id = str(uuid4())
    store.queue_purge(operation_id)
    original_unlink = Path.unlink

    def fail_object_unlink(path, *args, **kwargs):
        if path.parent == store.objects.path:
            raise OSError("Synthetic cleanup failure")
        return original_unlink(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", fail_object_unlink)
        with pytest.raises(OSError, match="Synthetic cleanup failure"):
            store.purge_evidence(operation_id)
    assert store.purge_status(operation_id)["status"] == "incomplete"
    assert store.purge_status(operation_id)["phase"] == "payload_cleanup"
    assert Store(settings.home).capture_after is not None
    result = Store(settings.home).purge_evidence(operation_id)
    assert result["events"] == result["objects"] == 1
    assert result["status"] == "completed"
    assert result["phase"] == "completed"
    assert result["operation_id"] == operation_id
    assert Store(settings.home).latest_purge()["operation_id"] == operation_id
    new_event = evidence()
    Store(settings.home).append(new_event, {"content": "synthetic new payload"})
    assert Store(settings.home).purge_evidence(operation_id) == result
    assert Store(settings.home).trail(new_event.trail_id) is not None


async def test_purge_operation_id_is_idempotent(settings):
    import httpx

    from sitrails.app import create_app
    from sitrails.startup import StartupManager

    startup = StartupManager(settings)
    called = []
    startup.restart = lambda: called.append(True)
    app = create_app(settings, startup=startup)
    operation_id = str(uuid4())
    body = {"confirm": "purge-local-events", "operation_id": operation_id}
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            first = await client.post("/api/purge", json=body)
            repeat = await client.post("/api/purge", json=body)
            assert first.status_code == repeat.status_code == 202
            assert first.json()["operation_id"] == repeat.json()["operation_id"] == operation_id
            assert app.state.store.pending_purge() == operation_id
            status = await client.get(f"/api/purge/{operation_id}")
            assert status.status_code == 200
            assert status.json()["status"] == "accepted"
            assert status.json()["phase"] == "stopping"
            assert called == [True]
    finally:
        await app.state.recorder.client.aclose()


def test_managed_purge_reports_store_open_failure(settings, monkeypatch):
    from sitrails.runtime import run_recorder

    managers = []
    calls = []

    def create_store(home):
        calls.append(home)
        if len(calls) == 2:
            raise OSError("Synthetic storage failure")
        return Store(home)

    def create_application(configured, startup):
        managers.append(startup)
        return object()

    class Server:
        def __init__(self, config):
            self.should_exit = False

        def run(self):
            if len(managers) == 1:
                managers[-1].prepare_restart()
                managers[-1].purge_requested = True
                managers[-1].purge_operation_id = str(uuid4())
                managers[-1].restart()

    monkeypatch.setattr("sitrails.runtime.Store", create_store)
    monkeypatch.setattr("sitrails.runtime.create_app", create_application)
    monkeypatch.setattr("sitrails.runtime.uvicorn.Server", Server)
    run_recorder(settings, {})
    assert managers[-1].purge_result["status"] == "failed"


def test_managed_start_recovers_pending_purge_before_serving(settings, monkeypatch):
    from sitrails.runtime import run_recorder

    store = Store(settings.home)
    store.append(evidence(), {"content": "synthetic pending evidence"})
    operation_id = str(uuid4())
    store.queue_purge(operation_id)
    served = []

    class Server:
        def __init__(self, config):
            self.should_exit = False

        def run(self):
            reopened = Store(settings.home)
            assert reopened.pending_purge() is None
            assert reopened.purge_status(operation_id)["status"] == "completed"
            assert reopened.trails()["total"] == 0
            served.append(True)

    monkeypatch.setattr("sitrails.runtime.uvicorn.Server", Server)
    run_recorder(settings, {})
    assert served == [True]


async def test_api_is_available_during_initial_catch_up(settings, monkeypatch):
    import httpx

    from sitrails.app import create_app

    app = create_app(settings)
    started = threading.Event()
    release = threading.Event()

    def slow_scan():
        started.set()
        release.wait(5)

    monkeypatch.setattr(app.state.store, "scan_threats", slow_scan)
    lifespan = app.router.lifespan_context(app)
    entering = asyncio.create_task(lifespan.__aenter__())
    try:
        assert await asyncio.to_thread(started.wait, 2)
        done, _ = await asyncio.wait({entering}, timeout=0.5)
        assert entering in done
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            ready = (await client.get("/api/ready")).json()
            assert ready["ready"]
            assert ready["stage"] == "catching_up"
    finally:
        release.set()
        await entering
        await lifespan.__aexit__(None, None, None)


async def test_incomplete_purge_exposes_status_but_blocks_writes(settings, monkeypatch):
    from pathlib import Path

    import httpx

    from sitrails.app import create_app
    from sitrails.startup import StartupManager

    store = Store(settings.home)
    store.append(evidence(), {"content": "synthetic incomplete payload"})
    operation_id = str(uuid4())
    store.queue_purge(operation_id)
    original_unlink = Path.unlink

    def fail_object_unlink(path, *args, **kwargs):
        if path.parent == store.objects.path:
            raise OSError("Synthetic cleanup failure")
        return original_unlink(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", fail_object_unlink)
        with pytest.raises(OSError):
            store.purge_evidence(operation_id)
    startup = StartupManager(settings)
    startup.purge_recovery_blocked = True
    startup.purge_result = store.purge_status(operation_id)
    app = create_app(settings, startup=startup)

    def forbidden_scan():
        raise AssertionError("Recovery mode must not run a threat scan")

    monkeypatch.setattr(app.state.store, "scan_threats", forbidden_scan)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            assert (await client.get(f"/api/purge/{operation_id}")).json()["status"] == "incomplete"
            assert (await client.post("/v1/chat/completions", json={})).status_code == 503
            assert (await client.put("/api/settings", json={})).status_code == 503
            assert (await client.get("/api/settings")).status_code == 200
            assert (await client.get("/api/alerts")).status_code == 200
            assert not (await client.get("/api/ready")).json()["ready"]
            assert (await client.get("/api/status")).json()["degraded"]


def test_incomplete_purge_recovers_across_process_replacement(settings):
    import socket
    import subprocess
    import sys

    import httpx
    from network import eventually

    store = Store(settings.home)
    store.append(evidence(), {"content": "synthetic process recovery payload"})
    operation_id = str(uuid4())
    store.queue_purge(operation_id)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    script = """
from pathlib import Path
import sys
from sitrails.config import Settings
from sitrails.runtime import run_recorder
original = Path.unlink
def unlink(path, *args, **kwargs):
    if path.parent.name == 'objects':
        raise OSError('synthetic cleanup failure')
    return original(path, *args, **kwargs)
if sys.argv[3] == 'fail':
    Path.unlink = unlink
run_recorder(Settings(home=Path(sys.argv[1]), port=int(sys.argv[2]),
    proxy_enabled=False, otel_enabled=True, copilot_auto_discover=False,
    eva_enabled=False, lmstudio_enabled=False), {})
"""
    base = f"http://127.0.0.1:{port}"
    process = None
    try:
        with httpx.Client(trust_env=False, timeout=1) as client:
            for mode in ("fail", "resume", "check"):
                process = subprocess.Popen(
                    [sys.executable, "-c", script, str(settings.home), str(port), mode],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )

                def available(current_process=process):
                    if current_process.poll() is not None:
                        raise AssertionError(current_process.communicate()[0])
                    try:
                        return client.get(base + "/api/ready").status_code == 200
                    except httpx.HTTPError:
                        return False

                eventually(available, timeout=10)
                status = client.get(f"{base}/api/purge/{operation_id}").json()
                if mode == "fail":
                    assert status["status"] == "incomplete"
                    assert not client.get(base + "/api/ready").json()["ready"]
                    assert client.put(base + "/api/settings", json={}).status_code == 503
                else:
                    assert status["status"] == "completed"
                    assert client.get(base + "/api/ready").json()["ready"]
                    result = client.get(base + "/api/settings").json()["startup"]["purge_result"]
                    assert result["operation_id"] == operation_id
                    assert result["status"] == "completed"
                    assert Store(settings.home).trails()["total"] == 0
                    assert not list((settings.home / "objects").iterdir())
                process.terminate()
                process.communicate(timeout=10)
                process = None
    finally:
        if process is not None:
            process.kill()
            process.communicate(timeout=10)


async def test_purge_api_requires_confirmation_and_safe_restart(settings):
    import httpx

    from sitrails.app import create_app
    from sitrails.startup import StartupManager, StartupSettings

    startup = StartupManager(settings)
    called = []
    startup.restart = lambda: called.append(True)
    app = create_app(settings, startup=startup)
    app.state.store.append(evidence(), {"content": "Synthetic retained evidence"})
    confirmation = {"confirm": "purge-local-events"}
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            for invalid in ({}, {"confirm": False}, {"confirm": "not-confirmed"}):
                assert (await client.post("/api/purge", json=invalid)).status_code == 422
            assert (await client.post("/api/purge", content=b"invalid")).status_code == 415
            assert (await client.post("/api/purge", content=b"x" * 1025, headers={
                "content-type": "application/json",
            })).status_code == 413
            assert (await client.post("/api/purge", json=confirmation, headers={
                "origin": "https://example.invalid",
            })).status_code == 403
            app.state.recorder.active = 1
            assert (await client.post("/api/purge", json=confirmation)).status_code == 409
            app.state.recorder.active = 0
            startup.save(StartupSettings.from_settings(replace(settings, max_body_bytes=4096)))
            assert (await client.post("/api/purge", json=confirmation)).status_code == 409
            startup.save(StartupSettings.from_settings(settings))
            assert not called
            assert not startup.purge_requested
            response = await client.post("/api/purge", json=confirmation)
            assert response.status_code == 200
            assert response.json()["purging"] is True
            assert startup.purge_requested
            assert app.state.recorder.configuration_transition
            assert called == [True]
            assert app.state.store.trails()["total"] == 1
            assert (await client.post("/api/purge", json=confirmation)).status_code == 409
    finally:
        await app.state.recorder.client.aclose()


async def test_purge_api_requires_managed_launch(client):
    http, app = client
    response = await http.post("/api/purge", json={"confirm": "purge-local-events"})
    assert response.status_code == 409
    assert not app.state.recorder.configuration_transition


async def test_purge_admission_does_not_wait_for_collection(settings, monkeypatch):
    import httpx

    from sitrails.app import create_app
    from sitrails.startup import StartupManager

    settings = replace(settings, copilot_auto_discover=True)
    Store(settings.home).save_preferences({"vscode_usage_enabled": True})
    startup = StartupManager(settings)
    startup.restart = lambda: None
    app = create_app(settings, startup=startup)
    started = threading.Event()
    release = threading.Event()
    usage_scans = []

    def slow_scan():
        started.set()
        release.wait(5)

    monkeypatch.setattr(app.state.collector, "scan", slow_scan)
    monkeypatch.setattr(app.state.vscode_usage, "scan", lambda: usage_scans.append(True))
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            scan = asyncio.create_task(client.post("/api/collectors/copilot/scan"))
            try:
                assert await asyncio.to_thread(started.wait, 2)
                response = await asyncio.wait_for(
                    client.post("/api/purge", json={"confirm": "purge-local-events"}), 0.5,
                )
                assert response.status_code == 200
                assert startup.purge_requested
                assert not release.is_set()
            finally:
                release.set()
                await scan
            assert not usage_scans
    finally:
        await app.state.recorder.client.aclose()


async def test_queued_capture_settings_cannot_undo_purge_transition(settings, monkeypatch):
    import httpx

    from sitrails.app import create_app
    from sitrails.startup import StartupManager

    settings = replace(settings, copilot_auto_discover=True)
    startup = StartupManager(settings)
    startup.restart = lambda: None
    app = create_app(settings, startup=startup)
    started = threading.Event()
    release = threading.Event()

    def slow_scan():
        started.set()
        release.wait(5)

    monkeypatch.setattr(app.state.collector, "scan", slow_scan)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            preferences = (await client.get("/api/settings")).json()["preferences"]
            scan = asyncio.create_task(client.post("/api/collectors/copilot/scan"))
            assert await asyncio.to_thread(started.wait, 2)
            saving = asyncio.create_task(client.put("/api/settings", json=preferences))
            try:
                await asyncio.sleep(0.01)
                response = await client.post("/api/purge", json={"confirm": "purge-local-events"})
                assert response.status_code == 200
            finally:
                release.set()
                await scan
            assert (await saving).status_code == 409
            assert app.state.recorder.configuration_transition
    finally:
        await app.state.recorder.client.aclose()


async def test_purge_confirmation_body_has_deadline(settings):
    import httpx

    from sitrails.app import create_app
    from sitrails.startup import StartupManager

    class SlowBody(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'{"confirm":'
            await asyncio.Event().wait()

    startup = StartupManager(settings)
    startup.restart = lambda: None
    app = create_app(settings, startup=startup)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            response = await asyncio.wait_for(client.post(
                "/api/purge", content=SlowBody(), headers={"content-type": "application/json"},
            ), 3)
            assert response.status_code == 408
            assert not startup.purge_requested
    finally:
        await app.state.recorder.client.aclose()


async def test_purge_admission_returns_busy_for_database_writer(settings):
    import time

    import httpx

    from sitrails.app import create_app
    from sitrails.startup import StartupManager

    startup = StartupManager(settings)
    startup.restart = lambda: None
    app = create_app(settings, startup=startup)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            with sqlite3.connect(app.state.store.db) as writer:
                writer.execute("BEGIN IMMEDIATE")
                started = time.monotonic()
                response = await client.post(
                    "/api/purge", json={"confirm": "purge-local-events"},
                )
                assert response.status_code == 409
                assert time.monotonic() - started < 1.5
                assert not startup.restarting
                assert not startup.purge_requested
    finally:
        await app.state.recorder.client.aclose()


async def test_purge_admission_rejects_concurrent_startup_save(settings, monkeypatch):
    import httpx

    from sitrails.app import create_app
    from sitrails.startup import StartupManager, StartupSettings

    startup = StartupManager(settings)
    startup.restart = lambda: None
    app = create_app(settings, startup=startup)
    started = threading.Event()
    release = threading.Event()
    original_save = startup.save

    def slow_save(desired):
        started.set()
        release.wait(5)
        original_save(desired)

    monkeypatch.setattr(startup, "save", slow_save)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            desired = StartupSettings.from_settings(
                replace(settings, max_body_bytes=4096),
            ).model_dump(mode="json")
            saving = asyncio.create_task(client.put("/api/startup-settings", json=desired))
            try:
                assert await asyncio.to_thread(started.wait, 2)
                response = await asyncio.wait_for(
                    client.post("/api/purge", json={"confirm": "purge-local-events"}), 0.5,
                )
                assert response.status_code == 409
                assert app.state.store.pending_purge() is None
            finally:
                release.set()
                await saving
    finally:
        await app.state.recorder.client.aclose()


async def test_purge_restart_is_signalled_when_response_disconnects(settings):
    from sitrails.app import create_app
    from sitrails.startup import StartupManager

    startup = StartupManager(settings)
    called = []
    startup.restart = lambda: called.append(True)
    app = create_app(settings, startup=startup)
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "http", "path": "/api/purge",
        "raw_path": b"/api/purge", "query_string": b"", "root_path": "",
        "headers": [(b"host", b"127.0.0.1:8000"), (b"content-type", b"application/json")],
        "client": ("127.0.0.1", 12345), "server": ("127.0.0.1", 8000),
    }

    async def receive():
        return {"type": "http.request", "body": b'{"confirm":"purge-local-events"}'}

    async def send(message):
        raise OSError("Synthetic disconnected client")

    try:
        with pytest.raises(OSError, match="Synthetic disconnected client"):
            await app(scope, receive, send)
        assert startup.purge_requested
        assert called == [True]
    finally:
        await app.state.recorder.client.aclose()


@pytest.mark.parametrize("fail", [False, True])
def test_managed_purge_runs_after_shutdown_and_reports_result(settings, monkeypatch, fail):
    from sitrails.runtime import run_recorder

    store = Store(settings.home)
    store.append(evidence(), {"content": "Synthetic local payload"})
    store.save_preferences({"capture_content": False})
    managers = []
    original = Store.purge_evidence

    def purge(self):
        if fail:
            raise OSError("Synthetic purge failure")
        return original(self)

    def factory(configured, startup):
        managers.append(startup)
        return object()

    class Server:
        def __init__(self, config):
            self.should_exit = False

        def run(self):
            store.acquire()
            try:
                if len(managers) == 1:
                    managers[-1].prepare_restart()
                    managers[-1].purge_requested = True
                    managers[-1].restart()
            finally:
                store.release()

    monkeypatch.setattr("sitrails.runtime.create_app", factory)
    monkeypatch.setattr("sitrails.runtime.uvicorn.Server", Server)
    monkeypatch.setattr(Store, "purge_evidence", purge)
    run_recorder(settings, {})
    assert len(managers) == 2
    result = managers[-1].report()["purge_result"]
    assert result["status"] == ("failed" if fail else "completed")
    reopened = Store(settings.home)
    assert reopened.preferences() == {"capture_content": False}
    assert reopened.trails()["total"] == (1 if fail else 0)
    if not fail:
        assert result["events"] == result["trails"] == result["objects"] == 1
        assert reopened.capture_after is not None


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


def exercise_ambiguous_purge_admission(page):
        from playwright.sync_api import expect

        page.route("**/api/purge", lambda route: route.abort())
        page.locator("#purge-open").click()
        page.locator("#purge-confirm").click()
        expect(page.locator("#purge-error")).to_contain_text("acceptance is unknown")
        operation_id = page.evaluate("localStorage.getItem('sitrails-purge-operation')")
        assert operation_id
        page.unroute("**/api/purge")
        submitted = []

        def reject_retry(route):
                submitted.append(route.request.post_data_json["operation_id"])
                route.fulfill(status=409, json={"detail": "Synthetic busy response"})

        page.route("**/api/purge", reject_retry)
        page.locator("#purge-confirm").click()
        expect(page.locator("#purge-error")).to_contain_text("Synthetic busy response")
        assert submitted == [operation_id]
        page.unroute("**/api/purge")
        page.locator("#purge-cancel").click()


def exercise_hung_purge_reconnect(page):
        from playwright.sync_api import expect

        page.evaluate("""() => {
            const originalFetch = window.fetch;
            const originalNow = performance.now.bind(performance);
            let offset = 0;
            Object.defineProperty(performance, 'now', {value: () => originalNow() + offset});
            window.fetch = (input, options) => {
                if (input === '/api/settings' && options?.signal) {
                      offset = 121000;
                    return new Promise((resolve, reject) => {
                        options.signal.addEventListener('abort', () =>
                            reject(new DOMException('Aborted', 'AbortError')));
                    });
                }
                return originalFetch(input, options);
            };
        }""")
        page.locator("#purge-open").click()
        page.locator("#purge-confirm").click()
        expect(page.locator("#startup-error")).to_contain_text(
                "Automatic reconnect timed out", timeout=5000,
        )
        expect(page.locator("#startup-reconnect")).to_be_visible()


@pytest.mark.parametrize("width", [1540, 390])
def test_settings_purge_confirmation_and_restart(settings, request, tmp_path, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    import socket
    import subprocess
    import sys

    import httpx
    from network import eventually
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    store.append(evidence(), {"content": "Synthetic purge browser evidence"})
    store.save_preferences({"theme": "dark"})
    source = tmp_path / "original-session.log"
    source.write_text("Original source evidence must stay")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen([
        sys.executable, "-c",
        "from pathlib import Path; import sys; "
        "from sitrails.config import Settings; from sitrails.runtime import run_recorder; "
        "run_recorder(Settings(home=Path(sys.argv[1]), port=int(sys.argv[2]), "
        "proxy_enabled=False, otel_enabled=True, copilot_auto_discover=False, "
        "eva_enabled=False, lmstudio_enabled=False), {})",
        str(settings.home), str(port),
    ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    try:
        with httpx.Client(trust_env=False, timeout=1) as client:
            def ready():
                if process.poll() is not None:
                    raise AssertionError(process.communicate()[0])
                try:
                    return client.get(base + "/api/status").status_code == 200
                except httpx.HTTPError:
                    return False

            eventually(ready, timeout=10)
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                try:
                    page = browser.new_page(viewport={"width": width, "height": 900})
                    page.goto(base + "/#settings")
                    page.get_by_role("tab", name="Storage", exact=True).click()
                    page.locator("#purge-open").click()
                    expect(page.locator("#purge-confirm-dialog")).to_be_visible()
                    expect(page.locator("#purge-cancel")).to_be_focused()
                    page.locator("#purge-cancel").click()
                    assert Store(settings.home).trails()["total"] == 1
                    page.route("**/api/purge", lambda route: route.fulfill(
                        status=409, json={"detail": "Wait for active proxy requests"},
                    ))
                    page.locator("#purge-open").click()
                    page.locator("#purge-confirm").click()
                    expect(page.locator("#purge-error")).to_contain_text("active proxy requests")
                    assert Store(settings.home).trails()["total"] == 1
                    page.unroute("**/api/purge")
                    page.locator("#purge-confirm").click()
                    expect(page.locator("#purge-result")).to_contain_text(
                        "Local logs purged: 1 events, 1 Trails, and 1 payloads removed",
                        timeout=15000,
                    )
                    expect(page.locator("#settings-section")).to_be_visible()
                    expect(page.get_by_role("tab", name="Storage", exact=True)).to_have_attribute(
                        "aria-selected", "true"
                    )
                    expect(page.locator("#purge-result")).to_be_visible()
                    assert page.url.endswith("#settings")
                    assert process.poll() is None
                    assert Store(settings.home).trails()["total"] == 0
                    assert Store(settings.home).preferences()["theme"] == "dark"
                    assert not list((settings.home / "objects").iterdir())
                    assert source.read_text() == "Original source evidence must stay"
                    page.locator("#purge-result").scroll_into_view_if_needed()
                    assert page.evaluate(
                        "document.documentElement.scrollWidth <= window.innerWidth"
                    )
                    page.screenshot(path=str(tmp_path / f"settings-purge-{width}.png"))
                    page.reload()
                    expect(page.get_by_role("tab", name="Storage", exact=True)).to_have_attribute(
                        "aria-selected", "true"
                    )
                    expect(page.locator("#purge-result")).to_be_visible()
                    expect(page.locator("#purge-result")).to_contain_text(
                        "Local logs purged: 1 events, 1 Trails, and 1 payloads removed"
                    )
                    def warning_response(route):
                        response = route.fetch()
                        payload = response.json()
                        payload["startup"]["purge_result"]["status"] = "completed_with_warning"
                        route.fulfill(response=response, json=payload)

                    page.route("**/api/settings", warning_response)
                    page.reload()
                    expect(page.locator("#purge-result")).to_contain_text(
                        "SQLite space reclamation was not completed"
                    )
                    page.unroute("**/api/settings")
                    exercise_ambiguous_purge_admission(page)
                    exercise_hung_purge_reconnect(page)
                finally:
                    browser.close()
    finally:
        process.terminate()
        try:
            process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)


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
