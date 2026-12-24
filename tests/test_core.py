from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Event as ThreadEvent
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from sitrails.adapters import OpenAIAdapter, normalize_sse
from sitrails.config import Settings
from sitrails.models import Actor, AlertQuery, Event, Evidence, Relationship, Source
from sitrails.redaction import parse_json, sanitize
from sitrails.storage import SCHEMA_VERSION, Store


def event(trail=None, **kwargs):
    return Event(
        trail_id=trail or uuid4(),
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=kwargs.pop("actor", Actor(type="system", name="Fixture")),
        kind="fixture.event",
        subject=kwargs.pop("subject", "Test evidence"),
        **kwargs,
    )


def test_temporary_store_supports_trail_review_without_disk_evidence():
    from sitrails.storage import TemporaryStore

    store = TemporaryStore()
    item = event()
    try:
        store.append(item, {"content": "synthetic temporary evidence"})
        assert store.trails()["total"] == 1
        assert store.events(item.trail_id)["total"] == 1
        exported = store.export(item.trail_id)
        assert "synthetic temporary evidence" in json.dumps(exported["payloads"])
    finally:
        store.close()


def test_invalid_retention_preferences_do_not_change_policy(tmp_path):
    store = Store(tmp_path / "data")
    store.save_preferences({"audit_trails_enabled": False})
    before = store.preferences()
    with pytest.raises(ValidationError):
        store.save_preferences({"audit_trails_enabled": True, "temporary_retention_mib": 0})
    assert store.preferences() == before
    assert not store.audit_trails_enabled
    assert store.audit_resume_after is None
    assert store.preferences("audit-resume-after") is None


def test_failed_retention_commit_does_not_publish_resume_epoch(tmp_path):
    store = Store(tmp_path / "data")
    store.save_preferences({"audit_trails_enabled": False})
    before = store.preferences()
    with store.connection() as db:
        db.execute(
            "CREATE TRIGGER reject_resume BEFORE INSERT ON preferences "
            "WHEN NEW.key='audit-resume-after' BEGIN "
            "SELECT RAISE(ABORT, 'synthetic resume failure'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="synthetic resume failure"):
        store.save_preferences({"audit_trails_enabled": True})
    assert store.preferences() == before
    assert not store.audit_trails_enabled
    assert store.audit_resume_after is None
    assert store.preferences("audit-resume-after") is None


@pytest.mark.parametrize("days", [0, 7])
def test_durable_metric_retention_in_active_mixed_trail(tmp_path, monkeypatch, days):
    from sitrails.capture import relation
    from sitrails.models import TrailImport

    anchor = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    monkeypatch.setattr("sitrails.storage.now", lambda: anchor)
    store = Store(tmp_path / "data")
    trail = uuid4()
    source = Source(type="copilot_otel", name="OTLP", instance="fixture")
    old = event(trail).model_copy(update={
        "kind": "metric.reported", "source": source, "timestamp": anchor - timedelta(days=8),
    })
    boundary = event(trail).model_copy(update={
        "kind": "metric.reported", "source": source, "timestamp": anchor - timedelta(days=7),
    })
    recent = event(trail).model_copy(update={
        "kind": "metric.reported", "source": source, "timestamp": anchor,
    })
    neighbor = event(trail).model_copy(update={
        "kind": "user.message", "source": source, "timestamp": old.timestamp,
    })
    other_metric = event(trail).model_copy(update={
        "kind": "metric.reported", "timestamp": old.timestamp,
    })
    edges = [relation(old, neighbor, "followed_by"), relation(recent, neighbor, "followed_by")]
    batch = TrailImport(
        trail, [(old, {"content": "old synthetic metric"}), (boundary, None),
                (recent, None), (neighbor, {"content": "retained input"}),
                (other_metric, None)],
        edges, "active", 3, "fixture", old.timestamp, anchor, tokens=42,
    )
    assert store.import_session(batch) == 5
    before = store.trail(trail)
    old_ref = store.event(old.event_id)["payload_ref"]
    store.save_preferences({"retention_days": days})
    counts = store.expire_evidence(anchor)
    assert counts == {"trails": 0, "events": int(days != 0), "objects": int(days != 0)}
    with store.connection() as db:
        ids = {row[0] for row in db.execute("SELECT event_id FROM events")}
        relations = {row[0] for row in db.execute("SELECT relationship_id FROM relationships")}
    assert ids == {str(item.event_id) for item in (boundary, recent, neighbor, other_metric)} | (
        {str(old.event_id)} if not days else set()
    )
    assert relations == {str(edges[1].relationship_id)} | (
        {str(edges[0].relationship_id)} if not days else set()
    )
    after = store.trail(trail)
    assert after["event_count"] == before["event_count"] - int(days != 0)
    for key in ("status", "request_count", "tokens", "title", "last_activity"):
        assert after[key] == before[key]
    assert store.objects.path.joinpath(old_ref).exists() is (not days)
    assert len(store.forwarding_batch(0)) == 5 - int(days != 0)
    assert store.import_session(batch, temporary_metric_stream=True) == 0


@pytest.mark.parametrize("temporary_duplicate", [False, True])
def test_metric_retention_preserves_related_review_and_shared_objects(
    tmp_path, monkeypatch, temporary_duplicate,
):
    from sitrails.capture import relation
    from sitrails.models import MonitoringQuery, TrailImport
    from sitrails.monitoring import Monitoring

    anchor = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    monkeypatch.setattr("sitrails.storage.now", lambda: anchor)
    store = Store(tmp_path / "data")
    trail = uuid4()
    old = event(trail).model_copy(update={
        "kind": "metric.reported",
        "source": Source(type="copilot_otel", name="OTLP", instance="fixture"),
        "timestamp": anchor - timedelta(days=8),
    })
    current = event(trail).model_copy(update={"kind": "user.message", "timestamp": anchor})
    shared = {"content": "shared harmless evidence"}
    store.import_session(TrailImport(
        trail, [(old, shared), (current, shared)], [], "active", 1, "fixture",
        old.timestamp, anchor,
    ))
    digest = store.event(old.event_id)["payload_ref"]
    alert_ids = [uuid4(), uuid4()]
    with store.connection() as db:
        for alert_id, item, status in zip(
            alert_ids, (old, current), ("open", "resolved"), strict=True,
        ):
            db.execute(
                "INSERT INTO threat_alerts "
                "(alert_id,event_id,trail_id,rule_id,rule_version,category,severity,confidence,"
                "title,explanation,timestamp,source,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (str(alert_id), str(item.event_id), str(trail), "fixture", 1, "fixture",
                 "medium", "medium", "Synthetic", "Synthetic evidence",
                 item.timestamp.isoformat(), "fixture", status),
            )
        db.execute(
            "INSERT INTO sdk_records VALUES (?,?,?,?)",
            (str(trail), "fixture-record", str(old.event_id), "fixture-generation"),
        )
    store.save_preferences({"retention_days": 7, "audit_trails_enabled": False})
    temporary = event(trail).model_copy(update={
        "kind": "metric.reported", "source": old.source, "timestamp": old.timestamp,
    })
    cross = relation(temporary, old, "followed_by")
    local_edge = relation(temporary, current, "followed_by")
    store.import_session(TrailImport(
        trail, [(temporary, None)], [cross, local_edge],
        "active", 1, "fixture", old.timestamp, anchor,
    ))
    if temporary_duplicate:
        store.import_session(TrailImport(
            trail, [(old, shared)], [], "active", 1, "fixture", old.timestamp, anchor,
        ))
    with store.review_connection() as db:
        assert db.execute("SELECT count(*) FROM relationships").fetchone()[0] == 2
    monitoring_before = Monitoring(store).report(MonitoringQuery())["summary"]
    with store.connection() as db:
        db.execute(
            "CREATE TRIGGER reject_metric_expiry BEFORE DELETE ON events BEGIN "
            "SELECT RAISE(ABORT, 'synthetic retention failure'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="synthetic retention failure"):
        store.expire_evidence(anchor)
    with store.review_connection() as db:
        assert db.execute("SELECT count(*) FROM relationships").fetchone()[0] == 2
        assert db.execute(
            "SELECT count(*) FROM events WHERE event_id=?", (str(old.event_id),)
        ).fetchone()[0] == 1
    with store.connection() as db:
        db.execute("DROP TRIGGER reject_metric_expiry")
    assert store.expire_evidence(anchor) == {"trails": 0, "events": 1, "objects": 0}
    assert store.objects.get(digest) == shared
    with store.connection() as db:
        assert [tuple(row) for row in db.execute(
            "SELECT alert_id,status FROM threat_alerts"
        )] == [(str(alert_ids[1]), "resolved")]
        assert db.execute("SELECT event_id FROM sdk_records").fetchone()[0] is None
    with store.review_connection() as db:
        assert {row[0] for row in db.execute("SELECT relationship_id FROM relationships")} == (
            {str(local_edge.relationship_id)}
            | ({str(cross.relationship_id)} if temporary_duplicate else set())
        )
        assert db.execute(
            "SELECT count(*) FROM events WHERE event_id=?", (str(temporary.event_id),)
        ).fetchone()[0] == 1
    assert Monitoring(store).report(MonitoringQuery())["summary"] == monitoring_before
    assert store.trail(trail)["retention"] == "mixed"
    store.close_temporary()


def test_metric_retention_batches_oldest_first_and_filters_replays(tmp_path, monkeypatch):
    from sitrails.models import TrailImport

    anchor = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    monkeypatch.setattr("sitrails.storage.now", lambda: anchor)
    monkeypatch.setattr("sitrails.storage.MAX_EXPIRED_METRICS_PER_PASS", 2)
    store = Store(tmp_path / "data")
    trail = uuid4()
    source = Source(type="copilot_otel", name="OTLP", instance="fixture")
    metrics = [event(trail).model_copy(update={
        "kind": "metric.reported", "source": source, "timestamp": anchor - age,
    }) for age in (
        timedelta(days=10), timedelta(days=9), timedelta(days=7, microseconds=1),
        timedelta(days=7),
    )]
    batch = TrailImport(trail, [(item, None) for item in metrics], [], "active", 0, "fixture",
                        metrics[0].timestamp, anchor)
    assert store.import_session(batch) == 4
    store.save_preferences({"retention_days": 7})
    assert store.expire_evidence(anchor)["events"] == 2
    assert [item.event_id for _, item in store.forwarding_batch(0)] == [
        metrics[2].event_id, metrics[3].event_id,
    ]
    assert store.import_session(batch, capture_time_retention=True) == 0
    assert store.expire_evidence(anchor)["events"] == 1
    assert store.expire_evidence(anchor)["events"] == 0
    assert [item.event_id for _, item in store.forwarding_batch(0)] == [metrics[3].event_id]
    assert store.import_session(
        batch, checkpoint=("synthetic-metric-checkpoint", {"seen": True}),
        capture_time_retention=True,
    ) == 0
    assert store.source_checkpoint("synthetic-metric-checkpoint") == {"seen": True}
    store.purge_evidence()
    assert store.import_session(batch, capture_time_retention=True) == 0


def test_temporary_store_evicts_oldest_completed_trails_at_limit():
    from sitrails.storage import TemporaryStore

    store = TemporaryStore(max_bytes=1024 * 1024)
    trails = []
    try:
        for index in range(5):
            item = event()
            trails.append(item.trail_id)
            store.append(item, {"content": f"{index}" + "x" * 300_000})
        assert store.usage_bytes <= store.max_bytes
        assert store.evicted_trails > 0
        assert store.trail(trails[0]) is None
        assert store.trail(trails[-1]) is not None
    finally:
        store.close()


def test_temporary_store_evicts_completed_before_active_trails():
    from sitrails.storage import TemporaryStore

    store = TemporaryStore(max_bytes=1024 * 1024)
    active = event().model_copy(update={"kind": "model.request"})
    completed = event()
    try:
        store.begin(active, {"content": "active " + "a" * 300_000})
        store.append(completed, {"content": "completed " + "b" * 300_000})
        store.append(event(), {"content": "new " + "c" * 300_000})
        store.append(event(), {"content": "newest " + "d" * 300_000})
        assert store.trail(active.trail_id) is not None
        assert store.trail(completed.trail_id) is None
        assert store.usage_bytes <= store.max_bytes
    finally:
        store.close()


def test_temporary_store_limits_active_requests_and_accepts_evicted_completion():
    from sitrails.storage import TemporaryStore

    store = TemporaryStore(max_bytes=1024 * 1024)
    first = event().model_copy(update={"kind": "model.request"})
    second = event().model_copy(update={"kind": "model.request"})
    try:
        store.begin(first, {"content": "first " + "a" * 500_000})
        store.begin(second, {"content": "second " + "b" * 500_000})
        assert store.usage_bytes <= store.max_bytes
        assert store.trail(first.trail_id) is None
        response = event(first.trail_id).model_copy(update={"kind": "model.response"})
        store.finish([(response, {"content": "done"})], [], "ok")
    finally:
        store.close()


def test_evicted_request_completion_does_not_finish_recreated_trail():
    from sitrails.capture import relation
    from sitrails.storage import TemporaryStore

    store = TemporaryStore(max_bytes=1024 * 1024)
    old = event().model_copy(update={"kind": "model.request"})
    other = event().model_copy(update={"kind": "model.request"})
    current = event(old.trail_id).model_copy(update={"kind": "model.request"})
    try:
        store.begin(old, {"content": "a" * 500_000})
        store.begin(other, {"content": "b" * 500_000})
        assert store.trail(old.trail_id) is None
        store.begin(current, {"content": "current"})
        response = event(old.trail_id).model_copy(update={"kind": "model.response"})
        store.finish([(response, None)], [relation(response, old, "caused_by")], "ok")
        assert store.trail(old.trail_id)["status"] == "active"
        assert store.events(old.trail_id)["total"] == 1
        response = event(old.trail_id).model_copy(update={"kind": "model.response"})
        store.finish([(response, None)], [relation(response, current, "caused_by")], "ok")
        assert store.trail(old.trail_id)["status"] == "ok"
        assert store.events(old.trail_id)["total"] == 2
    finally:
        store.close()


def test_concurrent_eviction_and_completion_preserves_new_active_request():
    from sitrails.capture import relation
    from sitrails.storage import TemporaryStore

    store = TemporaryStore(max_bytes=1024 * 1024)
    old = event().model_copy(update={"kind": "model.request"})
    current = event(old.trail_id).model_copy(update={"kind": "model.request"})
    ready = ThreadEvent()
    resume = ThreadEvent()

    def finish_old():
        store.begin(old, {"content": "a" * 500_000})
        ready.set()
        assert resume.wait(10)
        response = event(old.trail_id).model_copy(update={"kind": "model.response"})
        store.finish([(response, None)], [relation(response, old, "caused_by")], "ok")

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(finish_old)
            try:
                assert ready.wait(10)
                store.begin(event().model_copy(update={"kind": "model.request"}),
                            {"content": "b" * 500_000})
                assert store.trail(old.trail_id) is None
                store.begin(current, {"content": "current"})
            finally:
                resume.set()
            future.result()
        assert store.trail(old.trail_id)["status"] == "active"
        assert store.events(old.trail_id)["total"] == 1
    finally:
        store.close()


def test_temporary_store_evicts_oldest_started_active_trail():
    from sitrails.storage import TemporaryStore

    store = TemporaryStore(max_bytes=1024 * 1024)
    anchor = datetime.now(UTC)
    older = event().model_copy(update={
        "kind": "model.request", "timestamp": anchor - timedelta(seconds=20),
    })
    newer = event().model_copy(update={
        "kind": "model.request", "timestamp": anchor - timedelta(seconds=10),
    })
    recent = event(older.trail_id).model_copy(update={"kind": "model.request", "timestamp": anchor})
    try:
        store.begin(older, {"content": "older " + "a" * 300_000})
        store.begin(newer, {"content": "newer " + "b" * 300_000})
        store.begin(recent, {"content": "recent " + "c" * 300_000})
        assert store.trail(older.trail_id) is None
        assert store.trail(newer.trail_id) is not None
        assert store.usage_bytes <= store.max_bytes
    finally:
        store.close()


def test_temporary_store_eviction_clears_scoped_secret_cache():
    from sitrails.storage import TemporaryStore

    store = TemporaryStore(max_bytes=1024 * 1024)
    first = event().model_copy(update={"kind": "model.request"})
    try:
        store.append(first, {"content": "ghp_syntheticTemporarySecret123456789"})
        identity = store.event_payload(first.event_id)["context_identifiers"][0]["reveal_id"]
        assert identity in store._session_secrets
        for index in range(5):
            store.append(event(), {"content": f"{index}" + "x" * 300_000})
        assert store.trail(first.trail_id) is None
        assert identity not in store._session_secrets
        assert store.usage_bytes <= store.max_bytes
    finally:
        store.close()


def test_lowering_temporary_limit_evicts_existing_trails(tmp_path):
    store = Store(tmp_path / "data")
    store.save_preferences({"audit_trails_enabled": False, "temporary_retention_mib": 4})
    trail_ids = []
    for index in range(5):
        item = event()
        trail_ids.append(item.trail_id)
        store.append(item, {"content": f"{index}" + "x" * 300_000})
    assert store.trails()["total"] == 5
    store.save_preferences({"audit_trails_enabled": False, "temporary_retention_mib": 1})
    status = store.temporary_retention_status()
    assert status["usage_bytes"] <= status["limit_bytes"] == 1024 * 1024
    assert status["evicted_trails"] > 0
    assert store.trail(trail_ids[0]) is None
    assert store.trail(trail_ids[-1]) is not None


def test_temporary_store_bounds_checkpoint_metadata():
    from sitrails.models import TrailImport, now
    from sitrails.storage import TemporaryStore

    store = TemporaryStore(max_bytes=1024 * 1024)
    item = event()
    batch = TrailImport(item.trail_id, [], [], "ok", 0, "fixture", now(), now())
    try:
        for index in range(150):
            store.import_session(batch, checkpoint=(f"source-{index}", {"padding": "x" * 10_000}))
            assert store.usage_bytes <= store.max_bytes
    finally:
        store.close()


@pytest.mark.parametrize("combined", [False, True])
def test_temporary_store_supports_concurrent_capture_and_review(tmp_path, combined):
    from sitrails.storage import TemporaryStore

    store = Store(tmp_path / "data") if combined else TemporaryStore(max_bytes=16 * 1024 * 1024)
    if combined:
        store.save_preferences({"audit_trails_enabled": False, "temporary_retention_mib": 16})

    def capture():
        for _ in range(40):
            store.append(event(), {"content": "synthetic concurrent activity"})

    def review():
        for _ in range(80):
            store.trails(limit=10)

    try:
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(capture) for _ in range(2)]
            futures += [executor.submit(review) for _ in range(2)]
            for future in futures:
                future.result()
        assert store.trails()["total"] == 80
    finally:
        if isinstance(store, TemporaryStore):
            store.close()
        else:
            store.close_temporary()


async def test_retention_off_exposes_temporary_proxy_trail_without_disk_evidence(client):
    http, app = client
    preferences = (await http.get("/api/settings")).json()["preferences"]
    preferences["audit_trails_enabled"] = False
    assert (await http.put("/api/settings", json=preferences)).status_code == 200
    request = {"model": "fixture", "messages": [{"role": "user", "content": "Routine input"}]}
    assert (await http.post("/v1/chat/completions", json=request)).status_code == 200
    trails = (await http.get("/api/trails")).json()
    assert trails["total"] == 1
    assert trails["items"][0]["retention"] == "temporary"
    trail_id = trails["items"][0]["trail_id"]
    events = (await http.get(f"/api/trails/{trail_id}/events")).json()
    assert events["total"] >= 2
    request_event = next(item for item in events["items"] if item["kind"] == "model.request")
    descriptor = await http.get(f"/api/events/{request_event['event_id']}/payload")
    assert descriptor.status_code == 200
    payload = await http.get(f"/api/objects/{descriptor.json()['payload_ref']}")
    assert "Routine input" in payload.text
    relationships = await http.get(f"/api/trails/{trail_id}/relationships")
    assert relationships.status_code == 200 and relationships.json()
    exported = await http.get(f"/api/trails/{trail_id}/export")
    assert exported.status_code == 200 and "Routine input" in exported.text
    with sqlite3.connect(app.state.store.db) as db:
        assert db.execute("SELECT count(*) FROM trails").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    assert not list(app.state.store.objects.path.iterdir())


async def test_saved_duplicate_event_is_visible_via_review_api(client):
    from sitrails.models import TrailImport, now

    http, app = client
    store = app.state.store
    item = event()
    store.save_preferences({"audit_trails_enabled": False})
    batch = TrailImport(item.trail_id, [(item, {"content": "temporary copy"})], [], "ok",
                        0, "fixture", now(), now())
    store.import_session(batch)
    store.save_preferences({"audit_trails_enabled": True})
    saved_item = item.model_copy(update={"timestamp": now()})
    store.import_session(replace(batch, events=[(saved_item, {"content": "saved copy"})]))
    response = await http.get(f"/api/events/{item.event_id}/payload")
    assert response.status_code == 200
    payload = await http.get(f"/api/objects/{response.json()['payload_ref']}")
    assert payload.json() == {"content": "saved copy"}
    exported = (await http.get(f"/api/trails/{item.trail_id}/export")).json()
    assert {"content": "saved copy"} in exported["payloads"].values()
    assert {"content": "temporary copy"} not in exported["payloads"].values()


async def test_proxy_remains_healthy_when_evicted_request_finishes(settings):
    import asyncio

    import httpx

    from sitrails.app import create_app

    entered = {name: asyncio.Event() for name in ("old", "current")}
    release = {name: asyncio.Event() for name in entered}

    async def upstream(request):
        body = json.loads(request.content)
        name = body["model"]
        if name in entered:
            entered[name].set()
            await release[name].wait()
        return httpx.Response(200, json={"model": name, "choices": []})

    Store(settings.home).save_preferences({
        "audit_trails_enabled": False, "temporary_retention_mib": 1,
    })
    app = create_app(settings, httpx.MockTransport(upstream))
    trail = str(uuid4())

    def body(name, content):
        return {"model": name, "messages": [{"role": "user", "content": content}]}

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as http:
            old = asyncio.create_task(http.post(
                "/v1/chat/completions", headers={"x-sitrails-trail-id": trail},
                json=body("old", "a" * 500_000),
            ))
            current = None
            try:
                await asyncio.wait_for(entered["old"].wait(), 10)
                pressure = await http.post(
                    "/v1/chat/completions", json=body("pressure", "b" * 500_000),
                )
                assert pressure.status_code == 200
                assert app.state.store.trail(UUID(trail)) is None
                current = asyncio.create_task(http.post(
                    "/v1/chat/completions", headers={"x-sitrails-trail-id": trail},
                    json=body("current", "current"),
                ))
                await asyncio.wait_for(entered["current"].wait(), 10)
                release["old"].set()
                assert (await asyncio.wait_for(old, 10)).status_code == 200
                assert app.state.store.trail(UUID(trail))["status"] == "active"
                assert not app.state.recorder.degraded
                release["current"].set()
                assert (await asyncio.wait_for(current, 10)).status_code == 200
                assert app.state.store.trail(UUID(trail))["status"] == "ok"
                assert not app.state.recorder.degraded
            finally:
                for gate in release.values():
                    gate.set()
                await asyncio.gather(old, *([current] if current else []), return_exceptions=True)


def test_saved_event_can_recover_temporary_duplicate_payload(tmp_path):
    from sitrails.models import TrailImport, now

    store = Store(tmp_path / "data")
    item = event().model_copy(update={"kind": "model.request"})
    batch = TrailImport(item.trail_id, [(item, None)], [], "ok", 0, "fixture", now(), now())
    store.import_session(batch)
    store.save_preferences({"audit_trails_enabled": False})
    secret = "ghp_syntheticTemporarySecret123456789"
    store.import_session(replace(batch, events=[(item, {"content": secret})]))
    descriptor = store.event_payload(item.event_id)
    assert descriptor["recovered"] is True
    assert secret not in json.dumps(store.object_get(descriptor["payload_ref"]))
    identity = UUID(descriptor["context_identifiers"][0]["reveal_id"])
    assert store.reveal_secret(item.event_id, identity) == secret
    assert store.event(item.event_id)["payload_ref"] is None
    with store.connection() as db:
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 1
        assert secret not in "\n".join(row[0] for row in db.execute("SELECT envelope FROM events"))
    store.close_temporary()
    assert store.event_payload(item.event_id)["payload_ref"] is None


def test_combined_event_order_tracks_capture_not_source_timestamps(tmp_path):
    from sitrails.models import TrailImport, now

    store = Store(tmp_path / "data")
    first = event()

    def record(item):
        batch = TrailImport(item.trail_id, [(item, None)], [], "ok", 0, "fixture",
                            item.timestamp, item.timestamp)
        store.import_session(batch)

    record(first)
    store.save_preferences({"audit_trails_enabled": False})
    temporary = event(first.trail_id, timestamp=now() + timedelta(days=1))
    record(temporary)
    store.save_preferences({"audit_trails_enabled": True})
    saved = event(first.trail_id)
    record(saved)
    store.save_preferences({"audit_trails_enabled": False})
    last = event(first.trail_id, timestamp=now() - timedelta(days=1))
    record(last)
    with store.review_connection() as db:
        rows = db.execute(
            "SELECT event_id FROM events WHERE trail_id=? ORDER BY seq", (str(first.trail_id),)
        ).fetchall()
    assert [row[0] for row in rows] == [
        str(first.event_id), str(temporary.event_id), str(saved.event_id), str(last.event_id),
    ]
    store.close_temporary()


def test_combined_sequence_detects_new_event_after_temporary_eviction(tmp_path):
    store = Store(tmp_path / "data")
    store.save_preferences({"audit_trails_enabled": False, "temporary_retention_mib": 1})
    first = event().model_copy(update={"kind": "user.message"})
    store.append(first, {"content": "a" * 500_000})
    with store.review_connection() as db:
        before = db.execute("SELECT max(seq) FROM events").fetchone()[0]
    second = event().model_copy(update={"kind": "user.message"})
    store.append(second, {"content": "b" * 500_000})
    assert store.trail(first.trail_id) is None
    with store.review_connection() as db:
        after = db.execute("SELECT max(seq) FROM events").fetchone()[0]
    assert after > before
    store.close_temporary()


def test_saving_old_temporary_duplicate_does_not_make_it_latest(tmp_path):
    from sitrails.models import TrailImport, now

    store = Store(tmp_path / "data")
    store.save_preferences({"audit_trails_enabled": False})
    first = event()
    later = event(first.trail_id)
    batch = TrailImport(first.trail_id, [(first, {"content": "temporary"})], [], "ok",
                        0, "fixture", now(), now())
    store.import_session(batch)
    store.import_session(replace(batch, events=[(later, None)]))
    store.save_preferences({"audit_trails_enabled": True})
    saved = first.model_copy(update={"timestamp": now()})
    store.import_session(replace(batch, events=[(saved, {"content": "saved"})]))
    with store.review_connection() as db:
        rows = db.execute(
            "SELECT event_id FROM events WHERE trail_id=? ORDER BY seq", (str(first.trail_id),)
        ).fetchall()
    assert [row[0] for row in rows] == [str(first.event_id), str(later.event_id)]
    assert store.object_get(store.event_payload(first.event_id)["payload_ref"]) == {
        "content": "saved"
    }
    store.close_temporary()


async def test_temporary_retention_limit_is_configurable(client):
    http, _ = client
    preferences = (await http.get("/api/settings")).json()["preferences"]
    assert preferences["temporary_retention_mib"] == 256
    preferences["audit_trails_enabled"] = False
    preferences["temporary_retention_mib"] = 1
    assert (await http.put("/api/settings", json=preferences)).status_code == 200
    status = (await http.get("/api/status")).json()["temporary_retention"]
    assert status["limit_bytes"] == 1024 * 1024
    assert status["usage_bytes"] <= status["limit_bytes"]
    assert status["evicted_trails"] == 0
    preferences["temporary_retention_mib"] = 0
    assert (await http.put("/api/settings", json=preferences)).status_code == 422


async def test_temporary_capture_restarts_with_empty_store(settings):
    import httpx

    from sitrails.app import create_app

    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    upstream = httpx.MockTransport(lambda request: httpx.Response(
        200, json={"model": "fixture", "choices": [{"message": {"content": "ok"}}]},
    ))
    app = create_app(settings, upstream)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            request = {"model": "fixture", "messages": [{"role": "user", "content": "first"}]}
            assert (await client.post("/v1/chat/completions", json=request)).status_code == 200
            assert (await client.get("/api/trails")).json()["total"] == 1
    assert app.state.store.trails()["total"] == 0
    app = create_app(settings, httpx.MockTransport(lambda request: httpx.Response(
        200, json={"model": "fixture", "choices": [{"message": {"content": "ok"}}]},
    )))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
        ) as client:
            assert (await client.get("/api/trails")).json()["total"] == 0
            request = {"model": "fixture", "messages": [{"role": "user", "content": "second"}]}
            assert (await client.post("/v1/chat/completions", json=request)).status_code == 200
            assert (await client.get("/api/trails")).json()["total"] == 1


def test_temporary_retention_preserves_saved_history_and_clears_on_close(tmp_path):
    store = Store(tmp_path / "data")
    saved = event()
    store.append(saved, {"content": "saved evidence"})
    store.save_preferences({"audit_trails_enabled": False})
    temporary = event()
    store.append(temporary, {"content": "temporary evidence"})
    assert store.trails()["total"] == 2
    assert "temporary evidence" in json.dumps(store.export(temporary.trail_id))
    store.close_temporary()
    assert store.trails()["total"] == 1
    assert store.trail(saved.trail_id) is not None
    assert store.trail(temporary.trail_id) is None
    assert Store(store.home).trails()["total"] == 1
    with pytest.raises(OSError, match="temporary.*closed"):
        store.append(event(), {"content": "ghp_syntheticAfterClose123456789"})
    with sqlite3.connect(store.db) as db:
        assert db.execute("SELECT count(*) FROM trails").fetchone()[0] == 1


def test_temporary_and_saved_requests_share_trail_summary(tmp_path):
    store = Store(tmp_path / "data")
    first = event().model_copy(update={"kind": "model.request"})
    response = event(first.trail_id).model_copy(update={"kind": "model.response"})
    store.begin(first, {"messages": [{"role": "user", "content": "Saved request"}]})
    store.finish([(response, {"content": "Saved response"})], [], "ok")
    before = store.trail(first.trail_id)
    store.save_preferences({"audit_trails_enabled": False})
    next_request = event(first.trail_id).model_copy(update={"kind": "model.request"})
    store.begin(next_request, {"messages": [{"role": "user", "content": "Temporary request"}]})
    combined = store.trail(first.trail_id)
    assert combined["retention"] == "mixed"
    assert combined["request_count"] == 2
    assert combined["event_count"] == 3
    assert combined["started_at"] == before["started_at"]
    assert combined["status"] == "active"
    assert store.events(first.trail_id)["total"] == 3
    store.save_preferences({"audit_trails_enabled": True})
    assert store.trail(first.trail_id)["retention"] == "mixed"
    assert store.temporary_retention_status()["trail_count"] == 1


def test_temporary_active_sessions_are_counted(tmp_path):
    from sitrails.models import TrailImport, now

    store = Store(tmp_path / "data")
    store.save_preferences({"audit_trails_enabled": False})
    item = event()
    batch = TrailImport(item.trail_id, [(item, None)], [], "active", 0, "fixture", now(), now())
    store.import_session(batch)
    assert store.active_session_count() == 1
    assert Store(store.home).active_session_count() == 0


def test_temporary_snapshot_links_new_event_to_saved_event_after_restart(tmp_path):
    from sitrails.capture import relation
    from sitrails.models import TrailImport, now

    store = Store(tmp_path / "data")
    saved = event()
    first = TrailImport(saved.trail_id, [(saved, {"content": "saved"})], [], "ok", 0,
                        "fixture", now(), now())
    store.import_session(first)
    store.save_preferences({"audit_trails_enabled": False})
    store.import_session(first)
    restarted = Store(store.home)
    current = event(saved.trail_id)
    updated = TrailImport(
        saved.trail_id, [(saved, {"content": "saved"}), (current, {"content": "temporary"})],
        [relation(current, saved, "followed_by")], "ok", 0, "fixture", now(), now(),
    )
    restarted.import_session(updated)
    edges = restarted.relationships(saved.trail_id)
    assert len(edges) == 1
    assert edges[0]["source_event_id"] == str(current.event_id)
    assert edges[0]["target_event_id"] == str(saved.event_id)
    with restarted.connection() as db:
        assert db.execute("SELECT count(*) FROM relationships").fetchone()[0] == 0


@pytest.mark.skipif(os.name != "nt", reason="Exercises native Windows storage ACLs")
def test_windows_storage_acl_is_protected_and_owner_only(tmp_path):
    import subprocess

    from sitrails.storage import private_dir, secure_file

    home = tmp_path / "private data"
    private_dir(home)
    path = home / "test.json"
    descriptor = secure_file(path)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(b"{}")
    command = (
        "$acl = Get-Acl -LiteralPath $env:SITRAILS_TEST_PATH; "
        "$acl.GetSecurityDescriptorSddlForm("
        "[System.Security.AccessControl.AccessControlSections]::Access)"
    )
    for target in (home, path):
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            env=dict(os.environ, SITRAILS_TEST_PATH=str(target)),
            capture_output=True, text=True, timeout=10, check=True,
        )
        policy = result.stdout.strip()
        assert policy.startswith("D:P")
        assert ";;;OW)" in policy and ";;;SY)" in policy and ";;;BA)" in policy
        assert ";;;WD)" not in policy and ";;;BU)" not in policy and ";;;AU)" not in policy
    assert path.read_bytes() == b"{}"


@pytest.mark.skipif(os.name != "nt", reason="Exercises Windows ACL failure handling")
def test_windows_acl_failure_stops_storage(tmp_path, monkeypatch):
    def unavailable(path):
        raise OSError("Synthetic ACL setup failure")

    monkeypatch.setattr("sitrails.storage._windows_private_path", unavailable)
    home = tmp_path / "unsupported storage"
    with pytest.raises(OSError, match="ACL setup failure"):
        Store(home)
    assert not (home / "sitrails.db").exists()


@pytest.mark.parametrize("stage", ["file", "acl"])
def test_recorder_lock_preserves_preparation_errors(settings, monkeypatch, stage):
    import errno

    if stage == "acl" and os.name != "nt":
        pytest.skip("Windows ACL preparation is Windows-only")
    store = Store(settings.home)
    failure = PermissionError(errno.EACCES, "Synthetic lock preparation failure", "recorder.lock")

    def unavailable(path):
        assert path == settings.home / "recorder.lock"
        raise failure

    name = "secure_file" if stage == "file" else "_windows_private_path"
    monkeypatch.setattr("sitrails.storage." + name, unavailable)
    with pytest.raises(PermissionError) as caught:
        store.acquire()
    assert caught.value is failure
    assert "Another recorder" not in str(caught.value)


def test_recorder_lock_preserves_noncontention_errors(settings, monkeypatch):
    import errno
    from importlib import import_module

    store = Store(settings.home)
    failure = OSError(errno.EBADF, "Synthetic invalid locking descriptor")

    def unavailable(*args):
        raise failure

    module = import_module("msvcrt" if os.name == "nt" else "fcntl")
    monkeypatch.setattr(module, "locking" if os.name == "nt" else "flock", unavailable)
    with pytest.raises(OSError) as caught:
        store.acquire()
    assert caught.value is failure


def test_recorder_lock_contention_and_recovery(settings):
    first = Store(settings.home)
    second = Store(settings.home)
    first.acquire()
    try:
        with pytest.raises(OSError, match="Another recorder"):
            second.acquire()
    finally:
        first.release()
        second.release()
    second.acquire()
    second.release()


@pytest.mark.parametrize("target", ["home", "objects"])
def test_windows_storage_rejects_directory_junctions(
    settings, tmp_path, monkeypatch, directory_junction, target,
):
    outside = tmp_path / "outside junction target"
    outside.mkdir()
    sentinel = outside / "sentinel.txt"
    sentinel.write_bytes(b"unrelated synthetic file")
    if target == "home":
        link = settings.home
    else:
        settings.home.mkdir()
        link = settings.home / "objects"
    directory_junction(link, outside)
    assert not link.is_symlink()
    acl_calls = []
    monkeypatch.setattr("sitrails.storage._windows_private_path", acl_calls.append)
    with pytest.raises(OSError, match="Symlinked|reparse"):
        store = Store(settings.home)
        store.append(event(), {"safe": "synthetic junction evidence"})
    assert link not in acl_calls
    assert list(outside.iterdir()) == [sentinel]
    assert sentinel.read_bytes() == b"unrelated synthetic file"


def test_threat_alert_pagination_uses_time_index_when_experimental_enabled(tmp_path, monkeypatch):
    store = Store(tmp_path / "data")
    store.save_preferences({"experimental_secret_detection_enabled": True})
    cases = [
        (4, "2025-01-03T00:00:00+00:00", "experimental", "secret-in-context",
         "medium", "medium", "open", {"verified_secret_assignment": 1}),
        (3, "2025-01-02T00:00:00+00:00", "known", "secret-in-context",
         "high", "high", "resolved", {"credential_format": 1}),
        (2, "2025-01-02T00:00:00+00:00", "known", "sensitive-file-access",
         "high", "low", "open", {}),
        (1, "2025-01-01T00:00:00+00:00", "old", "sensitive-file-access",
         "medium", "medium", "open", {}),
    ]
    for number, timestamp, source, rule, severity, confidence, status, receipts in cases:
        recorded = store.append(event(timestamp=datetime.fromisoformat(timestamp)))
        with store.connection() as db:
            db.execute(
                "UPDATE events SET envelope=json_set(envelope,'$.redactions',json(?)) "
                "WHERE event_id=?", (json.dumps(receipts), str(recorded.event_id)),
            )
            db.execute(
                "INSERT INTO threat_alerts "
                "(alert_id,event_id,trail_id,rule_id,rule_version,category,severity,confidence,"
                "title,explanation,timestamp,source,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (str(UUID(int=number)), str(recorded.event_id), str(recorded.trail_id), rule, 1,
                 "sensitive_access", severity, confidence, "Synthetic", "Synthetic evidence",
                 timestamp, source, status),
            )
            if number == 1:
                db.execute(
                    "INSERT INTO threat_suppressions VALUES (?,?)",
                    (str(recorded.trail_id), rule),
                )

    statements = []
    connection = store.connection

    @contextmanager
    def traced_connection():
        with connection() as db:
            db.set_trace_callback(statements.append)
            yield db

    monkeypatch.setattr(store, "connection", traced_connection)

    def report(**kwargs):
        return store.threat_alerts(AlertQuery(**kwargs))

    def ids(result):
        return [item["alert_id"] for item in result["items"]]

    first = report(min_confidence="", limit=1)
    assert first["total"] == 4
    assert ids(first) == [str(UUID(int=4))]
    assert first["sources"] == ["experimental", "known", "old"]
    query = next(sql for sql in statements if "SELECT a.* FROM" in sql)
    with connection() as db:
        plan = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query)]
    assert any("threat_alerts_time" in detail for detail in plan), plan
    assert not any("TEMP B-TREE" in detail.upper() for detail in plan), plan

    assert [ids(report(min_confidence="", limit=1, offset=offset))[0]
            for offset in range(4)] == [str(UUID(int=i)) for i in (4, 2, 3, 1)]
    assert report(min_confidence="", offset=4)["items"] == []
    statements.clear()
    default = report(limit=1, include_sources=False)
    assert default["total"] == 3
    assert ids(default) == [str(UUID(int=4))]
    assert default["sources"] == []
    query = next(sql for sql in statements if "SELECT a.* FROM" in sql)
    with connection() as db:
        plan = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query)]
    assert any("threat_alerts_time" in detail for detail in plan), plan
    assert not any("TEMP B-TREE" in detail.upper() for detail in plan), plan
    assert ids(report(status="suppressed", min_confidence="")) == [str(UUID(int=1))]
    assert ids(report(status="open", min_confidence="")) == [
        str(UUID(int=i)) for i in (4, 2)
    ]
    filtered = report(
        severity="high", category="sensitive_access", source="known",
        after="2025-01-02T00:00:00+00:00", before="2025-01-03T00:00:00+00:00",
        min_confidence="",
    )
    assert filtered["total"] == 2
    assert ids(filtered) == [str(UUID(int=i)) for i in (2, 3)]
    assert filtered["sources"] == first["sources"]

    store.save_preferences({"experimental_secret_detection_enabled": False})
    statements.clear()
    hidden = report(min_confidence="", limit=1)
    assert hidden["total"] == 3
    assert ids(hidden) == [str(UUID(int=2))]
    assert hidden["sources"] == ["known", "old"]
    assert report(source="experimental", min_confidence="")["total"] == 0
    assert ids(report(min_confidence="", limit=1, offset=1)) == [str(UUID(int=3))]
    assert ids(report(status="open", min_confidence="")) == [str(UUID(int=2))]
    assert ids(report(status="suppressed", min_confidence="")) == [str(UUID(int=1))]
    query = next(sql for sql in statements if "SELECT a.* FROM" in sql)
    assert " LIMIT -1) a" in query


@pytest.mark.parametrize(
    "value",
    [
        "file:///tmp/test",
        "http://example.com/v1",
        "https://user:pass@example.com",
        "https://example.com/?key=secret",
        "http://localhost/../admin",
        "http://localhost/%2e%2e/admin",
        "http://localhost\\evil",
        "http://localhost:99999",
        "https://example.com/#fragment",
    ],
)
def test_invalid_upstream(value):
    with pytest.raises(ValueError):
        Settings(upstream=value)


def test_forwarding_batch_reads_committed_redacted_events(tmp_path):
    store = Store(tmp_path / "data")
    original = event(subject="Authorization: Bearer synthetic-forward-secret")
    store.append(original, {"password": "synthetic-payload-secret", "content": "hello"})
    batch = store.forwarding_batch(0, 1)
    assert len(batch) == 1
    sequence, captured = batch[0]
    assert captured.event_id == original.event_id
    assert "synthetic-forward-secret" not in captured.model_dump_json()
    assert "synthetic-payload-secret" not in json.dumps(store.objects.get(captured.payload_ref))
    assert store.forwarding_batch(sequence) == []
    with pytest.raises(ValueError):
        store.forwarding_batch(0, 101)


def test_config_defaults_and_endpoints(monkeypatch):
    assert Settings().endpoint("/v1/models") == "http://127.0.0.1:1234/v1/models"
    assert Settings(upstream="https://example.com").endpoint("/v1/models").endswith("/v1/models")
    monkeypatch.setenv("SITRAILS_CAPTURE_CONTENT", "maybe")
    with pytest.raises(ValueError):
        Settings.from_env()
    for kwargs in ({"port": 0}, {"max_body_bytes": 1}, {"timeout_seconds": float("nan")}):
        with pytest.raises(ValueError):
            Settings(**kwargs)
    with pytest.raises(ValueError, match="own port"):
        Settings(upstream="http://localhost:8000/v1")
    with pytest.raises(ValueError, match="dedicated"):
        Settings(home=Settings().home.parent)


@pytest.mark.parametrize("limit", [1024, 16 * 1024 * 1024, 64 * 1024 * 1024])
def test_otel_body_limit_configuration(monkeypatch, limit):
    monkeypatch.setenv("SITRAILS_OTEL_MAX_BODY_BYTES", str(limit))
    configured = Settings.from_env()
    assert configured.otel_max_body_bytes == limit
    assert configured.max_body_bytes == Settings().max_body_bytes


@pytest.mark.parametrize("limit", [0, 1023, 64 * 1024 * 1024 + 1, "invalid"])
def test_invalid_otel_body_limit_configuration(monkeypatch, limit):
    monkeypatch.setenv("SITRAILS_OTEL_MAX_BODY_BYTES", str(limit))
    with pytest.raises(ValueError):
        Settings.from_env()


def test_redaction_structured_strings_and_reasoning():
    canaries = [
        "synthetic-password",
        "synthetic-oauth",
        "synthetic-cookie",
        "sk-syntheticCredential123456789",
        "jwt-signature",
        "synthetic-private",
    ]
    data = {
        "password": canaries[0],
        "nested": [{"accessToken": canaries[1], "Cookie": canaries[2]}],
        "content": f"Hello {canaries[3]}\nOPENAI_API_KEY='synthetic-assignment'",
        "arguments": json.dumps({"password": "synthetic-tool-password", "path": "README.md"}),
        "reasoning_content": "do not store this",
        "key": "-----BEGIN RSA PRIVATE KEY-----\nsynthetic-private\n-----END RSA PRIVATE KEY-----",
        "auth": "Authorization: Bearer synthetic-header",
        "jwt": "eyJhbGciOiJub25lIn0.eyJ0ZXN0IjoxfQ.jwt-signature",
        "safe": "Use 12 tokens and create a tool.",
    }
    clean = sanitize(data)
    result = json.dumps(clean.value)
    for canary in [
        *canaries,
        "synthetic-assignment",
        "synthetic-tool-password",
        "do not store this",
        "synthetic-header",
    ]:
        assert canary not in result
    assert "README.md" in result and "Use 12 tokens" in result
    assert clean.counts["reasoning_omitted"] == 1
    assert clean.counts["sensitive_field"] == 4
    assert "private_key" in clean.counts


@pytest.mark.parametrize("template,category", [
    ("AccountKey='{secret}';EndpointSuffix=core.windows.net", "azure_storage_key"),
    ('SharedAccessKey="{secret}";EntityPath=fixture', "azure_shared_key"),
    ("https://fixture.blob.core.windows.net/c?sig={secret}&sv=2023-11-03", "sas_signature"),
    ("SharedAccessSignature sr=fixture&sig={secret}&se=2000000000&skn=fixture",
     "sas_signature"),
    ("api-key: {secret}", "secret_assignment"),
])
def test_contextual_secret_redaction_preserves_safe_context(template, category):
    secret = "SyntheticEncodedSignature012345%2B%2F%3D"
    original = template.format(secret=secret)
    clean = sanitize(original, identify=True)
    assert clean.value == original.replace(secret, "[REDACTED]").replace(
        "'[REDACTED]'", "[REDACTED]",
    ).replace('"[REDACTED]"', "[REDACTED]")
    assert clean.counts[category] == 1
    assert len(clean.identifiers) == 1
    assert secret not in json.dumps(clean.identifiers)
    again = sanitize(clean.value, identify=True)
    assert again.value == clean.value
    assert not again.counts
    assert not again.identifiers


def test_aws_signed_url_redacts_capability_parameters(aws_signed_url):
    access_id = aws_signed_url["access_id"]
    signature = aws_signed_url["signature"]
    session = aws_signed_url["session"]
    original = aws_signed_url["url"]
    clean = sanitize(original, identify=True)
    assert access_id not in str(clean.value)
    assert signature not in str(clean.value)
    assert session not in str(clean.value)
    assert "X-Amz-Date=20990930T153305Z" in str(clean.value)
    assert clean.counts.get("aws_signed_url") == 1
    assert not clean.counts.get("credential_format")
    assert len(clean.identifiers) == 1
    assert clean.identifiers[0]["provider"] == "AWS SigV4 signed URL (not validated)"
    assert signature not in json.dumps(clean.identifiers)
    again = sanitize(clean.value, identify=True)
    assert again.value == clean.value
    assert not again.counts and not again.identifiers


@pytest.mark.parametrize("separator", ["&", "&amp;", "&#38;", "&#x26;"])
@pytest.mark.parametrize("layers", [0, 1, 2])
def test_nominally_expired_aws_url_is_masked_without_credential_finding(
    aws_signed_url, separator, layers, monkeypatch,
):
    monkeypatch.setattr("sitrails.redaction.utc_now", lambda: datetime(
        2026, 10, 29, tzinfo=UTC,
    ))
    original = aws_signed_url["url"].replace("20990930", "20260930").replace("&", separator)
    for _ in range(layers):
        original = json.dumps(original)
    clean = sanitize(original, identify=True)
    assert clean.counts.get("expired_aws_signed_url") == 1
    assert not clean.counts.get("aws_signed_url")
    assert not clean.identifiers
    for key in ("access_id", "signature", "session"):
        assert aws_signed_url[key] not in json.dumps(clean.value)


@pytest.mark.parametrize("layers", [0, 1, 2])
def test_expired_signed_url_in_sensitive_field_without_neighbor(
    aws_signed_url, layers, monkeypatch,
):
    monkeypatch.setattr("sitrails.redaction.utc_now", lambda: datetime(2026, 10, 29, tzinfo=UTC))
    url = aws_signed_url["url"].replace("20990930", "20260930")
    for _ in range(layers):
        url = json.dumps(url)
    clean = sanitize({"access_token": url}, identify=True)
    assert clean.value == {"access_token": "[REDACTED]"}
    assert clean.counts["expired_aws_signed_url"] == 1
    assert not clean.counts.get("credential_field")
    assert not clean.identifiers


def test_expired_signed_url_does_not_exempt_other_sensitive_field_content(
    aws_signed_url, monkeypatch,
):
    monkeypatch.setattr("sitrails.redaction.utc_now", lambda: datetime(2026, 10, 29, tzinfo=UTC))
    url = aws_signed_url["url"].replace("20990930", "20260930")
    clean = sanitize({"access_token": url + " synthetic-neighbor"}, identify=True)
    assert clean.counts.get("credential_field")
    assert clean.value == {"access_token": "[REDACTED]"}


def test_expired_signed_url_keeps_embedded_credential_alertable(aws_signed_url, monkeypatch):
    monkeypatch.setattr("sitrails.redaction.utc_now", lambda: datetime(2026, 10, 29, tzinfo=UTC))
    neighbor = "ghp_syntheticUrlNeighbor123456789"
    url = aws_signed_url["url"].replace("20990930", "20260930") + "&other=" + neighbor
    clean = sanitize({"access_token": url}, identify=True)
    assert clean.counts["expired_aws_signed_url"] == 1
    assert clean.counts["credential_format"] == 1
    assert clean.counts["credential_field"] == 1
    assert neighbor not in json.dumps(clean.value)


@pytest.mark.parametrize("separator", ["&", "&amp;"])
def test_expired_signed_url_preserves_query_parameter_boundaries(
    aws_signed_url, separator, monkeypatch,
):
    monkeypatch.setattr("sitrails.redaction.utc_now", lambda: datetime(2026, 10, 29, tzinfo=UTC))
    url = aws_signed_url["url"].replace("20990930", "20260930").replace("&", separator)
    clean = sanitize(url + separator + "other=synthetic-safe", identify=True)
    assert clean.counts["expired_aws_signed_url"] == 1
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers

    secret = "synthetic-neighbor-password"
    clean = sanitize(url + separator + "password=" + secret, identify=True)
    assert clean.counts["expired_aws_signed_url"] == 1
    assert clean.counts["verified_secret_assignment"] == 1
    assert len(clean.identifiers) == 1
    assert secret not in json.dumps(clean.value)
    assert secret not in json.dumps(clean.identifiers)


def test_expired_signed_url_does_not_exempt_short_token_parameter(aws_signed_url, monkeypatch):
    monkeypatch.setattr("sitrails.redaction.utc_now", lambda: datetime(2026, 10, 29, tzinfo=UTC))
    url = aws_signed_url["url"].replace("20990930", "20260930") + "&token=1"
    clean = sanitize(url, identify=True)
    assert clean.counts["expired_aws_signed_url"] == 1
    assert clean.counts["verified_secret_assignment"] == 1
    assert clean.identifiers
    assert "token=[REDACTED]" in str(clean.value)


@pytest.mark.parametrize("separator", ["&", "&amp;"])
def test_empty_url_credential_parameter_does_not_consume_neighbor(
    aws_signed_url, separator, monkeypatch,
):
    monkeypatch.setattr("sitrails.redaction.utc_now", lambda: datetime(2026, 10, 29, tzinfo=UTC))
    url = aws_signed_url["url"].replace("20990930", "20260930").replace("&", separator)
    secret = "synthetic-neighbor-password"
    captured = []
    clean = sanitize(
        url + separator + "token=" + separator + "password=" + secret,
        identify=True, on_secret=lambda _, value: captured.append(value),
    )
    assert clean.counts["expired_aws_signed_url"] == 1
    assert clean.counts["verified_secret_assignment"] == 1
    assert captured == [secret]
    assert secret not in json.dumps(clean.value)


@pytest.mark.parametrize("variant", [
    "future", "boundary", "invalid-date", "invalid-expiry", "excessive-expiry", "scope-mismatch",
])
def test_aws_url_expiry_ambiguity_remains_alertable(aws_signed_url, variant, monkeypatch):
    monkeypatch.setattr("sitrails.redaction.utc_now", lambda: datetime(
        2026, 9, 30, 16, 33, 5, tzinfo=UTC,
    ))
    url = aws_signed_url["url"].replace("20990930", "20260930")
    if variant == "future":
        url = url.replace("X-Amz-Expires=3600", "X-Amz-Expires=3601")
    elif variant == "invalid-date":
        url = url.replace("20260930T153305Z", "20261330T153305Z")
    elif variant == "invalid-expiry":
        url = url.replace("X-Amz-Expires=3600", "X-Amz-Expires=0")
    elif variant == "excessive-expiry":
        url = url.replace("X-Amz-Expires=3600", "X-Amz-Expires=604801")
    elif variant == "scope-mismatch":
        url = url.replace("%2F20260930%2F", "%2F20260929%2F")
    clean = sanitize(url, identify=True)
    assert clean.counts.get("aws_signed_url") == 1
    assert not clean.counts.get("expired_aws_signed_url")
    assert clean.identifiers
    for key in ("access_id", "signature", "session"):
        assert aws_signed_url[key] not in json.dumps(clean.value)


@pytest.mark.parametrize("separator", ["&amp;", "&#38;", "&#x26;"])
@pytest.mark.parametrize("layers", [0, 1, 2])
def test_html_escaped_aws_signed_url_redacts_capability(aws_signed_url, separator, layers):
    original = aws_signed_url["url"].replace("&", separator)
    for _ in range(layers):
        original = json.dumps(original)
    clean = sanitize(original, identify=True)
    assert clean.counts.get("aws_signed_url") == 1
    for key in ("access_id", "signature", "session"):
        assert aws_signed_url[key] not in json.dumps(clean.value)
        assert aws_signed_url[key] not in json.dumps(clean.identifiers)
    assert separator in str(clean.value) or layers > 0


@pytest.mark.parametrize("separator", ["&amp;", "&#38;", "&#x26;"])
def test_html_escaped_partial_aws_parameters_stay_masked(aws_signed_url, separator):
    original = aws_signed_url["url"].replace("&", separator).replace(
        "AWS4-HMAC-SHA256", "unsupported-algorithm",
    )
    clean = sanitize(original, identify=True)
    assert not clean.counts.get("aws_signed_url")
    assert clean.counts.get("credential_format")
    assert clean.counts.get("aws_signature")
    assert clean.counts.get("aws_session_token")
    for key in ("access_id", "signature", "session"):
        assert aws_signed_url[key] not in json.dumps(clean.value)
        assert aws_signed_url[key] not in json.dumps(clean.identifiers)


def test_html_escaped_duplicate_signed_url_remains_conservative(aws_signed_url):
    original = (aws_signed_url["url"] + "&X-Amz-Credential=" + aws_signed_url["access_id"])
    clean = sanitize(original.replace("&", "&amp;"), identify=True)
    assert not clean.counts.get("aws_signed_url")
    assert clean.counts.get("credential_format")
    assert clean.counts.get("aws_signature")
    for key in ("access_id", "signature", "session"):
        assert aws_signed_url[key] not in json.dumps(clean.value)


@pytest.mark.parametrize("variant", ["duplicate", "malformed", "missing", "fragment"])
def test_aws_signed_url_ambiguous_values_are_still_redacted(aws_signed_url, variant):
    original = aws_signed_url["url"]
    if variant == "duplicate":
        original += "&X-Amz-Credential=" + aws_signed_url["access_id"]
    elif variant == "malformed":
        original = original.replace("AWS4-HMAC-SHA256", "unsupported-algorithm")
    elif variant == "missing":
        original = original.replace("X-Amz-Expires=3600&", "")
    else:
        original = original.split("?", 1)[1]
        original = "?" + original
    clean = sanitize(original, identify=True)
    assert not clean.counts.get("aws_signed_url")
    assert clean.counts.get("credential_format")
    assert clean.counts.get("aws_signature")
    for key in ("signature", "session", "access_id"):
        assert aws_signed_url[key] not in json.dumps(clean.value)
        assert aws_signed_url[key] not in json.dumps(clean.identifiers)


@pytest.mark.parametrize("field,category", [
    ("X-Amz-Signature", "aws_signature"), ("X-Amz-Security-Token", "aws_session_token"),
])
def test_aws_signing_structured_fields_are_masked(field, category):
    secret = "SyntheticSigningMaterial0123456789"
    clean = sanitize({field: secret}, identify=True)
    assert clean.value == {field: "[REDACTED]"}
    assert clean.counts[category] == 1
    assert secret not in json.dumps(clean.identifiers)


@pytest.mark.parametrize("encoded", [False, True])
def test_aws_signed_url_keeps_neighboring_credentials(aws_signed_url, encoded):
    other = "ghp_syntheticSignedUrlNeighbor123456789"
    original = aws_signed_url["url"] + "&unrelated=" + other
    if encoded:
        original = json.dumps(original.replace("X-Amz-Signature", "%58-Amz-Signature"))
    clean = sanitize(original, identify=True)
    assert clean.counts["credential_format"] == 1
    assert clean.counts["aws_signed_url"] == 1
    assert other not in json.dumps(clean.value)
    assert other not in json.dumps(clean.identifiers)


def test_aws_session_with_other_recognized_key_is_not_downgraded(aws_signed_url):
    other = "ghp_syntheticSessionLiteral123456789"
    original = aws_signed_url["url"].replace(aws_signed_url["session"], other)
    clean = sanitize(original, identify=True)
    assert not clean.counts.get("aws_signed_url")
    assert clean.counts["credential_format"] >= 2
    assert other not in json.dumps(clean.value)


def test_candidate_context_maps_across_redaction_passes(aws_signed_url):
    original = "first-label password=synthetic-local-password\n" + "safe context\n" * 40
    original += "second-label " + aws_signed_url["url"] + "\n" + "safe context\n" * 40
    original += "third-label token=ghp_syntheticContextThird123456789"
    clean = sanitize(original, identify=True)
    contexts = {item["provider"]: item["context"] for item in clean.identifiers}
    assert "first-label" in contexts["Possible secret assignment (provider unknown)"]
    signed_context = contexts["AWS SigV4 signed URL (not validated)"]
    assert "X-Amz-Credential=[REDACTED]" in signed_context
    assert "X-Amz-Date=20990930T153305Z" in signed_context
    assert "third-label" in contexts["GitHub personal access token"]
    assert all(len(context) <= 240 for context in contexts.values())
    for secret in ("synthetic-local-password", "ghp_syntheticContextThird123456789",
                   aws_signed_url["signature"], aws_signed_url["session"]):
        assert secret not in json.dumps(clean.identifiers)


def test_candidate_context_tracks_its_own_redaction():
    original = "first-secret password=synthetic-first\n" + "safe context\n" * 40
    original += "second-secret token=synthetic-second"
    clean = sanitize(original, identify=True)
    assert len(clean.identifiers) == 2
    assert "first-secret" in clean.identifiers[0]["context"]
    assert "second-secret" in clean.identifiers[1]["context"]
    assert clean.identifiers[0]["context"] != clean.identifiers[1]["context"]
    assert "synthetic-first" not in json.dumps(clean.identifiers)
    assert "synthetic-second" not in json.dumps(clean.identifiers)


@pytest.mark.parametrize("value", [
    "AbCd0123" * 10 + "ABCD==",
    "https://fixture.blob.core.windows.net/c?sv=2023-11-03&sp=r",
    "SharedAccessKeyName=fixture;AccountName=fixture",
    "AccountKey=[REDACTED]", "AccountKey=''", "api-key=\"\"",
    {"api_key": ""}, {"api_key": "   "}, {"api_key": "[REDACTED]"}, {"token_count": 12},
])
def test_contextual_secret_boundaries_do_not_claim_detection(value):
    from sitrails.threats import detect_context_secrets

    clean = sanitize(value, identify=True)
    assert not clean.identifiers
    event = Event(
        trail_id=uuid4(), source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"), kind="user.message", subject="Boundary",
    )
    assert not detect_context_secrets(event, clean.counts)


def test_structured_secret_identifier_context_is_bounded():
    clean = sanitize({"fixture" * 100 + "_password": "synthetic-long-field-secret"}, identify=True)
    assert len(clean.identifiers) == 1
    assert len(clean.identifiers[0]["context"]) <= 240
    assert "synthetic-long-field-secret" not in json.dumps(clean.identifiers)


async def test_local_redaction_setting_is_explicit_persistent_and_backward_compatible(client):
    http, app = client
    current = (await http.get("/api/settings")).json()["preferences"]
    assert current["redaction_enabled"] is True
    updated = {**current, "redaction_enabled": False}
    response = await http.put("/api/settings", json=updated)
    assert response.status_code == 200
    assert app.state.store.redaction_enabled is False
    assert (await http.get("/api/status")).json()["redaction_enabled"] is False
    secret = "ghp_syntheticRawApiCredential123456789"
    event = Event(trail_id=uuid4(), source=Source(type="fixture", name="Fixture", instance="local"),
                  actor=Actor(type="human", name="Fixture"), kind="user.message",
                  subject="Local retention check")
    app.state.store.append(event, {"password": secret})
    descriptor = (await http.get(f"/api/events/{event.event_id}/payload")).json()
    assert descriptor["redaction_enabled"] is False
    payload = await http.get(f"/api/objects/{descriptor['payload_ref']}")
    assert payload.status_code == 200 and secret in payload.text
    assert payload.headers["cache-control"] == "no-store"
    legacy = {key: value for key, value in updated.items() if key != "redaction_enabled"}
    assert (await http.put("/api/settings", json=legacy)).status_code == 200
    assert app.state.store.redaction_enabled is False
    assert (await http.put("/api/settings", json={**updated, "redaction_enabled": "false"}
                          )).status_code == 422
    assert app.state.store.redaction_enabled is False
    assert (await http.put("/api/settings", json={**updated, "s3_redaction_enabled": False}
                          )).status_code == 422
    response = await http.put("/api/settings", json=current)
    assert response.status_code == 200
    assert app.state.store.redaction_enabled is True
    assert secret in (await http.get(f"/api/objects/{descriptor['payload_ref']}")).text


@pytest.mark.parametrize("field", [
    "AZURE_KEY", "VITE_AZURE_MAPS_KEY", "REACT_APP_AZURE_SPEECH_KEY", "AZURE_STORAGE_KEY",
])
def test_review_azure_assignment_and_field_parity(field):
    secret = "SyntheticAzureReviewCredential0123456789"
    for payload in (f"{field}={secret}", {field: secret}):
        clean = sanitize(payload, identify=True)
        assert secret not in json.dumps(clean.value)
        assert clean.counts["azure_api_key"] == 1
        assert len(clean.identifiers) == 1


@pytest.mark.parametrize("field", [
    "AZURE_KEY_VAULT_NAME", "AZURE_KEY_VAULT_ENDPOINT", "SharedAccessKeyName",
    "account_key_name", "azure_storage_key_name",
])
def test_review_azure_metadata_is_not_a_key(field):
    value = "https://fixture.invalid" if "ENDPOINT" in field else "fixture-name"
    payload = {field: value}
    clean = sanitize(payload, identify=True)
    assert clean.value == payload
    assert not clean.counts
    assert not clean.identifiers


@pytest.mark.parametrize("wrap", [
    lambda value: value,
    lambda value: {"nested": value},
    lambda value: [value],
    lambda value: json.dumps({"nested": value}),
])
def test_review_sensitive_field_masks_all_identifier_context(wrap):
    prefix = "OpaqueSensitivePrefix012345"
    secret = "SyntheticSignature0123456789"
    clean = sanitize({"password": wrap(prefix + "?sig=" + secret)}, identify=True)
    assert clean.value == {"password": "[REDACTED]"}
    assert clean.identifiers
    assert prefix not in json.dumps(clean.identifiers)
    assert secret not in json.dumps(clean.identifiers)
    assert all(item["context"] == "password: [REDACTED]" for item in clean.identifiers)


@pytest.mark.parametrize("suffix", ["#download", ")", ").", "&sv=2023-11-03"])
def test_review_sas_signature_boundaries_and_reveal(suffix):
    import hashlib

    secret = "SyntheticSignature0123456789%3D"
    values = []
    original = "https://fixture.blob.core.windows.net/c?sig=" + secret + suffix
    clean = sanitize(original, identify=True, on_secret=lambda key, value: values.append(value))
    assert clean.value == original.replace(secret, "[REDACTED]")
    assert values == [secret]
    assert clean.identifiers[0]["fingerprint"] == hashlib.sha256(secret.encode()).hexdigest()


@pytest.mark.parametrize("original", [
    'api-key="   "', "password='\t '", "token=[REDACTED])", "token=[REDACTED].",
    "AccountKey=[REDACTED]),", "AZURE_KEY=[REDACTED]`",
    'Authorization: ")', "Authorization: ')",
    'Authorization: [REDACTED]")', "Authorization: [REDACTED]')",
    'expect("Authorization: ")', 'expect("Authorization: [REDACTED]")',
])
def test_review_assignment_placeholders_preserve_punctuation(original):
    clean = sanitize(original, identify=True)
    assert clean.value == original
    assert not clean.counts
    assert not clean.identifiers


@pytest.mark.parametrize("original", [
    r'token=[REDACTED]\"', r'token=[REDACTED]\\\"',
    r"token=[REDACTED]\'", r'api-key: [REDACTED]\"}',
    r'password=\"[REDACTED]\"',
    "token=ghp_...[REDACTED]...6789",
    r'token=ghp_...[REDACTED]...6789\"',
])
def test_masked_diagnostic_values_do_not_create_secret_candidates(original):
    clean = sanitize(original, identify=True)
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers


@pytest.mark.parametrize("value", [
    "[REDACTED]synthetic-secret", "synthetic-secret[REDACTED]",
    "ghp_...[REDACTED]...6789synthetic-secret", r'[REDACTED]\"synthetic-secret',
    "[REDACTED]')=='route/path'",
])
def test_mask_marker_does_not_exempt_other_credential_text(value):
    clean = sanitize(f"token={value}", identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


@pytest.mark.parametrize("text", [
    "token=[REDACTED]\nnext_line()",
    "assert normalize('https://example.invalid/?token=[REDACTED]')=='route/path'\n",
    "token=[REDACTED]\n]",
])
@pytest.mark.parametrize("layers", [1, 2])
def test_json_quoted_masked_diagnostics_do_not_alert(text, layers):
    original = text
    for _ in range(layers):
        original = json.dumps(original)
    clean = sanitize(original, identify=True)
    assert clean.value == original
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers


@pytest.mark.parametrize("layers", [1, 2])
def test_json_quoted_diagnostics_preserve_neighboring_credentials(layers):
    secret = "ghp_syntheticQuotedDiagnostic123456789"
    original = f"token=[REDACTED]\npassword={secret}"
    for _ in range(layers):
        original = json.dumps(original)
    clean = sanitize(original, identify=True)
    assert secret not in str(clean.value)
    assert clean.counts["credential_format"] == 1
    assert clean.identifiers


@pytest.mark.parametrize("text", [
    '"token=synthetic-secret', '"token=synthetic-secret" trailing',
    r'"token=synthetic\qsecret"',
])
def test_invalid_json_diagnostics_remain_alertable(text):
    clean = sanitize(text, identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


def test_json_escaped_assignment_name_still_alerts():
    original = r'"\u0070assword=synthetic-secret"'
    clean = sanitize(original, identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers
    assert "synthetic-secret" not in str(clean.value)


@pytest.mark.parametrize("original,secret", [
    ('password=")"', ")"), ("password=')'", ")"), ("password=)))", ")))"),
    ('password="synthetic-unclosed', '"synthetic-unclosed'),
    ("password='synthetic-unclosed", "'synthetic-unclosed"),
    ("password=synthetic'quote", "synthetic'quote"),
    ('password=synthetic"quote', 'synthetic"quote'),
    ("password=synthetic\\", "synthetic\\"),
    (r'password=\"' + r'\\' * 256 + 'synthetic-unclosed',
     r'\"' + r'\\' * 256 + 'synthetic-unclosed'),
    ('Authorization: Bearer syntheticSessionBrowser123456789',
     'Bearer syntheticSessionBrowser123456789'),
])
def test_assignment_fragment_fix_preserves_populated_secrets(original, secret):
    originals = []
    clean = sanitize(original, identify=True, on_secret=lambda key, value: originals.append(value))
    prefix = "Authorization: " if original.startswith("Authorization:") else "password="
    assert clean.value == prefix + "[REDACTED]"
    assert originals == [secret]
    assert clean.identifiers and clean.identifiers[0]["mask"] == "[REDACTED]"
    assert (clean.counts.get("verified_secret_assignment", 0)
            + clean.counts.get("verified_authorization", 0)) == 1


@pytest.mark.parametrize("original", [
    '''quiet=['Authorization: ")','Authorization: [REDACTED]")']''',
    '''quiet=["Authorization: ')","Authorization: [REDACTED]')"]''',
    '''expect("Authorization: "); expect("Authorization: [REDACTED]")''',
])
def test_assignment_code_lists_do_not_cross_quoted_boundaries(original):
    originals = []
    clean = sanitize(original, identify=True, on_secret=lambda key, value: originals.append(value))
    assert clean.value == original
    assert not clean.counts and not clean.identifiers and not originals


def test_regex_authorization_alternative_is_masked_without_a_finding():
    text = r'r"(?i)^.*(?:password|access.token|client.secret|authorization:|bearer ).*$"'
    clean = sanitize(text, identify=True)
    assert clean.counts["secret_assignment"]
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers
    assert "[REDACTED]" in str(clean.value)


def test_repeated_regex_authorization_alternatives_preserve_neighbor():
    text = r'r"(?i)^.*(?:password|authorization:|bearer ).*$"'
    secret = "ghp_syntheticRegexNeighbor123456789"
    clean = sanitize(text + " " + text + " " + secret, identify=True)
    assert clean.counts["secret_assignment"] == 2
    assert not clean.counts.get("verified_secret_assignment")
    assert clean.counts["credential_format"] == 1
    assert len(clean.identifiers) == 1
    assert secret not in json.dumps(clean.value)


@pytest.mark.parametrize("text", [
    "mutation Example($id: ID!, $access_token: String!, $enabled: Boolean!) Result!",
    "query Example($access_token: String, $values: [String!]!) { viewer { id } }",
    "mutation Example($id: ID!, $access_token: String!) Result!",
])
def test_graphql_variable_type_is_masked_without_secret_finding(text):
    clean = sanitize(text, identify=True)
    assert clean.counts["secret_assignment"]
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers
    assert "[REDACTED]" in str(clean.value)


@pytest.mark.parametrize("text", [
    "access_token: String!",
    "mutation Example($access_token: String!suffix) Result!",
    "mutation Example($access_token: String! = \"synthetic-password\") Result!",
    "mutation Example($access_token: String!",
    'mutation Example($access_token: "String!") Result!',
    'mutation Example($access_token: String!) + "synthetic-password"',
    'mutation Example($access_token: String!) = "synthetic-password"',
    'mutation Example($access_token: String!) "synthetic-password"',
    'mutation Example($access_token: String!), "synthetic-password"',
    'mutation Example($access_token: String!, $enabled: Boolean!) + "synthetic-password"',
    'mutation Example($access_token: String!, $enabled: Boolean!) = "synthetic-password"',
    'mutation Example($access_token: String!, $enabled: Boolean!) "synthetic-password"',
    'mutation Example($access_token: String!, $enabled: Boolean!), "synthetic-password"',
    'mutation Example($access_token: String!, $enabled: Boolean!)'
    + " " * 4097 + '+ "synthetic-password"',
    'mutation Example($access_token: String!, $enabled: Boolean!) Result!'
    + " " * 4097 + '+ "synthetic-password"',
    'mutation Example($access_token: String!, $enabled: Boolean!)\n'
    '    + "synthetic-password"',
    'mutation Example($access_token: String!, $enabled: Boolean!)\n'
    '    or "synthetic-password"',
    'mutation Example($access_token: String!, $enabled: Boolean!)\n'
    '    "synthetic-password"',
])
def test_graphql_type_ambiguity_remains_alertable(text):
    clean = sanitize(text, identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


def test_graphql_default_with_recognized_credential_stays_alertable():
    secret = "ghp_syntheticGraphqlDefaultCredential123456789"
    text = f'mutation Example($access_token: String! = "{secret}") Result!'
    clean = sanitize(text, identify=True)
    assert clean.counts["credential_format"] == 1
    assert clean.identifiers
    assert secret not in json.dumps(clean.value)


def test_complete_three_star_marker_is_masked_without_a_finding():
    clean = sanitize("access_token: ***", identify=True)
    assert clean.counts["secret_assignment"] == 1
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers
    assert clean.value == "access_token: [REDACTED]"


@pytest.mark.parametrize("value", [
    "***literal", "*** + 'synthetic-password'", "***, 'synthetic-password'",
    "'***'", '"***"', "***#synthetic-password",
])
def test_three_star_marker_continuations_remain_alertable(value):
    clean = sanitize("access_token: " + value, identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


@pytest.mark.parametrize("text", [
    'authorization:|bearer', '"authorization:|bearer"',
    'r"(?:password|authorization:|bearer',
    'r"(?:password|authorization:|bearer-synthetic-secret )"',
    'r"(?:password|authorization:|bearer )" password=synthetic-neighbor',
])
def test_regex_alternative_ambiguity_and_neighbor_remain_alertable(text):
    clean = sanitize(text, identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


@pytest.mark.parametrize("original,expected,originals", [
    ("cases=[('token: documentation',1),('password=synthetic-neighbor',1)]",
     "cases=[('token: [REDACTED]',1),('password=[REDACTED]',1)]",
     ["documentation", "synthetic-neighbor"]),
    ('values=["token: documentation", "password=synthetic-neighbor"]',
     'values=["token: [REDACTED]", "password=[REDACTED]"]',
     ["documentation", "synthetic-neighbor"]),
    ('`token: documentation` `password=synthetic-neighbor`',
     '`token: [REDACTED]` `password=[REDACTED]`',
     ["documentation", "synthetic-neighbor"]),
    (r'password="synthetic\"quoted value" token=d',
     'password=[REDACTED] token=[REDACTED]', [r'synthetic\"quoted value', "d"]),
    (r'values=["password=\"synthetic spaced value\"", "token=d"]',
     'values=["password=[REDACTED]", "token=[REDACTED]"]',
     ["synthetic spaced value", "d"]),
    (r'values=["password=\"synthetic\\\"quoted value\"", "token=d"]',
     'values=["password=[REDACTED]", "token=[REDACTED]"]',
     [r'synthetic\\\"quoted value', "d"]),
])
def test_assignment_code_values_preserve_delimiters(original, expected, originals):
    captured = []
    clean = sanitize(original, identify=True, on_secret=lambda key, value: captured.append(value))
    assert clean.value == expected
    assert captured == originals
    assert all(item["provider"] == "Possible secret assignment (provider unknown)"
               for item in clean.identifiers)


def test_review_format_assignment_has_one_identifier():
    secret = "ghp_syntheticReviewCredential0123456789"
    clean = sanitize(f"token={secret})", identify=True)
    assert clean.value == "token=[REDACTED])"
    assert len(clean.identifiers) == 1


@pytest.mark.parametrize("text", [
    "$ GITHUB_TOKEN= git status",
    "host:~ user$ GITHUB_TOKEN= git -C . status",
    "$ SERVICE_PASSWORD= python --version",
    "Output:\n$ GITHUB_TOKEN=\tgit status\nFinished.",
    json.dumps("$ GITHUB_TOKEN= git status"),
])
def test_shell_prompt_empty_assignment_masks_without_credential_evidence(text):
    clean = sanitize({"response": text}, identify=True)
    assert "[REDACTED]" in clean.value["response"]
    assert clean.counts["secret_assignment"] == 1
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers


@pytest.mark.parametrize("text", [
    "$ GITHUB_TOKEN=git status",
    '$ GITHUB_TOKEN="git" status',
    '$ GITHUB_TOKEN= "git" status',
    "$ GITHUB_TOKEN= git",
    "$ GITHUB_TOKEN= git status\\",
    "$ GITHUB_TOKEN= git 'unterminated",
    "$ GITHUB_TOKEN= git$(synthetic) status",
    "$ GITHUB_TOKEN= git status; echo done",
    "A price $ GITHUB_TOKEN= git status",
    "example: $ GITHUB_TOKEN= git status",
    "$ GITHUB_TOKEN = git status",
    r"$ GITHUB_TOKEN= git status\ncontinuation",
    "$ GITHUB_TOKEN= git " + "x" * 4097,
    "x" * 513 + "$ GITHUB_TOKEN= git status",
])
def test_ambiguous_shell_prompt_assignments_remain_candidates(text):
    clean = sanitize({"response": text}, identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


def test_shell_prompt_empty_assignment_preserves_neighbor_and_repetition():
    text = (
        "$ GITHUB_TOKEN= git status\n"
        "$ GITHUB_TOKEN= git status\n"
        "GITHUB_TOKEN=git\n"
        "password=synthetic-neighbor-secret"
    )
    clean = sanitize({"response": text}, identify=True, include_originals=True)
    assert clean.counts["secret_assignment"] == 4
    assert clean.counts["verified_secret_assignment"] == 2
    assert {item["secret_value"] for item in clean.identifiers} == {
        "git", "synthetic-neighbor-secret",
    }


def test_shell_prompt_with_recognized_credential_argument_remains_detectable():
    credential = "ghp_syntheticShellArgument123456789"
    clean = sanitize({"response": "$ GITHUB_TOKEN= git show " + credential}, identify=True)
    assert clean.counts["credential_format"] == 1
    assert not clean.counts.get("verified_secret_assignment")
    assert len(clean.identifiers) == 1
    assert credential not in json.dumps(clean.value)


def test_shell_prompt_preserves_embedded_assignment():
    secret = "synthetic-argument-password"
    clean = sanitize({"response": "$ GITHUB_TOKEN= git show password=" + secret}, identify=True)
    assert clean.counts["secret_assignment"] == 2
    assert clean.counts["verified_secret_assignment"] == 1
    assert len(clean.identifiers) == 1
    assert secret not in json.dumps(clean.value)


@pytest.mark.parametrize("expression", [
    "client.get_token()", "load_token(config)", "build_token(config=current.config)",
    "settings.password", 'os.environ["SERVICE_PASSWORD"]',
    'os.getenv("SERVICE_PASSWORD")', 'os.environ.get("SERVICE_PASSWORD")',
    "credentials[password_field]", "load_token(build_config(settings))",
])
def test_assignment_expressions_are_masked_without_credential_evidence(expression):
    clean = sanitize(f"password={expression}", identify=True)
    assert clean.value == "password=[REDACTED]"
    assert clean.counts["secret_assignment"] == 1
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers


@pytest.mark.parametrize("expression", [
    "_access_token(force_refresh=True)",
    "_access_token(force_refresh=False)",
    "client.get_token(config, force_refresh=True)",
])
def test_assignment_reference_calls_with_boolean_options_do_not_alert(expression):
    clean = sanitize(f"password={expression}", identify=True)
    assert clean.counts["secret_assignment"] == 1
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers


def test_boolean_option_call_preserves_neighboring_secret():
    clean = sanitize(
        'password=_access_token(force_refresh=True)\n'
        'password="synthetic-neighbor-secret"',
        identify=True, include_originals=True,
    )
    assert clean.counts["verified_secret_assignment"] == 1
    assert {item["secret_value"] for item in clean.identifiers} == {
        "synthetic-neighbor-secret",
    }


def test_boolean_option_call_preserves_recognized_credential():
    credential = "ghp_syntheticBooleanOptionCredential123456789"
    clean = sanitize(
        f'password=_access_token("{credential}", force_refresh=True)',
        identify=True,
    )
    assert clean.counts["credential_format"] == 1
    assert clean.identifiers
    assert credential not in str(clean.value)


@pytest.mark.parametrize("value", [
    "_access_token(force_refresh=True",
    '_access_token(force_refresh=True, password="synthetic-literal")',
    '_access_token(force_refresh=True) + "synthetic-literal"',
    '_access_token(force_refresh=True), "synthetic-literal"',
    "_access_token(force_refresh=1)",
    "_access_token(True)",
    'os.getenv("SERVICE_PASSWORD", fallback=True)',
])
def test_boolean_option_calls_with_literals_or_incomplete_syntax_alert(value):
    clean = sanitize(f"password={value}", identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


@pytest.mark.parametrize("expression", [
    "(left == right)", "(enabled is True)", "(category == 'credential_field')",
    "(category == 'credential_field' and enabled is True)",
    "self._remember_secret if retain_secrets else None",
    "get_value() if enabled else config.password",
])
def test_boolean_and_conditional_reference_assignments_do_not_alert(expression):
    clean = sanitize(f"password={expression}", identify=True)
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers


@pytest.mark.parametrize("expression", [
    "(enabled and 'synthetic-fallback')", "(lookup() or 'synthetic-fallback')",
    "get_value() if enabled else 'synthetic-fallback'", "(left == right",
])
def test_boolean_or_conditional_literal_values_still_alert(expression):
    clean = sanitize(f"password={expression}", identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


def test_boolean_comparison_keeps_recognized_credential_evidence():
    secret = "ghp_syntheticComparisonCredential123456789"
    clean = sanitize(f"password=(value == '{secret}')", identify=True)
    assert clean.counts["credential_format"] == 1
    assert clean.identifiers
    assert secret not in json.dumps(clean.value)


@pytest.mark.parametrize("value", [
    '"client.get_token()"', 'load_token("synthetic-literal-password")',
    'load_token(password="synthetic-literal-password")', "load_token(", "d",
    '"settings.password"', '"load_token(config)"',
    'load_token(value=1234)', 'load_token(**options)',
    'load_token(' + "config" + ".value" * 80 + ')',
    'load_token(' + "x" * 4096 + ')',
])
def test_ambiguous_or_literal_assignment_expressions_remain_candidates(value):
    clean = sanitize(f"password={value}", identify=True)
    assert clean.value == "password=[REDACTED]"
    assert clean.counts["verified_secret_assignment"] == 1
    assert clean.identifiers


@pytest.mark.parametrize("value", [
    'client.get_token() + "synthetic-literal-password"',
    'client.get_token() if enabled else "synthetic-literal-password"',
    'client.get_token() or "synthetic-literal-password"',
    'client.get_token() ["synthetic-literal-password"]',
    'client.get_token(), "synthetic-literal-password"',
    'settings.password,"synthetic-literal-password"',
    'os.getenv("SERVICE_PASSWORD", "synthetic-literal-password")',
    'os.getenv("SERVICE_PASSWORD",default="synthetic-literal-password")',
    'os.environ.get("SERVICE_PASSWORD","synthetic-literal-password")',
    r'\"client.get_token()\"',
])
def test_assignment_expression_prefix_does_not_exempt_literals(value):
    clean = sanitize(f"password={value}", identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


def test_assignment_expression_preserves_recognized_credentials():
    credential = "ghp_syntheticExpressionCredential123456789"
    clean = sanitize(f'password=os.getenv("{credential}")', identify=True)
    assert credential not in str(clean.value)
    assert clean.counts["credential_format"] == 1
    assert any("GitHub" in identifier["provider"] for identifier in clean.identifiers)


@pytest.mark.parametrize("text", [
    "password=Synthetic.Pass#2024!",
    "token=client.get_token()#synthetic-literal",
    'password=client.get_token() "synthetic-literal-password"',
    'connect(password=client.get_token()\n    or "synthetic-fallback")',
    'password="abcd********" + "synthetic-cleartext"',
    'password="abcd********" "synthetic-cleartext"',
    'password="abcd********", "synthetic-cleartext"',
    'connect(password="abcd********"\n    "synthetic-cleartext")',
    'connect(password="abcd********"\n    or "synthetic-cleartext")',
    'connect(password=client.get_token()\n    "synthetic-cleartext")',
    'password=(client.get_token()\n    or "synthetic-fallback")',
    'password=load_token(config, "synthetic-literal-password")',
    'connect(password=load_token(config, "synthetic-literal-password"))',
    'password=client.get_token()\\\n or "synthetic-fallback"',
])
def test_review_complete_assignment_values_remain_alertable(text):
    clean = sanitize(text, identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


@pytest.mark.parametrize("text", [
    "password=load_token(config, current.config)",
    "connect(password=settings.password)",
    "connect(password=load_token(config, current.config))",
    "password=load_token(config,\n    current.config)",
    "password=client.get_token() # ordinary comment",
    '`password=load_token(config, current.config)`',
    'text = "password=settings.password"',
])
def test_review_balanced_assignment_expressions_do_not_alert(text):
    clean = sanitize(text, identify=True)
    assert "[REDACTED]" in str(clean.value)
    assert not clean.counts.get("verified_secret_assignment")
    assert not clean.identifiers


def test_review_assignment_parser_memory_error_remains_alertable(monkeypatch):
    def exhausted_parser(*args, **kwargs):
        raise MemoryError("Synthetic parser exhaustion")

    with monkeypatch.context() as scoped:
        scoped.setattr("sitrails.redaction.ast.parse", exhausted_parser)
        clean = sanitize("password=client.get_token()", identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


def test_review_assignment_parser_resource_limit_remains_alertable():
    value = "(" * 120 + "~" * 3000 + "config.password" + ")" * 120
    clean = sanitize(f"password={value}", identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


def test_review_complete_assignment_context_limit_remains_alertable():
    clean = sanitize("prefix " * 600 + "password=client.get_token()", identify=True)
    assert clean.counts.get("verified_secret_assignment")
    assert clean.identifiers


def test_live_redaction_can_preserve_engine_reported_reasoning():
    clean = sanitize(
        {
            "reasoning_content": "Engine-returned reasoning",
            "password": "synthetic-live-secret",
            "content": "Visible answer",
        },
        omit_reasoning=False,
    )
    assert clean.value == {
        "reasoning_content": "Engine-returned reasoning",
        "password": "[REDACTED]",
        "content": "Visible answer",
    }


PROVIDER_CREDENTIALS = [
    ("ASIA" + "A1B2" * 4, "AWS temporary access key ID"),
    ("glpat-" + "aB3_" * 4 + "cD5-", "GitLab personal access token"),
    ("sk_live_" + "aB3d" * 6, "Stripe secret key"),
    ("sk_test_" + "aB3d" * 6, "Stripe secret key"),
    ("rk_live_" + "aB3d" * 6, "Stripe restricted key"),
    ("rk_test_" + "aB3d" * 6, "Stripe restricted key"),
    ("npm_" + "aB3d" * 9, "npm access token"),
]


@pytest.mark.parametrize(("credential", "provider"), PROVIDER_CREDENTIALS)
def test_provider_credential_redaction_and_provenance(credential, provider):
    clean = sanitize(f"use '{credential}' now", identify=True)
    assert clean.value == "use '[REDACTED]' now"
    assert clean.counts == {"credential_format": 1}
    assert clean.identifiers == [{
        "provider": provider,
        "mask": credential[:4] + "...[REDACTED]..." + credential[-4:],
        "fingerprint": hashlib.sha256(credential.encode()).hexdigest(),
        "location": "$",
        "ignore_coverage": "[[]]",
        "context": "use '[REDACTED]' now",
    }]
    assert sanitize(credential).identifiers == []


@pytest.mark.parametrize(("credential", "provider"), PROVIDER_CREDENTIALS)
def test_provider_credential_near_misses_are_preserved(credential, provider):
    for candidate in (
        credential[:-1], credential + "A", credential.swapcase(),
        "a" + credential, credential + "_", "-" + credential, credential + "-",
        credential[:-5] + "." + credential[-4:],
    ):
        clean = sanitize(candidate, identify=True)
        assert clean.value == candidate
        assert clean.counts == {}
        assert clean.identifiers == []


@pytest.mark.parametrize("credential", [
    "AKIA" + "A1B2" * 4,
    "sk-placeholder123456789",
    "ghp_placeholder123456789",
    "github_pat_placeholder123456789",
    "xoxb-placeholder123456789",
    "AIza" + "aB3d" * 8,
])
def test_existing_credential_formats_still_redact_placeholders(credential):
    clean = sanitize(credential, identify=True)
    assert clean.value == "[REDACTED]"
    assert clean.counts == {"credential_format": 1}
    assert len(clean.identifiers) == 1


def test_provider_credential_identifier_limit_and_reasoning_omission():
    credentials = ["npm_" + f"{number:036d}" for number in range(20)]
    clean = sanitize({
        "content": " ".join(credentials),
        "reasoning_content": credentials[0],
        "other": f"<think>{credentials[1]}</think>",
    }, identify=True)
    assert clean.counts == {"credential_format": 20, "reasoning_omitted": 2}
    assert len(clean.identifiers) == 16
    assert clean.value == {"content": " ".join(["[REDACTED]"] * 20), "other": "[REDACTED]"}
    repeated = sanitize(" ".join([credentials[0]] * 3), identify=True)
    assert repeated.counts == {"credential_format": 3}
    assert len(repeated.identifiers) == 1


@pytest.mark.parametrize(("credential", "provider"), PROVIDER_CREDENTIALS)
def test_provider_credentials_are_not_persisted(settings, credential, provider):
    store = Store(settings.home)
    saved = store.append(event(
        subject=credential, attributes={"note": credential},
        actor=Actor(type="agent", name=credential),
    ).model_copy(update={"kind": "user.message"}), {
        "content": credential,
        "arguments": json.dumps({"content": credential}),
        "reasoning_content": credential,
    })
    assert saved.redactions == {"credential_format": 5, "reasoning_omitted": 1}
    identifiers = saved.attributes["context_identifiers"]
    assert UUID(identifiers[0]["reveal_id"])
    assert [
        {key: value for key, value in item.items() if key != "reveal_id"}
        for item in identifiers
    ] == sanitize(
        {"content": credential}, identify=True,
    ).identifiers
    reopened = Store(settings.home)
    assert credential not in json.dumps(reopened.export(saved.trail_id))
    assert reopened.objects.get(saved.payload_ref) == {
        "content": "[REDACTED]", "arguments": '{"content":"[REDACTED]"}',
    }
    for path in settings.home.rglob("*"):
        if path.is_file():
            assert credential.encode() not in path.read_bytes()


def test_strict_json_and_evidence():
    with pytest.raises(ValueError):
        parse_json('{"value":NaN}')
    with pytest.raises(ValidationError):
        Evidence(type="inferred")
    assert Evidence(type="inferred", confidence=0.4, rationale="Same filename").confidence == 0.4
    with pytest.raises(ValidationError):
        event(timestamp="2026-10-04T10:00:00")
    with pytest.raises(ValidationError):
        Relationship(
            source_event_id=uuid4(),
            target_event_id=uuid4(),
            evidence=Evidence(confidence=float("nan")),
            kind="references",
        )


def test_migrations_persistence_permissions_and_restart(settings):
    store = Store(settings.home)
    saved = store.append(event(), {"password": "synthetic-db-secret", "safe": "hello"})
    reopened = Store(settings.home)
    exported = reopened.export(saved.trail_id)
    assert exported["format"] == "sitrails.trail"
    assert exported["schema_version"] == 1
    assert "synthetic-db-secret" not in json.dumps(exported)
    assert saved.redactions["sensitive_field"] == 1
    if os.name != "nt":
        assert settings.home.stat().st_mode & 0o777 == 0o700
        assert store.db.stat().st_mode & 0o777 == 0o600
        assert (store.objects.path / saved.payload_ref).stat().st_mode & 0o777 == 0o600
    with store.connection() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        db.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    with pytest.raises(ValueError, match="newer"):
        Store(settings.home)


def test_relationships_cross_trails_and_rollback(settings):
    store = Store(settings.home)
    first = store.append(event(), {"safe": "origin"})
    second = event()
    edge = Relationship(
        source_event_id=second.event_id,
        target_event_id=first.event_id,
        kind="derived_from",
        evidence=Evidence(type="reported", rationale="Adapter supplied lineage"),
    )
    store.append(second, {"safe": "derived"}, [edge])
    assert store.relationships(first.trail_id)[0]["kind"] == "derived_from"
    assert store.export(second.trail_id)["relationships"][0]["target_event_id"] == str(
        first.event_id
    )
    broken = event()
    with pytest.raises(sqlite3.IntegrityError):
        store.append(
            broken,
            None,
            [
                Relationship(
                    source_event_id=broken.event_id, target_event_id=uuid4(), kind="references"
                )
            ],
        )
    assert store.trail(broken.trail_id) is None


def test_object_integrity_traversal_and_missing_payload(settings):
    store = Store(settings.home)
    saved = store.append(event(), {"safe": "evidence"})
    path = store.objects.path / saved.payload_ref
    path.write_text('{"modified":true}')
    with pytest.raises(ValueError, match="integrity"):
        store.objects.get(saved.payload_ref)
    with pytest.raises(ValueError, match="integrity"):
        store.objects.put({"safe": "evidence"})
    assert path.read_text() == '{"modified":true}'
    with pytest.raises(ValueError):
        store.objects.get("../sitrails.db")
    assert store.export(saved.trail_id)["unavailable_payloads"] == [saved.payload_ref]
    path.unlink()
    assert store.export(saved.trail_id)["events"][0]["subject"] == "Test evidence"
    if os.name != "nt":
        outside = settings.home / "outside.json"
        outside.write_text('{"safe":"elsewhere"}')
        path.symlink_to(outside)
        with pytest.raises(OSError, match="Symlinked"):
            store.objects.get(saved.payload_ref)


def test_symlinks_and_lock(settings, tmp_path):
    if os.name == "nt":
        pytest.skip("Symlink creation requires Windows privileges")
    external = tmp_path / "elsewhere"
    external.mkdir()
    settings.home.symlink_to(external, target_is_directory=True)
    with pytest.raises(OSError):
        Store(settings.home)
    settings.home.unlink()
    store = Store(settings.home)
    store.acquire()
    other = Store(settings.home)
    with pytest.raises(OSError, match="Another recorder"):
        other.acquire()
    store.release()
    other.acquire()
    other.release()


def test_object_deduplication_syncs_only_new_payloads(settings, monkeypatch):
    store = Store(settings.home)
    original_fsync = os.fsync
    syncs = []

    def fsync(descriptor):
        syncs.append(descriptor)
        original_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", fsync)
    refs = [store.objects.put({"safe": "same payload"}) for _ in range(4)]
    assert len(set(refs)) == 1
    assert len(syncs) == 1
    other = store.objects.put({"safe": "different payload"})
    assert other != refs[0]
    assert len(syncs) == 2
    assert store.objects.get(refs[0]) == {"safe": "same payload"}
    assert store.objects.get(other) == {"safe": "different payload"}
    assert not list(store.objects.path.glob(".write-*"))


def test_concurrent_object_deduplication(settings):
    store = Store(settings.home)
    with ThreadPoolExecutor(max_workers=8) as pool:
        refs = list(
            pool.map(
                lambda _: store.append(event(), {"safe": "same payload"}).payload_ref, range(24)
            )
        )
    assert len(set(refs)) == 1
    assert store.objects.get(refs[0]) == {"safe": "same payload"}
    assert not list(store.objects.path.glob(".write-*"))


def test_concurrent_trail_lifecycle_and_recovery(settings):
    store = Store(settings.home)
    adapter = OpenAIAdapter(settings.upstream)
    trail = uuid4()
    one = adapter.request(trail, {"model": "one"}, "/v1/chat/completions", "agent", None)
    two = adapter.request(trail, {"model": "two"}, "/v1/chat/completions", "agent", None)
    store.begin(one, None)
    store.begin(two, None)
    events, edges = adapter.response(one, None, {}, "error", 10)
    store.finish(events, edges, "error")
    assert store.trail(trail)["status"] == "active"
    events, edges = adapter.response(two, None, {}, "ok", 20)
    store.finish(events, edges, "ok", 5)
    assert store.trail(trail)["status"] == "error"
    assert store.trail(trail)["request_count"] == 2
    assert store.trail(trail)["tokens"] == 5
    store.begin(one.model_copy(update={"event_id": uuid4()}), None)
    store.recover()
    assert store.trail(trail)["active_count"] == 0
    assert store.events(trail)["items"][-1]["kind"] == "capture.interrupted"


def test_search_exact_and_safe(settings):
    store = Store(settings.home)
    adapter = OpenAIAdapter(settings.upstream)
    one = adapter.request(uuid4(), {"model": "model-one"}, "/v1/completions", "agent-one", None)
    store.append(one, {"content": "architecture 100% complete"})
    assert store.trails('model:model-one agent:agent-one "100%"')["total"] == 1
    assert store.trails("model:one")["total"] == 0
    assert store.trails("after:2000-01-01 before:2100-01-01")["total"] == 1
    for query in ["bad:x", "status:missing", "after:not-date", "model:", '"unclosed']:
        with pytest.raises(ValueError):
            store.trails(query)
    assert store.trails("' OR 1=1 --'")["total"] == 0


def test_stream_normalization_fragmented_tool_arguments():
    from conftest import sse

    stream = b"".join(
        [
            sse(
                {
                    "id": "a",
                    "model": "local",
                    "choices": [
                        {"index": 0, "delta": {"role": "assistant", "content": "sk-synthetic"}}
                    ],
                }
            ),
            sse(
                {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "content": "Credential123456789",
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call1",
                                        "type": "function",
                                        "function": {"name": "read_", "arguments": '{"pass'},
                                    }
                                ],
                            },
                        }
                    ]
                }
            ),
            sse(
                {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "function": {
                                            "name": "file",
                                            "arguments": 'word":"synthetic-tool-secret"}',
                                        },
                                    }
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ]
                }
            ),
            sse({"choices": [], "usage": {"total_tokens": 12}}),
            b"data: [DONE]\n\n",
        ]
    )
    result = normalize_sse(stream)
    assert not result.failed
    clean = sanitize(result.payload)
    text = json.dumps(clean.value)
    assert "sk-syntheticCredential123456789" not in text
    assert "synthetic-tool-secret" not in text
    assert '"name": "read_file"' in text
    assert normalize_sse(stream.replace(b"\n", b"\r\n")).payload == result.payload
    assert normalize_sse(stream[:-14]).omission == "incomplete"
    assert normalize_sse(b"data: nope\n\ndata: [DONE]\n\n").omission == "invalid_json"
    assert normalize_sse(b'data: {"error":{"message":"failed"}}\n\n').failed


def test_normalization_trace_context(settings):
    adapter = OpenAIAdapter(settings.upstream)
    trace = "00-" + "a" * 32 + "-" + "b" * 16 + "-01"
    request = adapter.request(uuid4(), {"model": "local"}, "/v1/completions", "test", trace)
    assert request.trace_id == "a" * 32
    assert request.parent_span_id == "b" * 16
    with pytest.raises(ValueError):
        adapter.request(
            uuid4(),
            {"model": "local"},
            "/v1/completions",
            "test",
            trace.replace("a" * 32, "0" * 32),
        )


def test_migration_failure_is_atomic(settings, monkeypatch):
    import sitrails.storage as storage

    class BrokenMigration:
        def joinpath(self, path):
            return self

        def read_text(self):
            return "CREATE TABLE partial(id INTEGER); INVALID SQL;"

    monkeypatch.setattr(storage, "files", lambda package: BrokenMigration())
    with pytest.raises(sqlite3.OperationalError):
        Store(settings.home)
    with sqlite3.connect(settings.home / "sitrails.db") as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 0
        assert db.execute("SELECT name FROM sqlite_master WHERE name='partial'").fetchone() is None


def test_envelope_metadata_is_sanitized(settings):
    store = Store(settings.home)
    saved = store.append(
        event(
            subject="password=synthetic-subject-secret",
            attributes={"api_key": "synthetic-attribute-secret"},
            actor=Actor(type="agent", name="Bearer synthetic-agent-secret"),
        )
    )
    text = json.dumps(store.export(saved.trail_id))
    for secret in (
        "synthetic-subject-secret",
        "synthetic-attribute-secret",
        "synthetic-agent-secret",
    ):
        assert secret not in text


def test_idle_backoff_schedule_resets_and_cap():
    from sitrails.app import IDLE_BACKOFF_AFTER_QUIET_CYCLES, IDLE_BACKOFF_MAX_SECONDS, IdleBackoff
    from sitrails.collector import IDLE_POLL_SECONDS

    idle = IdleBackoff()
    assert idle.sleep == IDLE_POLL_SECONDS
    schedule = [IDLE_POLL_SECONDS] * (IDLE_BACKOFF_AFTER_QUIET_CYCLES - 1)
    schedule += [
        IDLE_POLL_SECONDS * 2,
        IDLE_POLL_SECONDS * 4,
        IDLE_BACKOFF_MAX_SECONDS,
        IDLE_BACKOFF_MAX_SECONDS,
    ]
    for expected in schedule:
        assert idle.observe(False) == expected
    idle.observe(True)
    assert idle.sleep == IDLE_POLL_SECONDS
    assert idle.quiet == 0
    idle.observe(False)
    idle.reset()
    assert idle.sleep == IDLE_POLL_SECONDS
    assert idle.quiet == 0


async def test_fast_mode_runs_retention_and_threat_scan_without_collector_pipeline(
    settings, tmp_path, monkeypatch
):
    directory = tmp_path / "chatSessions"
    directory.mkdir()
    from sitrails.app import create_app

    app = create_app(replace(settings, copilot_sessions=directory, proxy_enabled=False))
    store = app.state.store
    collector = app.state.collector
    assert collector is not None
    threat_calls: list[int] = []

    def counting_threats(*args, **kwargs):
        threat_calls.append(1)
        return True

    store.scan_threats = counting_threats
    collector_scans: list[int] = []
    original_collector_scan = collector.scan

    def counting_collector_scan(*args, **kwargs):
        original_collector_scan(*args, **kwargs)
        collector_scans.append(1)

    collector.scan = counting_collector_scan
    retention_calls: list[int] = []
    original_expire = store.expire_evidence

    def counting_expire(*args, **kwargs):
        retention_calls.append(1)
        return original_expire(*args, **kwargs)

    store.expire_evidence = counting_expire
    monkeypatch.setattr("sitrails.app.IDLE_POLL_SECONDS", 0.05)
    monkeypatch.setattr("sitrails.app.HOUSEKEEPING_INTERVAL_SECONDS", 0.02)
    monkeypatch.setattr("sitrails.app.RETENTION_INTERVAL_SECONDS", 0.02)

    async with app.router.lifespan_context(app):
        deadline = asyncio.get_running_loop().time() + 5
        while len(threat_calls) < 3:
            assert asyncio.get_running_loop().time() < deadline, "Watch loop stalled"
            await asyncio.sleep(0.02)
    assert len(collector_scans) == 1
    assert len(retention_calls) >= 2


def test_app_import_does_not_eagerly_load_protobuf():
    script = (
        "import sys\n"
        "import sitrails.app\n"
        "assert 'google.protobuf' not in sys.modules, 'protobuf loaded eagerly'\n"
        "assert 'opentelemetry.proto' not in sys.modules, 'OTLP protobuf loaded eagerly'\n"
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_otel_modules_defer_protobuf_imports():
    script = (
        "import sys\n"
        "import sitrails.otel\n"
        "import sitrails.otel_metrics\n"
        "assert 'google.protobuf' not in sys.modules, 'protobuf loaded eagerly'\n"
        "assert 'opentelemetry.proto' not in sys.modules, 'OTLP protobuf loaded eagerly'\n"
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
