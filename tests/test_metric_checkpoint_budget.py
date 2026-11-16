from __future__ import annotations

import hashlib
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

import pytest

from sitrails.capture import CaptureFormatError
from sitrails.otel_metrics import MetricPoint, _import_batch
from sitrails.storage import Store, TemporaryStore


def metric(service: str, timestamp: datetime, value: int) -> MetricPoint:
    return MetricPoint(
        service=service, scope="synthetic", name="synthetic.count", unit="",
        aggregation="gauge", timestamp=timestamp, dimensions={}, value=value,
    )


def checkpoint_source(service: str) -> str:
    trail = uuid5(NAMESPACE_URL, "sitrails:copilot-otel-metrics:" + service)
    return "temporary-metric-revisions:" + hashlib.sha256(str(trail).encode()).hexdigest()


def test_global_metric_checkpoint_rotates_oldest_and_preserves_cutoff(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 3, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    anchor = datetime.now(UTC) - timedelta(seconds=10)
    try:
        for service, offset in (("a", 0), ("a", 1), ("b", 2), ("b", 3)):
            point = metric(service, anchor + timedelta(seconds=offset), offset)
            assert _import_batch(store, [point]) == 1
        with store.connection() as db:
            count = db.execute("SELECT count(*) FROM metric_checkpoint_revisions").fetchone()[0]
        assert count == 3
        checkpoint = store.source_checkpoint(checkpoint_source("a"))
        assert checkpoint is not None
        assert checkpoint["cutoff"] == anchor.isoformat(timespec="microseconds")
        with pytest.raises(CaptureFormatError, match="older than its replay checkpoint"):
            _import_batch(store, [metric("a", anchor, 0)])
        assert _import_batch(store, [metric("a", anchor + timedelta(seconds=4), 4)]) == 1
    finally:
        store.close_temporary()
    restarted = Store(settings.home)
    try:
        with pytest.raises(CaptureFormatError, match="older than its replay checkpoint"):
            _import_batch(restarted, [metric("a", anchor, 0)])
        assert _import_batch(restarted, [metric("b", anchor + timedelta(seconds=3), 3)]) == 0
        assert restarted.trails()["total"] == 0
    finally:
        restarted.close_temporary()


def test_global_rotation_preserves_complete_timestamp_ties(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 2, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    anchor = datetime.now(UTC) - timedelta(seconds=10)
    try:
        for point in (metric("a", anchor, 1), metric("a", anchor, 2),
                      metric("b", anchor + timedelta(seconds=1), 3)):
            assert _import_batch(store, [point]) == 1
        with store.connection() as db:
            assert db.execute("SELECT count(*) FROM metric_checkpoint_revisions").fetchone()[0] == 1
        with pytest.raises(CaptureFormatError, match="older than its replay checkpoint"):
            _import_batch(store, [metric("a", anchor, 1)])
        with pytest.raises(CaptureFormatError, match="older than its replay checkpoint"):
            _import_batch(store, [metric("a", anchor, 2)])
    finally:
        store.close_temporary()


def test_fresh_metrics_with_same_timestamp_do_not_hit_old_per_service_cap(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_SOURCE_REVISIONS", 2)
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 5, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    anchor = datetime.now(UTC) - timedelta(seconds=10)
    try:
        for value in (1, 2, 3):
            assert _import_batch(store, [metric("a", anchor, value)]) == 1
        assert store.metric_checkpoint_status() == {"count": 3, "limit": 5, "overflow": 0}
    finally:
        store.close_temporary()


def test_same_timestamp_overflows_safely_until_newer_metrics_arrive(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_SOURCE_REVISIONS", 2)
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 2, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    anchor = datetime.now(UTC) - timedelta(seconds=10)
    try:
        for value in (1, 2, 3):
            assert _import_batch(store, [metric("a", anchor, value)]) == 1
        assert store.metric_checkpoint_status() == {"count": 3, "limit": 2, "overflow": 1}
        assert _import_batch(store, [metric("a", anchor + timedelta(seconds=1), 4)]) == 1
        assert store.metric_checkpoint_status() == {"count": 1, "limit": 2, "overflow": 0}
        for value in (1, 2, 3):
            with pytest.raises(CaptureFormatError, match="older than its replay checkpoint"):
                _import_batch(store, [metric("a", anchor, value)])
    finally:
        store.close_temporary()


def test_per_service_rotation_catches_up_without_rejecting_fresh_points(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_SOURCE_REVISIONS", 100)
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 100)
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_ROTATIONS_PER_PASS", 2)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    anchor = datetime.now(UTC) - timedelta(seconds=20)
    try:
        for value in range(6):
            point = metric("a", anchor + timedelta(seconds=value), value)
            assert _import_batch(store, [point]) == 1
        monkeypatch.setattr("sitrails.storage.MAX_TEMP_SOURCE_REVISIONS", 2)
        assert _import_batch(store, [metric("a", anchor + timedelta(seconds=6), 6)]) == 1
        assert store.metric_checkpoint_status()["count"] == 5
        assert _import_batch(store, [metric("a", anchor + timedelta(seconds=7), 7)]) == 1
        assert store.metric_checkpoint_status()["count"] == 4
        with pytest.raises(CaptureFormatError, match="older than its replay checkpoint"):
            _import_batch(store, [metric("a", anchor, 0)])
    finally:
        store.close_temporary()


def test_global_budget_temporarily_overflows_for_in_flight_batches(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 1, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    anchor = datetime.now(UTC) - timedelta(seconds=10)
    try:
        assert _import_batch(store, [
            metric("a", anchor, 1), metric("b", anchor + timedelta(seconds=1), 2),
        ]) == 2
        status = store.metric_checkpoint_status()
        assert status == {"count": 2, "limit": 1, "overflow": 1}
        assert _import_batch(store, [metric("c", anchor + timedelta(seconds=2), 3)]) == 1
        assert store.metric_checkpoint_status() == {"count": 1, "limit": 1, "overflow": 0}
    finally:
        store.close_temporary()


def test_global_budget_keeps_legacy_fingerprints_when_over_limit(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 2, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    source = checkpoint_source("a")
    legacy_source = source.replace("temporary-metric-revisions:", "temporary-source-revisions:")
    with store.connection() as db:
        store._checkpoint(db, (
            legacy_source, {"event_ids": [f"{value:064x}" for value in range(3)],
                            "relationship_ids": []},
        ))
    anchor = datetime.now(UTC) - timedelta(seconds=10)
    try:
        assert _import_batch(store, [metric("a", anchor, 1)]) == 1
        assert store.metric_checkpoint_status() == {"count": 4, "limit": 2, "overflow": 2}
        assert _import_batch(store, [metric("b", anchor + timedelta(seconds=1), 2)]) == 1
        with store.connection() as db:
            legacy = db.execute(
                "SELECT count(*) FROM metric_checkpoint_revisions WHERE timestamp IS NULL"
            ).fetchone()[0]
        assert legacy == 3
        assert store.metric_checkpoint_status() == {"count": 4, "limit": 2, "overflow": 2}
    finally:
        store.close_temporary()


def test_global_rotation_preserves_legacy_reindex_overlap(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 2, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    anchor = datetime.now(UTC) - timedelta(seconds=10)
    original = Store.import_session

    def legacy_import(self, batch, **kwargs):
        kwargs.pop("temporary_metric_stream", None)
        kwargs.pop("temporary_metric_protect_after", None)
        return original(self, batch, **kwargs)

    try:
        assert _import_batch(store, [metric("a", anchor, 1)]) == 1
        with monkeypatch.context() as patch:
            patch.setattr(Store, "import_session", legacy_import)
            _import_batch(store, [metric("a", anchor, 1)])
        assert _import_batch(store, [metric("b", anchor + timedelta(seconds=1), 2)]) == 1
        assert _import_batch(store, [metric("a", anchor + timedelta(seconds=2), 3)]) == 1
        with store.connection() as db:
            assert db.execute(
                "SELECT count(*) FROM metric_checkpoint_revisions WHERE timestamp IS NULL"
            ).fetchone()[0] == 1
        assert store.metric_checkpoint_status() == {"count": 2, "limit": 2, "overflow": 0}
        assert _import_batch(store, [metric("a", anchor, 1)]) == 0
        with pytest.raises(CaptureFormatError, match="older than its replay checkpoint"):
            _import_batch(store, [metric("b", anchor + timedelta(seconds=1), 2)])
    finally:
        store.close_temporary()


def test_global_rotation_rolls_back_with_failed_checkpoint(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 1, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    anchor = datetime.now(UTC) - timedelta(seconds=10)
    try:
        assert _import_batch(store, [metric("a", anchor, 1)]) == 1
        before = store.source_checkpoint(checkpoint_source("a"))

        def fail(db, checkpoint):
            raise sqlite3.OperationalError("synthetic checkpoint failure")

        with monkeypatch.context() as patch:
            patch.setattr(TemporaryStore, "_write_durable_checkpoint", staticmethod(fail))
            with pytest.raises(sqlite3.OperationalError):
                _import_batch(store, [metric("b", anchor + timedelta(seconds=1), 2)])
        assert store.source_checkpoint(checkpoint_source("a")) == before
        assert store.metric_checkpoint_status() == {"count": 1, "limit": 1, "overflow": 0}
        assert _import_batch(store, [metric("b", anchor + timedelta(seconds=1), 2)]) == 1
    finally:
        store.close_temporary()


def test_global_budget_initializes_existing_checkpoint_count(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 5, raising=False)
    store = Store(settings.home)
    with store.connection() as db:
        db.execute("DROP TRIGGER IF EXISTS metric_checkpoint_count_insert")
        db.execute("DROP TRIGGER IF EXISTS metric_checkpoint_count_delete")
        db.execute("DROP TABLE IF EXISTS metric_checkpoint_usage")
        db.executemany(
            "INSERT INTO metric_checkpoint_revisions(source,revision,timestamp) VALUES (?,?,NULL)",
            (("synthetic", f"{value:064x}") for value in range(3)),
        )
    reopened = Store(settings.home)
    assert reopened.metric_checkpoint_status() == {"count": 3, "limit": 5, "overflow": 0}


def test_global_budget_counter_with_concurrent_receipts(settings, monkeypatch):
    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 100, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    anchor = datetime.now(UTC) - timedelta(seconds=10)
    try:
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(
                lambda index: _import_batch(store, [
                    metric(f"service-{index % 4}", anchor + timedelta(microseconds=index), index),
                ]),
                range(40),
            ))
        assert results == [1] * 40
        assert store.metric_checkpoint_status() == {"count": 40, "limit": 100, "overflow": 0}
    finally:
        store.close_temporary()


def test_metric_retention_has_a_targeted_expiry_index(settings):
    store = Store(settings.home)
    with store.connection() as db:
        db.execute("CREATE TEMP TABLE expired_trails(trail_id TEXT)")
        plan = db.execute(
            "EXPLAIN QUERY PLAN SELECT event_id,envelope FROM events "
            "WHERE timestamp<? AND kind='metric.reported' "
            "AND json_extract(envelope,'$.source.type')='copilot_otel' "
            "AND trail_id NOT IN (SELECT trail_id FROM expired_trails) "
            "ORDER BY timestamp,seq LIMIT ?",
            ("2026-01-01T00:00:00+00:00", 10_000),
        ).fetchall()
    assert any("events_otel_metric_expiry" in row[3] for row in plan)


def test_global_rotation_has_a_targeted_age_index(settings):
    store = Store(settings.home)
    with store.connection() as db:
        plan = db.execute(
            "EXPLAIN QUERY PLAN SELECT source,timestamp FROM metric_checkpoint_revisions "
            "WHERE timestamp IS NOT NULL AND timestamp<? ORDER BY timestamp,source,revision "
            "LIMIT ?",
            ("2026-01-01T00:00:00.000000+00:00", 10_000),
        ).fetchall()
    assert any("metric_checkpoint_global_age" in row[3] for row in plan)
