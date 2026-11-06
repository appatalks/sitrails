from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from network import serve

from sitrails.app import create_app
from sitrails.capture import CaptureFormatError
from sitrails.models import Actor, Event, MonitoringQuery, Source, UserPreferences
from sitrails.monitoring import Monitoring
from sitrails.storage import Store
from sitrails.vscode_usage import VSCodeUsageCollector

SECRET = "synthetic-private-transcript-and-quota"


def database(root: Path, usage: dict | None = None) -> Path:
    path = root / str(uuid4()) / "session.db"
    path.parent.mkdir(parents=True)
    data = usage or {
        "inputTokens": 9999,
        "outputTokens": 99,
        "_meta": {
            "turnTokenTotals": [
                {"model": "model-a", "inputTokens": 1000, "outputTokens": 100, "cachedTokens": 800},
                {"model": "model-b", "inputTokens": 50, "outputTokens": 10, "cachedTokens": 0},
            ],
            "copilotUsage": {"totalNanoAiu": 2500000000},
            "quotaSnapshots": {"secret": SECRET},
            "contextAttribution": {"content": SECRET},
        },
    }
    with sqlite3.connect(path) as db:
        db.executescript(
            "CREATE TABLE turns(id TEXT PRIMARY KEY,event_id TEXT,payload TEXT);"
            "CREATE TABLE turn_usage(turn_id TEXT PRIMARY KEY,usage TEXT);"
            "CREATE TABLE credentials(secret TEXT);"
            "CREATE TABLE local_turns(payload TEXT);"
            "CREATE TABLE terminal_outputs(output TEXT);"
        )
        db.execute("INSERT INTO turns VALUES ('turn-1','sdk-user-1',?)", (SECRET,))
        db.execute("INSERT INTO credentials VALUES (?)", (SECRET,))
        db.execute("INSERT INTO local_turns VALUES (?)", (SECRET,))
        db.execute("INSERT INTO terminal_outputs VALUES (?)", (SECRET,))
        db.execute("INSERT INTO turn_usage VALUES ('turn-1',?)", (json.dumps(data),))
    return path


@pytest.mark.parametrize("retain", [True, False])
def test_numeric_collector_reads_only_allowed_fields_and_deduplicates_mutable_rows(
    settings, tmp_path, retain,
):
    root = tmp_path / "Code/agentSessionData"
    path = database(root)
    original = path.read_bytes()
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = VSCodeUsageCollector(store, [root])
    collector.scan()
    assert collector.status == "watching"
    assert collector.imported_events == 3
    assert path.read_bytes() == original
    collector.scan()
    assert collector.imported_events == 3
    collector = VSCodeUsageCollector(store, [root])
    collector.scan()
    report = Monitoring(store).report(MonitoringQuery())
    turns = report["turn_usage"]
    assert report["summary"]["reported_total_tokens"] is None
    assert turns["reported_copilot_credits"] == "2.5"
    assert turns["credit_reports"] == 1
    assert turns["models"][0]["input_tokens"] == 1000
    assert turns["models"][0]["total_tokens"] == 1100
    assert turns["models"][1]["total_tokens"] == 60
    with store.review_connection() as db:
        text = "\n".join(row[0] for row in db.execute("SELECT envelope FROM events"))
    assert SECRET not in text
    assert "9999" not in text
    assert not list(store.objects.path.iterdir())

    with sqlite3.connect(path) as db:
        data = json.loads(db.execute("SELECT usage FROM turn_usage").fetchone()[0])
        data["_meta"]["turnTokenTotals"][0]["inputTokens"] = 2000
        db.execute("UPDATE turn_usage SET usage=?", (json.dumps(data),))
    collector.scan()
    assert (
        Monitoring(store).report(MonitoringQuery())["turn_usage"]["models"][0]["input_tokens"]
        == 2000
    )
    with sqlite3.connect(path) as db:
        data["_meta"]["turnTokenTotals"][0]["inputTokens"] = 1000
        db.execute("UPDATE turn_usage SET usage=?", (json.dumps(data),))
    collector.scan()
    assert (
        Monitoring(store).report(MonitoringQuery())["turn_usage"]["models"][0]["input_tokens"]
        == 1000
    )
    assert Monitoring(store).report(MonitoringQuery())["turn_usage"]["credit_reports"] == 1


def test_authorizer_denies_transcript_and_credential_reads():
    for table, column in (
        ("credentials", "secret"),
        ("local_turns", "payload"),
        ("terminal_outputs", "output"),
        ("turns", "payload"),
    ):
        assert (
            VSCodeUsageCollector._authorize(sqlite3.SQLITE_READ, table, column, None, None)
            == sqlite3.SQLITE_DENY
        )


@pytest.mark.parametrize("retain", [True, False])
def test_usage_receipts_link_to_saved_or_temporary_sdk_events(settings, tmp_path, retain):
    root = tmp_path / "agentSessionData"
    database(root)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    parent = Event(
        trail_id=uuid4(), kind="user.message", subject="Synthetic input",
        source=Source(type="copilot_session", name="Copilot SDK session", instance="fixture"),
        actor=Actor(type="human", name="User"), attributes={"original_event_id": "sdk-user-1"},
    )
    store.append(parent, {"content": "Synthetic request"})
    collector = VSCodeUsageCollector(store, [root])
    collector.scan()
    assert collector.status == "watching"
    edges = store.relationships(parent.trail_id)
    assert edges and all(edge["target_event_id"] == str(parent.event_id) for edge in edges)
    if not retain:
        with store.connection() as db:
            assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    collector.close()


def test_temporary_usage_receipts_do_not_reappear_after_restart(settings, tmp_path):
    root = tmp_path / "agentSessionData"
    path = database(root)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    initial = VSCodeUsageCollector(store, [root])
    initial.scan()
    assert Monitoring(store).report(MonitoringQuery())["turn_usage"]["credit_reports"] == 1
    initial.close()
    restarted_store = Store(settings.home)
    restarted = VSCodeUsageCollector(restarted_store, [root])
    restarted.scan()
    assert restarted_store.trails()["total"] == 0
    with sqlite3.connect(path) as db:
        value = json.loads(db.execute("SELECT usage FROM turn_usage").fetchone()[0])
        value["_meta"]["turnTokenTotals"][0]["inputTokens"] = 2000
        db.execute("UPDATE turn_usage SET usage=?", (json.dumps(value),))
    restarted.scan()
    report = Monitoring(restarted_store).report(MonitoringQuery())["turn_usage"]
    assert report["models"][0]["input_tokens"] == 2000
    assert report["credit_reports"] == 0
    assert all(SECRET.encode() not in file.read_bytes() for file in settings.home.rglob("*")
               if file.is_file())
    restarted.close()


def test_usage_revisions_follow_capture_order_across_retention_changes(settings, tmp_path):
    root = tmp_path / "agentSessionData"
    path = database(root)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    collector = VSCodeUsageCollector(store, [root])

    def scan_with_tokens(value):
        with sqlite3.connect(path) as db:
            data = json.loads(db.execute("SELECT usage FROM turn_usage").fetchone()[0])
            data["_meta"]["turnTokenTotals"][0]["inputTokens"] = value
            db.execute("UPDATE turn_usage SET usage=?", (json.dumps(data),))
        collector.scan()
        report = Monitoring(store).report(MonitoringQuery())
        return report["turn_usage"]["models"][0]["input_tokens"]

    try:
        collector.scan()
        assert scan_with_tokens(2000) == 2000
        with store.connection() as db:
            assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 0
        store.save_preferences({"audit_trails_enabled": True})
        assert scan_with_tokens(3000) == 3000
        collector.scan()
        assert Monitoring(store).report(MonitoringQuery())["turn_usage"]["models"][0][
            "input_tokens"
        ] == 3000
        store.save_preferences({"audit_trails_enabled": False})
        assert scan_with_tokens(1000) == 1000
        store.save_preferences({"audit_trails_enabled": True})
        assert scan_with_tokens(4000) == 4000
    finally:
        collector.close()
        store.close_temporary()


def test_sqlite_data_version_detects_changes_with_identical_file_signature(
    settings, tmp_path, monkeypatch
):
    root = tmp_path / "agentSessionData"
    path = database(root)
    collector = VSCodeUsageCollector(Store(settings.home), [root])
    collector.scan()
    signature = collector._signature(path)
    monkeypatch.setattr(collector, "_signature", lambda _: signature)
    with sqlite3.connect(path) as db:
        data = json.loads(db.execute("SELECT usage FROM turn_usage").fetchone()[0])
        data["_meta"]["turnTokenTotals"][0]["inputTokens"] = 2000
        db.execute("UPDATE turn_usage SET usage=?", (json.dumps(data),))
    collector.scan()
    row = Monitoring(collector.store).report(MonitoringQuery())["turn_usage"]["models"][0]
    assert row["input_tokens"] == 2000
    collector.close()


def test_child_scope_credit_without_whole_turn_totals_is_not_double_counted(settings, tmp_path):
    root = tmp_path / "agentSessionData"
    database(
        root,
        {
            "_meta": {
                "directTurnTokenTotals": [
                    {"model": "child-model", "inputTokens": 100, "outputTokens": 10}
                ],
                "copilotUsage": {"totalNanoAiu": 2500000000},
            }
        },
    )
    collector = VSCodeUsageCollector(Store(settings.home), [root])
    collector.scan()
    report = Monitoring(collector.store).report(MonitoringQuery())["turn_usage"]
    assert report["models"] == []
    assert report["credit_reports"] == 0
    assert report["reported_copilot_credits"] is None
    collector.close()


@pytest.mark.parametrize("bad", [True, -1, 1.5, "private", 10**12 + 1])
def test_bad_numeric_metadata_is_visible_not_zero(settings, tmp_path, bad):
    root = tmp_path / "agentSessionData"
    database(
        root,
        {
            "_meta": {
                "turnTokenTotals": [{"model": "model-a", "inputTokens": bad, "outputTokens": 10}]
            }
        },
    )
    collector = VSCodeUsageCollector(Store(settings.home), [root])
    collector.scan()
    assert collector.status == "degraded"
    assert collector.imported_events == 0
    assert collector.errors
    assert "private" not in str(collector.errors)


def test_source_rejects_symlinks_and_duplicate_model_snapshots(settings, tmp_path):
    root = tmp_path / "agentSessionData"
    path = database(
        root,
        {
            "_meta": {
                "turnTokenTotals": [
                    {"model": "model-a", "inputTokens": 10},
                    {"model": "model-a", "inputTokens": 10},
                ]
            }
        },
    )
    collector = VSCodeUsageCollector(Store(settings.home), [root])
    with pytest.raises(CaptureFormatError, match="repeats a model"):
        collector.load(path)
    link = tmp_path / "linked.db"
    link.symlink_to(path)
    with pytest.raises(CaptureFormatError, match="Symlinked"):
        collector.load(link)


def test_one_bad_usage_database_does_not_stop_other_numeric_sources(settings, tmp_path):
    root = tmp_path / "agentSessionData"
    database(root, {"_meta": {"turnTokenTotals": [{"model": "invalid", "inputTokens": -1}]}})
    database(root)
    collector = VSCodeUsageCollector(Store(settings.home), [root])
    collector.scan()
    assert collector.status == "degraded"
    assert collector.databases == 2
    assert collector.imported_events == 3
    assert (
        Monitoring(collector.store).report(MonitoringQuery())["turn_usage"]["credit_reports"] == 1
    )


async def test_usage_metadata_is_opt_in_and_independent_from_payload_capture(
    settings, tmp_path, monkeypatch
):
    root = tmp_path / "agentSessionData"
    database(root)
    monkeypatch.setattr("sitrails.collector.discovery_roots", lambda: [])
    monkeypatch.setattr(
        "sitrails.app.VSCodeUsageCollector", lambda store: VSCodeUsageCollector(store, [root])
    )
    app = create_app(replace(settings, copilot_auto_discover=True, capture_content=False))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            values = (await client.get("/api/settings")).json()["preferences"]
            assert not values["vscode_usage_enabled"]
            assert not (await client.get("/api/status")).json()["vscode_usage"]["enabled"]
            values["vscode_usage_enabled"] = True
            assert (await client.put("/api/settings", json=values)).is_success
            app.state.vscode_usage.scan()
            report = (await client.get("/api/monitoring")).json()
            assert report["turn_usage"]["reported_copilot_credits"] == "2.5"
            assert not list(app.state.store.objects.path.iterdir())
            values["vscode_usage_enabled"] = False
            assert (await client.put("/api/settings", json=values)).is_success
            assert app.state.vscode_usage is None


async def test_numeric_usage_keeps_working_when_sdk_archive_exceeds_read_cap(
    settings, tmp_path, monkeypatch
):
    from sitrails.copilot import MAX_SESSION_BYTES

    root = tmp_path / "agentSessionData"
    database(root)
    sdk = tmp_path / "sdk"
    sdk.mkdir()
    with (sdk / "events.jsonl").open("wb") as handle:
        handle.truncate(MAX_SESSION_BYTES + 1)
    store = Store(settings.home)
    store.save_preferences(
        UserPreferences(
            capture_content=False,
            vscode_usage_enabled=True,
            eva_enabled=False,
            lmstudio_enabled=False,
        ).model_dump(mode="json")
    )
    monkeypatch.setattr(
        "sitrails.app.VSCodeUsageCollector", lambda recorder: VSCodeUsageCollector(recorder, [root])
    )
    app = create_app(replace(settings, copilot_auto_discover=True, copilot_sessions=sdk))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            status = (await client.get("/api/status")).json()
            assert status["copilot"]["status"] == "degraded"
            assert "2 MiB record limit" in status["copilot"]["errors"][0]
            assert status["vscode_usage"]["status"] == "watching"
            report = (await client.get("/api/monitoring")).json()
            assert report["turn_usage"]["reported_copilot_credits"] == "2.5"
            assert report["turn_usage"]["models"][0]["total_tokens"] == 1100


def test_turn_usage_and_credits_are_separate_in_browser(settings, tmp_path, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    root = tmp_path / "agentSessionData"
    database(root)
    store = Store(settings.home)
    VSCodeUsageCollector(store, [root]).scan()
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                page.locator("#nav-monitoring").click()
                expect(page.locator("#monitor-turn-credits")).to_contain_text(
                    "2.5 reported Copilot credits"
                )
                expect(page.locator("#monitor-turn-credits")).to_contain_text("not USD")
                expect(page.locator("#monitor-turn-models")).to_contain_text("1,100")
                expect(page.locator("#monitor-turn-scope")).to_contain_text("not one model request")
                expect(page.locator("#monitor-tokens")).to_have_text("No token reports")
                expect(page.locator("#monitor-cost")).to_have_text("Not estimated")
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()
