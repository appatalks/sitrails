from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest
from network import serve
from test_copilot import record, sdk_records

from sitrails.app import create_app
from sitrails.copilot import CopilotAdapter, SessionFormatError
from sitrails.models import EventQuery, MonitoringQuery
from sitrails.monitoring import Monitoring
from sitrails.storage import Store


def snapshots():
    first = {
        "model-a": {
            "requests": {"count": 2, "cost": 999},
            "usage": {
                "inputTokens": 1000,
                "outputTokens": 100,
                "cacheReadTokens": 700,
                "cacheWriteTokens": 200,
                "reasoningTokens": 20,
                "secret": "must-not-import",
            },
            "tokenDetails": {"content": "must-not-import"},
        }
    }
    latest = {
        "model-a": {
            "requests": {"count": 3},
            "usage": {
                "inputTokens": 2000,
                "outputTokens": 200,
                "cacheReadTokens": 1500,
                "cacheWriteTokens": 400,
                "reasoningTokens": 40,
            },
        },
        "model-b": {
            "requests": {"count": 1},
            "usage": {"inputTokens": 50, "outputTokens": 10},
        },
    }
    return [
        record("session.shutdown", {"modelMetrics": first}, 10),
        record("session.shutdown", {"modelMetrics": latest}, 11),
        record("session.shutdown", {"modelMetrics": latest}, 12),
    ]


@pytest.mark.parametrize("capture_content", [True, False])
def test_sdk_cumulative_usage_is_allowlisted_metadata_and_not_call_usage(
    settings, tmp_path, capture_content
):
    adapter = CopilotAdapter(tmp_path, capture_content, settings.max_body_bytes)
    store = Store(settings.home)
    original = adapter.sdk(sdk_records())
    store.import_session(original)
    before = Monitoring(store).report(MonitoringQuery())
    batch = adapter.sdk([*sdk_records(), *snapshots()])
    store.import_session(batch)
    store.import_session(batch)
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"] == before["summary"]
    assert report["trend"] == before["trend"]
    cumulative = report["cumulative_usage"]
    assert cumulative["sessions"] == 1
    rows = {row["model"]: row for row in cumulative["models"]}
    assert rows["model-a"]["input_tokens"] == 2000
    assert rows["model-a"]["output_tokens"] == 200
    assert rows["model-a"]["total_tokens"] == 2200
    assert rows["model-a"]["requests_total"] == 3
    assert rows["model-a"]["cached_input_tokens"] == 1500
    assert rows["model-a"]["cache_write_tokens"] == 400
    assert rows["model-a"]["reasoning_tokens"] == 40
    assert rows["model-a"]["sessions"] == 1
    assert rows["model-b"]["total_tokens"] == 60
    assert all(row["estimated_cost_usd"] is None for row in cumulative["models"])
    assert "not usage during this time window" in cumulative["scope"]

    exported = store.export(batch.trail_id)
    usage_events = [event for event in exported["events"] if event["kind"] == "usage.session"]
    assert len(usage_events) == 5
    assert all(event["payload_ref"] is None for event in usage_events)
    assert all("cost" not in event["attributes"] for event in usage_events)
    assert "must-not-import" not in str(exported)
    focused = store.events(batch.trail_id, options=EventQuery(include_details=False))
    assert all(event["kind"] != "usage.session" for event in focused["items"])


def test_cumulative_usage_latest_per_session_model_and_snapshot_time_filters(settings, tmp_path):
    store = Store(settings.home)
    adapter = CopilotAdapter(tmp_path, False, settings.max_body_bytes)
    batch = adapter.sdk([*sdk_records(), *snapshots()])
    store.import_session(batch)
    at = batch.last_activity
    monitor = Monitoring(store)
    earlier = monitor.report(
        MonitoringQuery(before=(at - timedelta(seconds=1)).isoformat())
    )["cumulative_usage"]["models"]
    assert next(row for row in earlier if row["model"] == "model-a")["input_tokens"] == 1000
    later = monitor.report(
        MonitoringQuery(after=at.isoformat(), model="model-b", source="copilot_session")
    )["cumulative_usage"]
    assert later["models"][0]["total_tokens"] == 60
    assert len(later["models"]) == 1
    assert monitor.report(
        MonitoringQuery(after=(at + timedelta(seconds=1)).isoformat())
    )["cumulative_usage"]["models"] == []
    assert monitor.report(
        MonitoringQuery(source="copilot_otel")
    )["cumulative_usage"]["models"] == []

    other = sdk_records()
    other[0]["data"]["sessionId"] = "another-session"
    other = adapter.sdk([*other, *snapshots()])
    store.import_session(other)
    row = monitor.report(MonitoringQuery())["cumulative_usage"]["models"][0]
    assert row["sessions"] == 2
    assert row["input_tokens"] == 4000
    assert row["requests_total"] == 6


@pytest.mark.parametrize("bad", [True, -1, 2.5, 10**12 + 1])
def test_invalid_cumulative_counters_are_explicit_schema_errors(settings, tmp_path, bad):
    metrics = {"model-a": {"usage": {"inputTokens": bad}}}
    adapter = CopilotAdapter(tmp_path, False, settings.max_body_bytes)
    with pytest.raises(SessionFormatError, match="token counter"):
        adapter.sdk([*sdk_records(), record("session.shutdown", {"modelMetrics": metrics}, 10)])
    metrics = {"model-a": {"requests": {"count": bad}}}
    with pytest.raises(SessionFormatError, match="request counter"):
        adapter.sdk([*sdk_records(), record("session.shutdown", {"modelMetrics": metrics}, 10)])


def test_partial_and_zero_cumulative_counts_remain_distinct(settings, tmp_path):
    metrics = {
        "partial": {"usage": {"outputTokens": 12}},
        "zero": {"requests": {"count": 0}, "usage": {"inputTokens": 0, "outputTokens": 0}},
    }
    adapter = CopilotAdapter(tmp_path, False, settings.max_body_bytes)
    store = Store(settings.home)
    store.import_session(
        adapter.sdk([*sdk_records(), record("session.shutdown", {"modelMetrics": metrics}, 10)])
    )
    rows = Monitoring(store).report(MonitoringQuery())["cumulative_usage"]["models"]
    partial = next(row for row in rows if row["model"] == "partial")
    assert partial["input_tokens"] is None
    assert partial["output_tokens"] == 12
    assert partial["total_tokens"] is None
    zero = next(row for row in rows if row["model"] == "zero")
    assert zero["input_tokens"] == zero["total_tokens"] == zero["requests_total"] == 0


def test_shutdown_without_optional_metrics_does_not_invent_usage(settings, tmp_path):
    adapter = CopilotAdapter(tmp_path, False, settings.max_body_bytes)
    batch = adapter.sdk(
        [*sdk_records(), record("session.shutdown", {"modelMetrics": None}, 10)]
    )
    assert not any(event.kind == "usage.session" for event, _ in batch.events)


def test_cumulative_session_usage_is_separate_in_monitoring_ui(settings, tmp_path, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    store.import_session(
        CopilotAdapter(tmp_path, False, settings.max_body_bytes).sdk(
            [*sdk_records(), *snapshots()]
        )
    )
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                page.locator("#nav-monitoring").click()
                expect(page.locator("#monitor-tokens")).to_have_text("No token reports")
                row = page.locator("#monitor-session-models tbody tr").filter(has_text="model-a")
                expect(row).to_contain_text("2,000")
                expect(row).to_contain_text("2,200")
                expect(row).to_contain_text("1,500 cache read (included)")
                expect(row).to_contain_text("Cost not estimated: Cumulative snapshot")
                expect(page.locator("#monitor-session-scope")).to_contain_text(
                    "not usage during this time window"
                )
                page.locator("#monitor-refresh").click()
                expect(row).to_contain_text("2,200")
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()
