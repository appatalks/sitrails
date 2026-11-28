from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4
from zoneinfo import ZoneInfo

import pytest
from network import serve
from test_monitoring import response

from sitrails.app import create_app
from sitrails.config import Settings
from sitrails.models import Actor, Event, Source
from sitrails.otel import CopilotOTelCollector
from sitrails.storage import Store


@pytest.mark.parametrize(
    "viewport", [{"width": 1540, "height": 1000}, {"width": 390, "height": 844}]
)
def test_monitoring_tabs_and_recorded_urls(settings, request, viewport):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    event = Event(
        trail_id=uuid4(), kind="user.message", subject="Fixture",
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"),
    )
    store.append(event, {"content": (
        "Review https://example.test/a?x=1 and https://other.test/x; "
        "k:d[k] Footprint:** file:/home/example/document"
    )})
    old = event.model_copy(update={
        "event_id": uuid4(), "timestamp": datetime.now(UTC) - timedelta(days=2),
    })
    store.append(old, {"content": "https://old.example/path"})
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport=viewport)
                failures = []
                page.on("pageerror", lambda error: failures.append(str(error)))
                page.goto(base)
                if viewport["width"] < 760:
                    page.locator("#section-select").select_option("monitoring")
                else:
                    page.locator("#nav-monitoring").click()
                expect(page.locator("#monitor-panel-overview")).to_be_visible()
                overview = page.locator("#monitor-tab-overview")
                overview.focus()
                overview.press("End")
                expect(page.locator("#monitor-tab-urls")).to_be_focused()
                expect(page.locator("#monitor-tab-urls")).to_have_attribute("aria-selected", "true")
                expect(page.locator("#monitor-panel-overview")).to_be_hidden()
                expect(page.locator("#monitor-urls")).to_contain_text("https://example.test/a?x=1")
                expect(page.locator("#monitor-url-status")).to_contain_text("3 distinct URLs")
                assert page.locator("#monitor-urls a").count() == 0
                expect(page.locator("#monitor-urls")).not_to_contain_text("Footprint:**")
                expect(page.locator("#monitor-urls")).not_to_contain_text("file:/home/")
                page.locator("#window-form").get_by_role("button", name="24h", exact=True).click()
                expect(page.locator("#monitor-url-status")).to_contain_text("2 distinct URLs")
                expect(page.locator("#monitor-urls")).not_to_contain_text("https://old.example/path")
                page.locator("#monitor-tab-urls").press("ArrowLeft")
                expect(page.locator("#monitor-panel-missing")).to_be_visible()
                expect(page.locator("#monitor-panel-urls")).to_be_hidden()
                page.locator("#monitor-tab-calls").click()
                expect(page.locator("#monitor-panel-calls")).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                assert not failures
            finally:
                browser.close()


@pytest.mark.parametrize(
    "viewport", [{"width": 1540, "height": 1000}, {"width": 390, "height": 844}]
)
def test_monitoring_url_refresh_preserves_results_and_coalesces_scans(settings, request, viewport):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    event = Event(
        trail_id=uuid4(), kind="user.message", subject="Fixture",
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"),
    )
    store.append(event, {"content": "https://example.test/review"})
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport=viewport)
                page.add_init_script("""(() => {
                    const original = window.setInterval;
                    window.setInterval = (callback, delay, ...args) => {
                        if (delay === 5000) {
                            window.refreshTick = () => callback(...args);
                            return 2147483646;
                        }
                        return original(callback, delay, ...args);
                    };
                })()""")
                page.goto(base)
                if viewport["width"] < 760:
                    page.locator("#section-select").select_option("monitoring")
                else:
                    page.locator("#nav-monitoring").click()
                page.locator("#monitor-tab-urls").click()
                table = page.locator("#monitor-urls")
                expect(table).to_contain_text("https://example.test/review")
                page.wait_for_load_state("networkidle")
                held = []
                page.route("**/api/monitoring/urls?*", lambda route: held.append(route))
                with page.expect_request("**/api/monitoring/urls?*"):
                    page.evaluate("() => window.refreshTick()")
                expect(table).to_contain_text("https://example.test/review")
                for _ in range(3):
                    page.evaluate("() => window.refreshTick()")
                assert len(held) == 1
                held[0].continue_()
                page.unroute("**/api/monitoring/urls?*")
                expect(page.locator("#monitor-url-status")).to_contain_text("1 distinct URLs")
                expect(table).to_contain_text("https://example.test/review")
                page.route(
                    "**/api/monitoring/urls?*",
                    lambda route: route.fulfill(status=503, json={"detail": "Synthetic failure"}),
                    times=1,
                )
                page.locator("#monitor-refresh").click()
                expect(page.locator("#monitor-url-error")).to_have_text("Synthetic failure")
                expect(page.locator("#monitor-url-status")).to_contain_text("out of date")
                expect(table).to_contain_text("https://example.test/review")
                page.locator("#monitor-refresh").click()
                expect(page.locator("#monitor-url-error")).to_be_hidden()
                expect(page.locator("#monitor-url-status")).to_contain_text("1 distinct URLs")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()


def test_monitoring_url_refresh_ignores_outdated_window_response(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    event = Event(
        trail_id=uuid4(), kind="user.message", subject="Fixture",
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"),
    )
    store.append(event, {"content": "https://recent.example/path"})
    old = event.model_copy(update={
        "event_id": uuid4(), "timestamp": datetime.now(UTC) - timedelta(days=2),
    })
    store.append(old, {"content": "https://old.example/path"})
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                page.locator("#nav-monitoring").click()
                page.locator("#monitor-tab-urls").click()
                table = page.locator("#monitor-urls")
                expect(table).to_contain_text("https://old.example/path")
                page.wait_for_load_state("networkidle")
                held = []

                def hold_first(route):
                    if held:
                        route.continue_()
                    else:
                        held.append(route)

                page.route("**/api/monitoring/urls?*", hold_first)
                with page.expect_request("**/api/monitoring/urls?*"):
                    page.locator("#monitor-refresh").click()
                page.locator("#window-form").get_by_role("button", name="24h", exact=True).click()
                expect(page.locator("#monitor-url-status")).to_contain_text("1 distinct URLs")
                expect(table).not_to_contain_text("https://old.example/path")
                with page.expect_response("**/api/monitoring/urls?*"):
                    held[0].continue_()
                page.unroute("**/api/monitoring/urls?*")
                expect(table).to_contain_text("https://recent.example/path")
                expect(table).not_to_contain_text("https://old.example/path")
            finally:
                browser.close()


@pytest.mark.parametrize(
    "viewport", [{"width": 1540, "height": 1000}, {"width": 390, "height": 844}]
)
def test_monitoring_url_index_pagination(settings, request, viewport):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    event = Event(
        trail_id=uuid4(), kind="user.message", subject="Fixture",
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"),
    )
    store.append(event, {"content": " ".join(
        f"https://example.test/{index:03d}" for index in range(105)
    )})
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport=viewport)
                page.goto(base)
                if viewport["width"] < 760:
                    page.locator("#section-select").select_option("monitoring")
                else:
                    page.locator("#nav-monitoring").click()
                page.locator("#monitor-tab-urls").click()
                table = page.locator("#monitor-urls")
                expect(table.locator("tbody tr")).to_have_count(100)
                expect(page.locator("#monitor-url-previous")).to_be_disabled()
                page.locator("#monitor-url-next").click()
                expect(table.locator("tbody tr")).to_have_count(5)
                expect(table).to_contain_text("https://example.test/104")
                expect(page.locator("#monitor-url-next")).to_be_disabled()
                page.locator("#monitor-url-previous").click()
                expect(table.locator("tbody tr")).to_have_count(100)
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()


def test_monitoring_url_index_reports_incomplete_events_and_separate_usage_error(
    settings, request, monkeypatch,
):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    import sitrails.recorded_urls as url_module

    store = Store(settings.home)
    monkeypatch.setattr(url_module, "MAX_URLS", 1)
    event = Event(
        trail_id=uuid4(), kind="user.message", subject="Fixture",
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"),
    )
    store.append(event, {"content": "https://one.example/ https://two.example/"})
    store.append(
        event.model_copy(update={"event_id": uuid4()}), {"content": "https://valid.example/"}
    )
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.route(
                    "**/api/monitoring?*",
                    lambda route: route.fulfill(status=413, json={
                        "detail": "Monitoring scan exceeds 50000 records",
                    }),
                )
                page.goto(base)
                page.locator("#nav-monitoring").click()
                page.locator("#monitor-tab-urls").click()
                expect(page.locator("#monitor-error")).to_have_text(
                    "Usage report: Monitoring scan exceeds 50000 records"
                )
                expect(page.locator("#monitor-urls")).to_contain_text("https://valid.example/")
                expect(page.locator("#monitor-url-status")).to_contain_text(
                    "1 event could not be fully indexed"
                )
            finally:
                browser.close()


def test_monitoring_time_window_controls_are_shared_and_filter_usage(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    now = datetime.now(UTC)
    start = (now - timedelta(days=3)).replace(hour=12, minute=0, second=0, microsecond=0)
    end = start + timedelta(hours=1)
    for stamp, tokens in [
        (start - timedelta(minutes=1), 10),
        (start, 100),
        (end, 200),
        (now, 1000),
    ]:
        response(
            store, stamp=stamp, usage={"prompt_tokens": tokens, "completion_tokens": tokens // 10}
        )
    zone = ZoneInfo("America/Chicago")
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(
                    viewport={"width": 1540, "height": 1000}, timezone_id=zone.key
                )
                failures = []
                page.on("pageerror", lambda error: failures.append(str(error)))
                page.goto(base)
                page.locator("#nav-monitoring").click()
                form = page.locator("#window-form")
                relative = page.locator("#relative-window")
                lower = page.locator("#window-start")
                upper = page.locator("#window-end")
                apply = form.get_by_role("button", name="Apply time window")
                expect(form).to_be_visible()
                expect(page.locator("#monitor-responses")).to_have_text("4")
                expect(page.locator("#monitor-tokens")).to_have_text("1,441")

                relative.fill("-5d")
                lower.fill(start.astimezone(zone).strftime("%Y-%m-%dT%H:%M"))
                upper.fill(end.astimezone(zone).strftime("%Y-%m-%dT%H:%M"))
                expect(relative).to_have_value("")
                apply.click()
                expect(page.locator("#monitor-responses")).to_have_text("1")
                expect(page.locator("#monitor-tokens")).to_have_text("110")
                expect(page.locator("#monitor-cost")).to_have_text("$0.00035")
                expect(page.locator("#monitor-coverage")).to_have_text("100%")
                expect(page.locator("#time-window-label")).to_contain_text("Custom window")
                page.locator("#monitor-measure").select_option("tokens")
                expect(page.locator("#monitor-trend rect title")).to_have_text(
                    f"{start.isoformat()}: 110 reported tokens"
                )
                expect(page.locator("#monitor-models tbody tr")).to_contain_text("110")

                page.locator("#nav-trails").click()
                expect(lower).to_have_value(start.astimezone(zone).strftime("%Y-%m-%dT%H:%M"))
                expect(page.locator(".trail-card")).to_have_count(1)
                page.locator("#nav-monitoring").click()
                expect(page.locator("#monitor-tokens")).to_have_text("110")

                upper.fill("")
                apply.click()
                expect(page.locator("#monitor-responses")).to_have_text("3")
                upper.fill(end.astimezone(zone).strftime("%Y-%m-%dT%H:%M"))
                lower.fill("")
                apply.click()
                expect(page.locator("#monitor-responses")).to_have_text("2")
                lower.fill(end.astimezone(zone).strftime("%Y-%m-%dT%H:%M"))
                upper.fill(start.astimezone(zone).strftime("%Y-%m-%dT%H:%M"))
                apply.click()
                expect(page.locator("#monitor-error")).to_be_visible()

                form.get_by_role("button", name="24h", exact=True).click()
                expect(page.locator("#monitor-error")).to_be_hidden()
                expect(page.locator("#monitor-tokens")).to_have_text("1,100")
                expect(relative).to_have_value("-24h")
                expect(lower).to_have_value("")
                expect(upper).to_have_value("")
                expect(page.locator("#time-window-label")).to_contain_text("Rolling -24h")
                relative.fill("-5d")
                apply.click()
                expect(page.locator("#monitor-responses")).to_have_text("4")
                form.get_by_role("button", name="All", exact=True).click()
                expect(relative).to_have_value("")
                expect(page.locator("#monitor-tokens")).to_have_text("1,441")
                expect(page.locator("#time-window-label")).to_contain_text("All recorded times")

                page.set_viewport_size({"width": 390, "height": 844})
                expect(relative).to_be_visible()
                expect(lower).to_be_visible()
                expect(upper).to_be_visible()
                expect(apply).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                assert page.evaluate("document.documentElement.scrollHeight <= innerHeight + 1")
                page.locator("#section-select").select_option("agent-glass")
                expect(form).to_be_hidden()
                page.locator("#section-select").select_option("trails")
                expect(form).to_be_visible()
                assert not failures
            finally:
                browser.close()


def test_monitoring_graphs_prices_filters_and_mobile(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    response(store, usage={"prompt_tokens": 100000, "completion_tokens": 50000})
    response(
        store,
        model="local-fixture",
        endpoint="http://127.0.0.1:8080/v1",
        usage={"prompt_tokens": 100, "completion_tokens": 20},
    )
    response(store, model="<img src=x onerror=alert(1)>", usage=None)
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                failures = []
                page.on("pageerror", lambda error: failures.append(str(error)))
                page.goto(base)
                page.locator("#nav-monitoring").click()
                expect(page.locator("#monitoring-section")).to_be_visible()
                expect(page.locator("#monitor-responses")).to_have_text("3")
                expect(page.locator("#monitor-tokens")).to_have_text("150,120")
                expect(page.locator("#monitor-cost")).to_have_text("$0.75")
                expect(page.locator("#monitor-trend svg")).to_have_count(1)
                expect(page.locator("#monitor-donut svg")).to_have_count(1)
                assert page.locator("#monitor-models img").count() == 0
                assert page.locator("#monitor-activity-models img").count() == 0
                page.locator("#monitor-measure").select_option("tokens")
                expect(page.locator("#monitor-trend-title")).to_contain_text("Reported tokens")
                page.locator("#pricing-open").click()
                expect(page.locator("#pricing-dialog")).to_be_visible()
                expect(page.locator("#pricing-scope")).to_contain_text("2026-10-04")
                page.locator("#price-provider").select_option("local")
                page.locator("#price-model").fill("local-fixture")
                page.locator("#price-input").fill("2")
                page.locator("#price-output").fill("10")
                page.locator("#price-entry button").click()
                expect(page.locator("#price-overrides")).to_contain_text("local-fixture")
                page.locator("#pricing-save").click()
                expect(page.locator("#pricing-dialog")).not_to_be_visible()
                expect(page.locator("#monitor-priced")).to_contain_text("2/3 priced")
                page.locator("#monitor-measure").select_option("cost")
                expect(page.locator("#monitor-mix-label")).to_have_text("Share of priced estimates")
                page.locator("#nav-trails").click()
                expect(page.locator(".workspace")).to_be_visible()
                page.set_viewport_size({"width": 390, "height": 844})
                page.locator("#section-select").select_option("monitoring")
                expect(page.locator("#monitoring-section")).to_be_visible()
                assert page.evaluate("document.documentElement.scrollHeight <= innerHeight + 1")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                assert not failures
            finally:
                browser.close()


def test_unknown_usage_has_honest_empty_charts(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    response(store, model="copilot-fixture", source="copilot_session")
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page()
                page.goto(base)
                page.locator("#nav-monitoring").click()
                expect(page.locator("#monitor-tokens")).to_have_text("No token reports")
                expect(page.locator("#monitor-cost")).to_have_text("Not estimated")
                expect(page.locator("#monitor-missing")).to_contain_text("1 missing")
                expect(page.locator("#monitor-models")).to_contain_text(
                    "No per-call token reports"
                )
                expect(page.locator("#monitor-activity-models")).to_contain_text(
                    "Token counters not reported by this source"
                )
                expect(page.locator("#monitor-activity-models")).to_contain_text(
                    "Saved Copilot sessions: 1"
                )
                page.locator("#monitor-measure").select_option("tokens")
                expect(page.locator("#monitor-trend svg")).to_have_count(0)
                expect(page.locator("#monitor-trend")).to_contain_text(
                    "Missing usage or prices are not zero"
                )
            finally:
                browser.close()


def test_copilot_otel_monitoring_shows_paired_usage_and_api_equivalent_cost(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright
    from test_otel import int_attr, trace_request

    store = Store(settings.home)
    collector = CopilotOTelCollector(store, False, settings.max_body_bytes)
    trace = trace_request()
    chat = trace["resourceSpans"][0]["scopeSpans"][0]["spans"][1]
    for item in chat["attributes"]:
        if item["key"] == "gen_ai.request.model":
            item["value"]["stringValue"] = "gpt-4o-mini-2024-07-18"
        elif item["key"] == "gen_ai.usage.input_tokens":
            item["value"]["intValue"] = "1000"
        elif item["key"] == "gen_ai.usage.output_tokens":
            item["value"]["intValue"] = "100"
    chat["attributes"].extend(
        [
            int_attr("gen_ai.usage.cache_read.input_tokens", 200),
            int_attr("gen_ai.usage.reasoning.output_tokens", 20),
        ]
    )
    collector.ingest(json.dumps(trace).encode(), "application/json")
    opaque = trace_request(trace_id="1" * 32)
    chat = opaque["resourceSpans"][0]["scopeSpans"][0]["spans"][1]
    for item in chat["attributes"]:
        if item["key"] == "gen_ai.request.model":
            item["value"]["stringValue"] = "unpriced-fixture"
    collector.ingest(json.dumps(opaque).encode(), "application/json")
    with serve(
        lambda port: create_app(replace(settings, port=port, otel_enabled=True))
    ) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                failures = []
                page.on("pageerror", lambda error: failures.append(str(error)))
                page.goto(base)
                page.locator("#nav-monitoring").click()
                expect(page.locator("#monitor-responses")).to_have_text("2")
                expect(page.locator("#monitor-tokens")).to_have_text("1,112")
                expect(page.locator("#monitor-coverage")).to_have_text("100%")
                expect(page.locator("#monitor-cost")).to_have_text("$0.000195")
                expect(page.locator("#monitor-priced")).to_have_text("1/2 priced · 1 unpriced")
                row = page.locator("#monitor-models tbody tr").filter(
                    has_text="gpt-4o-mini-2024-07-18"
                )
                expect(row).to_contain_text("via GitHub Copilot")
                expect(row).to_contain_text("API-equivalent openai/gpt-4o-mini")
                expect(row).to_contain_text("not Copilot billing")
                expect(row).to_contain_text("1/1 token reports · 1/1 priced")
                expect(row).to_contain_text("200 cached (included)")
                expect(row).to_contain_text("20 reasoning (included)")
                expect(page.locator("#monitor-notice")).to_contain_text("not Copilot charges")
                unpriced = page.locator("#monitor-models tbody tr").filter(
                    has_text="unpriced-fixture"
                )
                expect(unpriced).to_contain_text("1/1 token reports · 0/1 priced")
                expect(unpriced).to_contain_text("No verified matching rate")

                page.locator("#pricing-open").click()
                page.locator("#price-provider").select_option("copilot")
                page.locator("#price-model").fill("unpriced-fixture")
                page.locator("#price-input").fill("1")
                page.locator("#price-output").fill("2")
                page.locator("#price-entry button").click()
                page.locator("#pricing-save").click()
                expect(page.locator("#monitor-priced")).to_have_text("2/2 priced · 0 unpriced")
                expect(page.locator("#monitor-cost")).to_have_text("$0.000211")
                expect(unpriced).to_contain_text("Local override")
                assert not failures
            finally:
                browser.close()


def test_default_otel_receiver_has_visible_listening_status(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    configured = Settings(
        home=settings.home,
        copilot_auto_discover=False,
        eva_enabled=False,
        lmstudio_enabled=False,
    )
    with serve(lambda port: create_app(replace(configured, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page()
                page.goto(base)
                expect(page.locator("#recording")).to_have_text("Listening for Copilot OTLP")
                expect(page.locator("#capture-source")).to_have_text("Copilot OTLP")
                page.locator(".recording-panel > summary").click()
                expect(page.locator("#transparency")).to_contain_text(
                    "0 spans · 0 metric points received"
                )
                expect(page.locator("#transparency")).to_contain_text(
                    "VS Code export must be enabled separately"
                )
                response = page.request.post(
                    base + "/v1/traces",
                    data="{",
                    headers={"content-type": "application/json"},
                )
                assert response.status == 400
                page.reload()
                expect(page.locator("#recording")).to_have_text("Listening for Copilot OTLP")
                page.locator(".recording-panel > summary").click()
                expect(page.locator("#transparency")).to_contain_text(
                    "Traces: 0 accepted batches · 1 rejected batches"
                )
                expect(page.locator("#transparency")).to_contain_text(
                    "Traces last rejection: Malformed OTLP trace payload"
                )
            finally:
                browser.close()


@pytest.mark.parametrize("viewport", [
    {"width": 1440, "height": 900}, {"width": 390, "height": 844},
])
def test_temporary_metric_checkpoint_overflow_is_visible(settings, request, monkeypatch, viewport):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    monkeypatch.setattr("sitrails.storage.MAX_TEMP_GLOBAL_METRIC_REVISIONS", 1, raising=False)
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    with store.connection() as db:
        db.executemany(
            "INSERT INTO metric_checkpoint_revisions(source,revision,timestamp) VALUES (?,?,NULL)",
            (("synthetic", f"{value:064x}") for value in range(2)),
        )
    with serve(lambda port: create_app(replace(settings, port=port, otel_enabled=True))) as (
        _, base,
    ):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport=viewport)
                page.goto(base)
                expect(page.locator("#temporary-retention-status")).to_contain_text(
                    "Metric checkpoint budget exceeded by 1"
                )
                page.locator(".recording-panel > summary").click()
                expect(page.locator("#transparency")).to_contain_text(
                    "Protected fingerprints are retained; this budget does not block fresh metrics."
                )
            finally:
                browser.close()


def test_monitoring_distinguishes_partial_reports_unknown_rates_and_absent_usage(
    settings, request
):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    response(
        store, model="rate-unknown", usage={"input_tokens": 1000, "output_tokens": 100}
    )
    response(store, model="partial-report", usage={"output_tokens": 12})
    response(store, model="activity-only", source="copilot_session")
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                page.locator("#nav-monitoring").click()
                table = page.locator("#monitor-models")
                expect(table.locator("tbody tr")).to_have_count(2)
                expect(table).not_to_contain_text("activity-only")
                partial = table.locator("tbody tr").filter(has_text="partial-report")
                expect(partial).to_contain_text("Not reported by source")
                expect(partial).to_contain_text("Needs input/output breakdown")
                unknown = table.locator("tbody tr").filter(has_text="rate-unknown")
                expect(unknown).to_contain_text("No verified pricing rate")
                activity = page.locator("#monitor-activity-models")
                expect(activity).to_contain_text("activity-only")
                expect(activity).to_contain_text("Saved Copilot sessions: 1")
                expect(activity).to_contain_text("Waiting does not reconstruct")
                expect(page.locator("#monitor-session-models")).to_contain_text(
                    "No cumulative snapshot in this window"
                )
                expect(page.locator("#monitoring-section")).not_to_contain_text("Unavailable")
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()
