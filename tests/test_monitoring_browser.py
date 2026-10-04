from __future__ import annotations

from dataclasses import replace

import pytest
from network import serve
from test_monitoring import response

from sitrails.app import create_app
from sitrails.storage import Store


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
                expect(page.locator("#monitor-priced")).to_contain_text("2 priced")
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
                expect(page.locator("#monitor-tokens")).to_have_text("Unavailable")
                expect(page.locator("#monitor-cost")).to_have_text("Unpriced")
                expect(page.locator("#monitor-missing")).to_contain_text("1 missing")
                page.locator("#monitor-measure").select_option("tokens")
                expect(page.locator("#monitor-trend svg")).to_have_count(0)
                expect(page.locator("#monitor-trend")).to_contain_text(
                    "Missing usage or prices are not zero"
                )
            finally:
                browser.close()
