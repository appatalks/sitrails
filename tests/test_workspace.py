from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import pytest
from network import serve

from sitrails.app import create_app
from sitrails.models import Actor, Event, Source, now
from sitrails.storage import Store


def test_fixed_workspace_focus_columns_and_settings(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    trail = uuid4()
    start = now() - timedelta(minutes=300)
    for index in range(300):
        kind = (
            "user.message"
            if index % 10 == 0
            else ("assistant.message" if index % 10 == 1 else "tool.completed")
        )
        store.append(
            Event(
                trail_id=trail,
                timestamp=start + timedelta(minutes=index),
                source=Source(type="fixture", name="Fixture", instance="local"),
                actor=Actor(type="human" if kind == "user.message" else "tool", name="Fixture"),
                kind=kind,
                subject=f"Step {index}",
                status="error" if index == 277 else "ok",
            ),
            {"content": f"Unique evidence {index}"},
        )
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                page.locator(".trail-card").click()
                expect(page.locator(".event-button")).to_have_count(25)
                assert page.evaluate("document.documentElement.scrollHeight <= innerHeight + 1")
                page.set_viewport_size({"width": 1280, "height": 720})
                assert page.evaluate("document.documentElement.scrollHeight <= innerHeight + 1")
                assert page.locator("#timeline").bounding_box()["height"] >= 80
                page.set_viewport_size({"width": 1540, "height": 1000})
                page.locator("#event-jump").fill("277")
                page.locator("#event-jump-form button").click()
                expect(page.locator("#event-range")).to_contain_text("276–300 / 300")
                page.locator("#event-query").fill("Unique evidence 277")
                page.locator("#event-search button").click()
                expect(page.locator(".event-button")).to_have_count(1)
                page.locator(".event-button").click()
                expect(page.locator("#inspector-content")).to_contain_text("Unique evidence 277")
                page.get_by_role("button", name="Locate this step").click()
                expect(page.locator("#event-range")).to_contain_text("276–300 / 300")
                page.locator("#graph-tab").click()
                expect(page.locator(".activity-column")).to_have_count(4)
                expect(page.locator(".graph-node")).to_have_count(10)
                assert page.evaluate("document.documentElement.scrollHeight <= innerHeight + 1")
                page.locator("#settings-open").click()
                expect(page.locator("#settings-dialog")).to_be_visible()
                page.locator("#setting-page-size").select_option("50")
                page.locator("#setting-refresh").select_option("0")
                page.locator("#setting-timezone").select_option("utc")
                page.locator("#setting-theme").select_option("dark")
                assert page.locator("html").get_attribute("data-theme") == "dark"
                page.locator("#setting-view").select_option("timeline")
                page.locator("#setting-window").fill("-24h")
                page.locator("#setting-payloads").uncheck()
                page.locator("#settings-save").click()
                expect(page.locator("#settings-dialog")).not_to_be_visible()
                expect(page.locator("#content-mode")).to_have_text("METADATA ONLY")
                page.reload()
                page.locator("#settings-open").click()
                expect(page.locator("#settings-dialog")).to_be_visible()
                assert page.locator("#setting-page-size").input_value() == "50"
                assert page.locator("#setting-refresh").input_value() == "0"
                assert page.locator("#setting-timezone").input_value() == "utc"
                assert page.locator("#setting-theme").input_value() == "dark"
                assert page.locator("html").get_attribute("data-theme") == "dark"
                assert page.locator("#setting-window").input_value() == "-24h"
                page.locator("#settings-close").click()
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollHeight <= innerHeight + 1")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                page.locator("#mobile-trails").click()
                page.locator(".trail-card").click()
                expect(page.locator(".detail-column")).to_be_visible()
                page.locator(".event-button").first.click()
                expect(page.locator(".inspector")).to_be_visible()
                page.locator("#mobile-focus").click()
                expect(page.locator(".detail-column")).to_be_visible()
            finally:
                browser.close()
