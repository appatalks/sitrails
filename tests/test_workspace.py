from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import pytest
from network import serve

from sitrails.app import create_app
from sitrails.models import Actor, Event, Source, now
from sitrails.storage import Store


@pytest.mark.parametrize("width", [1540, 390])
def test_audit_retention_banner_and_period_settings(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(base + "/#monitoring")
                banner = page.locator("#audit-retention-banner")
                expect(banner).to_be_visible()
                expect(banner).to_contain_text("Temporary Trails.")
                for section in ("trails", "agent-glass", "alerts", "monitoring"):
                    page.locator("#section-select").select_option(section)
                    if section in {"trails", "monitoring"}:
                        expect(banner).to_be_visible()
                    else:
                        expect(banner).to_be_hidden()
                page.screenshot(path=f"/tmp/sitrails-retention-monitoring-{width}.png")
                banner.get_by_role("link", name="Recording settings").click()
                expect(page.locator("#settings-section")).to_be_visible()
                expect(banner).to_be_hidden()
                expect(page.get_by_role("tab", name="Recording", exact=True)).to_have_attribute(
                    "aria-selected", "true"
                )
                expect(page.locator("#settings-panel-recording")).to_be_visible()
                period = page.locator("#setting-retention")
                expect(period).to_be_visible()
                expect(period).to_have_value("0")
                assert period.locator("option").evaluate_all(
                    "options => options.map(option => option.value)"
                ) == ["0", "1", "3", "7", "14", "30", "90"]
                period.select_option("7")
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                expect(banner).to_be_hidden()
                page.reload()
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(period).to_have_value("7")
                expect(banner).to_be_hidden()
                page.screenshot(path=f"/tmp/sitrails-retention-settings-{width}.png")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                page.locator("#setting-audit-trails").check()
                page.locator("#settings-save").click()
                expect(banner).to_be_hidden()
                for section in ("trails", "monitoring"):
                    page.locator("#section-select").select_option(section)
                    expect(banner).to_be_hidden()
                assert not errors
            finally:
                browser.close()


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
                page.locator("#nav-settings").click()
                expect(page.locator("#settings-section")).to_be_visible()
                page.locator("#setting-page-size").select_option("50")
                page.locator("#setting-refresh").select_option("0")
                page.locator("#setting-timezone").select_option("utc")
                page.locator("#setting-theme").select_option("dark")
                assert page.locator("html").get_attribute("data-theme") == "dark"
                page.locator("#setting-view").select_option("timeline")
                page.locator("#setting-window").fill("-24h")
                page.get_by_role("tab", name="Recording", exact=True).click()
                page.locator("#setting-payloads").uncheck()
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                expect(page.locator("#settings-section")).to_be_visible()
                expect(page.locator("#content-mode")).to_have_text("METADATA ONLY")
                page.reload()
                page.locator("#settings-open").click()
                expect(page.locator("#settings-section")).to_be_visible()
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


def test_resizable_workspace_persists_widths_and_shows_trail_icons(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    store = Store(settings.home)
    fixtures = [
        ("Copilot saved", "copilot_session", "user.message", "Copilot activity"),
        ("Copilot telemetry", "copilot_otel", "user.message", "Copilot activity"),
        ("Memory snapshot", "eva_sqlite", "eva.memory.snapshot", "Memory snapshot"),
        ("Capture gap", "lmstudio_diagnostics", "capture.gap", "Capture issue"),
        ("Local model", "lmstudio_diagnostics", "user.message", "LM Studio activity"),
        ("Proxied request", "openai_proxy", "user.message", "Proxied model call"),
        ("EVA conversation", "eva_sqlite", "user.message", "EVA activity"),
        ("Tool session", "fixture", "tool.completed", "Tool activity"),
        ("Other session", "fixture", "user.message", "Recorded activity"),
    ]
    card_labels = []
    for title, source, kind, icon_label in fixtures:
        event = Event(
            trail_id=uuid4(),
            source=Source(type=source, name="Fixture", instance="local"),
            actor=Actor(type="human", name="Fixture"),
            kind=kind,
            subject=title,
        )
        store.append(event, {"content": title})
        card_labels.append((store.trail(event.trail_id)["display_name"], icon_label))

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                errors = []
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.goto(base)
                expect(page.locator(".trail-card")).to_have_count(len(fixtures))
                for title, icon_label in card_labels:
                    card = page.get_by_role("button", name=f"Inspect Trail: {title}", exact=True)
                    expect(card.get_by_role("img", name=icon_label, exact=True)).to_be_visible()

                trails = page.get_by_role("separator", name="Resize Trails panel")
                inspector = page.get_by_role("separator", name="Resize Event inspector")
                expect(trails).to_have_attribute("aria-valuenow", "245")
                expect(inspector).to_have_attribute("aria-valuenow", "305")

                def drag(handle, delta):
                    box = handle.bounding_box()
                    x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
                    page.mouse.move(x, y)
                    page.mouse.down()
                    page.mouse.move(x + delta, y, steps=5)
                    page.mouse.up()

                drag(trails, 90)
                expect(trails).to_have_attribute("aria-valuenow", "335")
                drag(inspector, -120)
                expect(inspector).to_have_attribute("aria-valuenow", "425")
                trails.focus()
                page.keyboard.press("Shift+ArrowRight")
                expect(trails).to_have_attribute("aria-valuenow", "385")
                inspector.focus()
                page.keyboard.press("ArrowRight")
                expect(inspector).to_have_attribute("aria-valuenow", "415")
                page.locator("#refresh").click()
                expect(trails).to_have_attribute("aria-valuenow", "385")
                page.reload()
                expect(trails).to_have_attribute("aria-valuenow", "385")
                expect(inspector).to_have_attribute("aria-valuenow", "415")

                trails.focus()
                page.keyboard.press("End")
                assert page.locator("#detail-column").bounding_box()["width"] >= 200
                saved_width = int(trails.get_attribute("aria-valuenow"))
                page.set_viewport_size({"width": 800, "height": 1000})
                page.wait_for_function(
                    "() => document.getElementById('detail-column')"
                    ".getBoundingClientRect().width >= 200"
                )
                expect(trails).to_be_visible()
                assert page.locator("#trail-column").bounding_box()["width"] >= 150
                assert page.locator("#inspector").bounding_box()["width"] >= 180
                assert page.locator("#detail-column").bounding_box()["width"] >= 200
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                page.set_viewport_size({"width": 1540, "height": 1000})
                expect(trails).to_have_attribute("aria-valuenow", str(saved_width))
                trails.focus()
                page.keyboard.press("Home")
                expect(trails).to_have_attribute("aria-valuenow", "150")
                page.keyboard.press("Enter")
                expect(trails).to_have_attribute("aria-valuenow", "245")
                inspector.dblclick()
                expect(inspector).to_have_attribute("aria-valuenow", "305")

                page.locator("#nav-settings").click()
                expect(page.locator("#settings-section")).to_be_visible()
                page.locator("#settings-close").click()
                page.set_viewport_size({"width": 390, "height": 844})
                expect(trails).to_be_hidden()
                expect(inspector).to_be_hidden()
                expect(page.locator("#nav-settings")).to_be_hidden()
                page.locator("#settings-open").click()
                expect(page.locator("#settings-section")).to_be_visible()
                page.locator("#settings-close").click()
                expect(page.locator(".trail-icon").first).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                assert not errors
            finally:
                browser.close()


def test_workspace_reports_invalid_or_unavailable_browser_storage(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                page.evaluate(
                    "localStorage.setItem('sitrails.workspace-widths', '{\"trails\":-1}')"
                )
                page.reload()
                expect(page.locator("#error")).to_contain_text(
                    "Saved panel sizes could not be restored"
                )
                handle = page.get_by_role("separator", name="Resize Trails panel")
                expect(handle).to_have_attribute("aria-valuenow", "245")
                page.evaluate(
                    """() => {
                      Storage.prototype.setItem = () => {
                        throw new DOMException('Storage blocked', 'SecurityError');
                      };
                    }"""
                )
                handle.focus()
                page.keyboard.press("ArrowRight")
                expect(handle).to_have_attribute("aria-valuenow", "255")
                expect(page.locator("#error")).to_contain_text(
                    "Panel sizes changed, but this browser could not save them"
                )
            finally:
                browser.close()


def test_navigation_survives_unavailable_local_storage(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                errors = []
                page.on("pageerror", lambda failure: errors.append(str(failure)))
                page.add_init_script(
                    "Object.defineProperty(window, 'localStorage', {configurable: true, "
                    "get() { throw new ReferenceError(\"Can't find variable: localStorage\"); }});"
                )

                def completed_purge(route):
                    response = route.fetch()
                    report = response.json()
                    report["startup"]["purge_result"] = {
                        "status": "completed", "events": 0, "trails": 0,
                        "objects": 0, "operation_id": "test-operation",
                    }
                    route.fulfill(response=response, json=report)

                page.route("**/api/settings", completed_purge)
                page.goto(base)
                expect(page.locator("#error")).to_contain_text("Browser storage is unavailable")
                expected = {
                    "monitoring": "#monitoring-section",
                    "alerts": "#alerts-section",
                    "agent-glass": "#agent-glass-section",
                    "settings": "#settings-section",
                    "trails": "#trail-workspace",
                }
                for section, target in expected.items():
                    page.locator("#section-select").select_option(section)
                    expect(page.locator(target)).to_be_visible()
                assert not errors
            finally:
                browser.close()
