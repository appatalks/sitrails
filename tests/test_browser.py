from __future__ import annotations

import json
from dataclasses import replace

import httpx
import pytest
from network import serve
from test_copilot import sdk_source as sdk_source
from test_eva import eva_db as eva_db

from sitrails.app import create_app


@pytest.mark.parametrize("width", [1540, 390])
def test_temporary_retention_settings_and_status(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#settings")
                page.get_by_role("tab", name="Recording", exact=True).click()
                page.locator("#setting-audit-trails").uncheck()
                page.locator("#setting-temporary-retention").fill("4")
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                page.reload()
                expect(page.locator("#content-mode")).to_have_text("TEMPORARY TRAILS")
                expect(page.locator("#audit-retention-banner")).to_contain_text("4 MiB")
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-temporary-retention")).to_have_value("4")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_http_policy_settings_and_namespace_opt_in(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from uuid import uuid4

    from playwright.sync_api import expect, sync_playwright

    from sitrails.models import Actor, Event, Source

    with serve(lambda port: create_app(replace(settings, port=port))) as (app, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                failures = []
                page.on("pageerror", lambda failure: failures.append(str(failure)))
                page.goto(base + "/#settings")
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-outbound-policy")).not_to_be_checked()
                expect(page.locator("#setting-http-tools")).to_have_value("[]")
                page.locator("#setting-outbound-policy").check()
                page.locator("#setting-approved-origins").fill("https://*.invalid")
                page.locator("#settings-save").click()
                expect(page.locator("#settings-error")).to_be_visible()
                assert app.state.store.preferences() is None
                page.locator("#setting-approved-origins").fill("https://APPROVED.INVALID")
                page.locator("#setting-http-tools").fill("not json")
                page.locator("#settings-save").click()
                expect(page.locator("#settings-error")).to_be_visible()
                expect(page.locator("#settings-save")).to_be_enabled()
                page.locator("#setting-http-tools").fill(
                    '[{"source_type":"copilot_otel","tool":"http_request"}]'
                )
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                page.reload()
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-outbound-policy")).to_be_checked()
                expect(page.locator("#setting-approved-origins")).to_have_value(
                    "https://approved.invalid:443"
                )
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                for tool, arguments in (
                    ("http_request", {"url": "https://sink.invalid", "method": "POST",
                                      "body": "synthetic-probe"}),
                    ("terminal", {"command":
                        "unshare -Urm mount -t tmpfs -o exec tmpfs /mnt/review"}),
                ):
                    app.state.store.append(Event(
                        trail_id=uuid4(), source=Source(
                            type="copilot_otel", name="Synthetic review", instance="local",
                        ), actor=Actor(type="tool", name=tool), kind="tool.started",
                        subject="Synthetic request", attributes={"tool": tool},
                    ), {"arguments": arguments})
                page.goto(base + "/#alerts")
                expect(page.locator(".alert-item")).to_have_count(1)
                if width < 760:
                    page.locator("#alerts-view-rules").click()
                namespace = page.locator('[data-rule-id="namespace-executable-mount"]')
                expect(namespace.get_by_role("checkbox")).not_to_be_checked()
                namespace.get_by_role("checkbox").check()
                expect(page.locator(".alert-item")).to_have_count(2)
                page.reload()
                if width < 760:
                    page.locator("#alerts-view-rules").click()
                expect(namespace.get_by_role("checkbox")).to_be_checked()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                assert not failures
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_workspace_roots_settings_round_trip(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (app, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                failures = []
                page.on("pageerror", lambda failure: failures.append(str(failure)))
                page.goto(base + "/#settings")
                page.get_by_role("tab", name="Recording", exact=True).click()
                roots = page.locator("#setting-workspace-roots")
                expect(roots).to_have_value("")
                roots.fill("relative/path")
                page.locator("#settings-save").click()
                expect(page.locator("#settings-error")).to_be_visible()
                assert app.state.store.preferences() is None
                roots.fill("/workspace/project/\n/tmp")
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                page.reload()
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-workspace-roots")).to_have_value(
                    "/workspace/project\n/tmp",
                )
                saved = app.state.store.preferences()
                assert saved["workspace_roots"] == ["/workspace/project", "/tmp"]
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                assert not failures
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_browser_brand_icon(settings, request, tmp_path, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from importlib.resources import files

    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base)
                brand = page.get_by_role("link", name="Sitrails home", exact=True)
                logo = brand.locator(".brand-mark")
                expect(logo).to_have_attribute("src", "/assets/sitrails.png")
                expect(logo).to_be_visible()
                assert logo.evaluate("image => image.complete && image.naturalWidth === 256")
                assert logo.bounding_box()["width"] == 32
                assert logo.bounding_box()["height"] == 32
                response = page.request.get(base + "/assets/sitrails.png")
                assert response.status == 200
                assert response.headers["content-type"].startswith("image/png")
                expected_logo = files("sitrails").joinpath("assets/sitrails.png").read_bytes()
                assert response.body() == expected_logo
                expect(page.locator('link[rel="icon"]')).to_have_attribute(
                    "href", "/assets/sitrails.png",
                )
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                brand.screenshot(path=str(tmp_path / f"brand-{width}.png"))
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_settings_tabs_accessibility_and_keyboard(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    sections = [
        ("Display", "display", "#setting-theme"),
        ("Recording", "recording", "#setting-redaction"),
        ("Updates", "updates", "#settings-check-updates"),
        ("Login", "login", "#login-enabled"),
        ("Forwarding", "forwarding", "#startup-s3_bucket"),
        ("Service", "service", "#startup-port"),
        ("Storage", "storage", "#purge-open"),
    ]
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#settings")
                tablist = page.get_by_role("tablist", name="Settings sections")
                expect(tablist.get_by_role("tab")).to_have_count(len(sections))

                def assert_selected(selected):
                    for name, slug, control in sections:
                        tab = tablist.get_by_role("tab", name=name, exact=True)
                        panel = page.locator(f"#settings-panel-{slug}")
                        expect(tab).to_have_id(f"settings-tab-{slug}")
                        expect(tab).to_have_attribute("aria-controls", f"settings-panel-{slug}")
                        expect(tab).to_have_attribute(
                            "aria-selected", "true" if name == selected else "false",
                        )
                        expect(tab).to_have_attribute("tabindex", "0" if name == selected else "-1")
                        expect(panel).to_have_attribute("role", "tabpanel")
                        expect(panel).to_have_attribute("aria-labelledby", f"settings-tab-{slug}")
                        if name == selected:
                            expect(panel).to_be_visible()
                            expect(page.locator(control)).to_be_visible()
                        else:
                            expect(panel).to_be_hidden()

                assert_selected("Display")
                for name, _, _ in sections:
                    tablist.get_by_role("tab", name=name, exact=True).click()
                    assert_selected(name)
                    if name in ("Display", "Recording"):
                        expect(page.locator("#settings-save")).to_be_visible()
                    else:
                        expect(page.locator("#settings-save")).to_be_hidden()
                    if name in ("Forwarding", "Service"):
                        for button in ("#startup-save", "#startup-discard", "#startup-restart"):
                            expect(page.locator(button)).to_be_visible()

                storage = tablist.get_by_role("tab", name="Storage", exact=True)
                storage.focus()
                for key, name in (
                    ("ArrowRight", "Display"), ("ArrowLeft", "Storage"),
                    ("Home", "Display"), ("ArrowRight", "Recording"),
                    ("End", "Storage"), ("ArrowLeft", "Service"),
                ):
                    page.keyboard.press(key)
                    assert_selected(name)
                    expect(tablist.get_by_role("tab", name=name, exact=True)).to_be_focused()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_settings_tabs_and_save_controls_remain_in_view(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#settings")
                tabs = page.get_by_role("tab")
                expect(tabs).to_have_count(7)
                if width == 390:
                    assert tabs.evaluate_all(
                        "tabs => new Set(tabs.map(tab => tab.getBoundingClientRect().top)).size > 1"
                    )

                section = page.locator("#settings-section")
                for name, actions in (
                    ("Recording", ["#settings-save"]),
                    ("Forwarding", ["#startup-save", "#startup-discard", "#startup-restart"]),
                    ("Service", ["#startup-save", "#startup-discard", "#startup-restart"]),
                ):
                    page.get_by_role("tab", name=name, exact=True).click()
                    for fraction in (0.5, 1):
                        scroll_top = section.evaluate(
                            "(section, fraction) => {"
                            "section.scrollTop = (section.scrollHeight - section.clientHeight)"
                            " * fraction; return section.scrollTop; }",
                            fraction,
                        )
                        assert scroll_top > 0
                        for item in [*tabs.all(), *(page.locator(action) for action in actions)]:
                            expect(item).to_be_visible()
                            assert item.evaluate(
                                """element => {
                                    const r = element.getBoundingClientRect();
                                    const container = document.getElementById("settings-section")
                                        .getBoundingClientRect();
                                    const hit = document.elementFromPoint(
                                        (r.left + r.right) / 2, (r.top + r.bottom) / 2
                                    );
                                    return r.left >= 0 && r.right <= innerWidth
                                        && r.top >= Math.max(0, container.top)
                                        && r.bottom <= Math.min(innerHeight, container.bottom)
                                        && (hit === element || element.contains(hit));
                                }"""
                            )
            finally:
                browser.close()


def test_compact_settings_forwarding_field_and_save_are_reachable(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 320, "height": 480})
                page.goto(base + "/#settings")
                page.get_by_role("tab", name="Forwarding", exact=True).click()
                expect(page.locator(".settings-startup-actions")).to_have_css("position", "static")
                field = page.locator("#startup-s3_bucket")
                expect(field).to_be_visible()
                expect(field).to_be_in_viewport(ratio=1)
                assert field.evaluate(
                    """element => {
                        const rect = element.getBoundingClientRect();
                        const hit = document.elementFromPoint(
                            (rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2
                        );
                        return hit === element || element.contains(hit);
                    }"""
                )
                save = page.get_by_role("button", name="Save startup changes", exact=True)
                save.scroll_into_view_if_needed()
                expect(save).to_be_visible()
                expect(save).to_be_in_viewport(ratio=1)
                assert save.evaluate(
                    """element => {
                        const rect = element.getBoundingClientRect();
                        const hit = document.elementFromPoint(
                            (rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2
                        );
                        return hit === element || element.contains(hit);
                    }"""
                )
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_settings_tabs_preserve_unsaved_preferences(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                writes = []
                page.on("request", lambda req: writes.append(req.url)
                        if req.method == "PUT" and req.url.endswith("/api/settings") else None)
                page.goto(base + "/#settings")
                original = page.request.get(base + "/api/settings").json()["preferences"]
                theme = "light" if original["theme"] == "dark" else "dark"
                page.locator("#setting-theme").select_option(theme)
                page.get_by_role("tab", name="Recording", exact=True).click()
                page.locator("#setting-experimental-secret-detection").check()
                page.get_by_role("tab", name="Updates", exact=True).click()
                page.get_by_role("tab", name="Display", exact=True).click()
                expect(page.locator("#setting-theme")).to_have_value(theme)
                assert not writes
                assert page.request.get(base + "/api/settings").json()["preferences"] == original
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-experimental-secret-detection")).to_be_checked()
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                saved = page.request.get(base + "/api/settings").json()["preferences"]
                assert saved["theme"] == theme
                assert saved["experimental_secret_detection_enabled"] is True
                assert len(writes) == 1
                page.reload()
                expect(page.locator("#setting-theme")).to_have_value(theme)
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-experimental-secret-detection")).to_be_checked()
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_cross_site_dashboard_link_opens_without_exposing_api(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        def origin_factory(port):
            app = FastAPI()

            @app.get("/")
            def index():
                return HTMLResponse(f'<a href="{base}">Open recorder</a>')

            return app

        with serve(origin_factory) as (_, source), sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                navigation = []
                page.on("request", lambda req: navigation.append(req.all_headers())
                        if req.url == base + "/" else None)
                page.goto(source.replace("127.0.0.1", "localhost"))
                assert page.evaluate(
                    """async url => {
                        try { return (await fetch(url)).status; }
                        catch { return "blocked"; }
                    }""",
                    base + "/api/status",
                ) == "blocked"
                with page.expect_navigation() as response:
                    page.get_by_role("link", name="Open recorder").click()
                assert response.value.status == 200
                assert navigation[0]["sec-fetch-site"] == "cross-site"
                assert navigation[0]["sec-fetch-dest"] == "document"
                expect(page.get_by_role("heading", name="Your AI, in the open.")).to_be_visible()
            finally:
                browser.close()


def test_initial_refresh_does_not_clear_open_settings_credentials(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    from sitrails.startup import StartupManager

    def factory(port):
        configured = replace(settings, port=port)
        startup = StartupManager(configured)
        startup.restart = lambda: None
        return create_app(configured, startup=startup)

    with serve(factory) as (_, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page()
            page.route(
                "**/api/s3-credentials",
                lambda route: route.fulfill(
                    json={"available": True, "stored": False},
                ),
            )
            page.add_init_script("""(() => {
                            const originalFetch = window.fetch;
                            window.fetch = (input, options) => {
                                if (typeof input === 'string' &&
                                    input.startsWith('/api/trails?') && !window.held) {
                                    window.held = true;
                                    return new Promise(resolve => {
                                        window.releaseInitialTrails = () =>
                                            resolve(originalFetch(input, options));
                                    });
                                }
                                return originalFetch(input, options);
                            };
                        })()""")
            page.goto(base)
            page.wait_for_function("() => typeof window.releaseInitialTrails === 'function'")
            page.get_by_role("button", name="Settings", exact=True).first.click()
            page.get_by_role("tab", name="Forwarding", exact=True).click()
            page.locator("#s3-access-key-id").fill("synthetic-access-id")
            page.evaluate("window.releaseInitialTrails()")
            expect(page.locator("#nav-settings")).to_be_enabled()
            expect(page.locator("#settings-section")).to_be_visible()
            expect(page.locator("#s3-access-key-id")).to_have_value("synthetic-access-id")
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_s3_save_and_restart_includes_unsaved_credentials(settings, request, width, monkeypatch):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    from sitrails.startup import StartupManager

    monkeypatch.setattr("sitrails.s3_forwarding.S3Forwarder.require_dependencies", lambda: None)

    def factory(port):
        configured = replace(settings, port=port, s3_profile="obsolete-profile")
        startup = StartupManager(configured)
        startup.restart = lambda: None
        return create_app(configured, startup=startup)

    with serve(factory) as (_, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(
                viewport={"width": width, "height": 844 if width == 390 else 1000}
            )
            credential_writes = []
            startup_writes = []
            fail_credentials = False
            page.on("request", lambda req: startup_writes.append(req.url)
                    if req.method == "PUT" and req.url.endswith("/api/startup-settings") else None)

            def assert_credential_error_unobscured():
                error = page.locator("#s3-credentials-error")
                expect(error).to_be_visible()
                expect(error).to_be_in_viewport(ratio=1)
                assert error.evaluate(
                    """element => {
                        const rect = element.getBoundingClientRect();
                        const section = document.getElementById("settings-section")
                            .getBoundingClientRect();
                        return rect.top >= section.top && rect.bottom <= section.bottom
                            && [0.1, 0.5, 0.9].every(fraction => {
                                const hit = document.elementFromPoint(
                                    (rect.left + rect.right) / 2,
                                    rect.top + rect.height * fraction
                                );
                                return hit === element || element.contains(hit);
                            });
                    }"""
                )

            def credentials_route(route):
                if route.request.method == "PUT":
                    if fail_credentials:
                        route.fulfill(status=503, json={"detail": "Keyring unavailable"})
                        return
                    credential_writes.append(route.request.post_data_json)
                route.fulfill(json={"available": True, "stored": bool(credential_writes)})

            page.route("**/api/s3-credentials", credentials_route)
            page.goto(base)
            page.get_by_role("button", name="Settings", exact=True).first.click()
            page.get_by_role("tab", name="Forwarding", exact=True).click()
            expect(page.locator("#startup-restart")).to_be_enabled()
            page.locator("#s3-access-key-id").fill("synthetic-access-id")
            page.get_by_role("tab", name="Service", exact=True).click()
            page.locator("#startup-save").click()
            expect(page.get_by_role("tab", name="Forwarding", exact=True)).to_have_attribute(
                "aria-selected", "true"
            )
            expect(page.locator("#s3-credentials-error")).to_contain_text("required")
            assert_credential_error_unobscured()
            assert not credential_writes
            assert not startup_writes
            page.get_by_role("tab", name="Service", exact=True).click()
            page.locator("#startup-restart").click()
            expect(page.get_by_role("tab", name="Forwarding", exact=True)).to_have_attribute(
                "aria-selected", "true"
            )
            expect(page.locator("#s3-credentials-error")).to_contain_text("required")
            assert_credential_error_unobscured()
            expect(page.locator("#restart-confirm-dialog")).not_to_be_visible()
            assert not credential_writes
            assert not startup_writes
            page.locator("#s3-secret-access-key").fill("synthetic-secret")
            page.locator("#startup-s3_bucket").fill("audit-test-bucket")
            page.locator("#s3-secret-access-key").press("Enter")
            expect(page.locator("#s3-keyring-status")).to_contain_text("Credentials stored")
            with httpx.Client(trust_env=False) as client:
                pending = client.get(base + "/api/settings").json()["startup"]["pending"]
            assert pending["s3_bucket"] == ""
            assert pending["s3_profile"] == "obsolete-profile"
            page.locator("#startup-restart").click()
            expect(page.locator("#restart-confirm-dialog")).to_be_visible()
            assert credential_writes == [{
                "access_key_id": "synthetic-access-id",
                "secret_access_key": "synthetic-secret", "session_token": "",
            }]
            expect(page.locator("#startup-s3_use_keyring")).to_be_checked()
            expect(page.locator("#startup-s3_profile")).to_have_value("")
            expect(page.locator("#s3-secret-access-key")).to_have_value("")
            with httpx.Client(trust_env=False) as client:
                pending = client.get(base + "/api/settings").json()["startup"]["pending"]
            assert pending["s3_use_keyring"] is True
            assert pending["s3_profile"] == ""
            assert pending["s3_bucket"] == "audit-test-bucket"
            page.locator("#restart-cancel").click()
            page.locator("#startup-s3_use_keyring").uncheck()
            page.locator("#startup-s3_profile").fill("explicit-profile")
            page.locator("#startup-save").click()
            expect(page.locator("#startup-save")).to_be_enabled()
            expect(page.locator("#startup-status")).to_contain_text("pending a restart")
            with httpx.Client(trust_env=False) as client:
                pending = client.get(base + "/api/settings").json()["startup"]["pending"]
            assert pending["s3_use_keyring"] is False
            assert pending["s3_profile"] == "explicit-profile"
            assert len(credential_writes) == 1
            writes_before_failure = len(startup_writes)
            fail_credentials = True
            page.locator("#s3-access-key-id").fill("replacement-access-id")
            page.locator("#s3-secret-access-key").fill("replacement-synthetic-secret")
            page.get_by_role("tab", name="Service", exact=True).click()
            page.locator("#startup-save").click()
            expect(page.get_by_role("tab", name="Forwarding", exact=True)).to_have_attribute(
                "aria-selected", "true"
            )
            expect(page.locator("#s3-credentials-error")).to_contain_text("failed")
            assert_credential_error_unobscured()
            expect(page.locator("#s3-secret-access-key")).to_have_value("")
            assert len(credential_writes) == 1
            assert len(startup_writes) == writes_before_failure
            page.locator("#s3-access-key-id").fill("replacement-access-id")
            page.locator("#s3-secret-access-key").fill("replacement-synthetic-secret")
            page.get_by_role("tab", name="Service", exact=True).click()
            page.locator("#startup-restart").click()
            expect(page.get_by_role("tab", name="Forwarding", exact=True)).to_have_attribute(
                "aria-selected", "true"
            )
            expect(page.locator("#s3-credentials-error")).to_contain_text("failed")
            assert_credential_error_unobscured()
            expect(page.locator("#restart-confirm-dialog")).not_to_be_visible()
            expect(page.locator("#startup-restart")).to_be_enabled()
            expect(page.locator("#s3-secret-access-key")).to_have_value("")
            assert len(credential_writes) == 1
            assert len(startup_writes) == writes_before_failure
            page.route("**/api/startup-settings", lambda route: route.fulfill(
                status=422, json={"detail": "Invalid startup settings"},
            ))
            page.locator("#startup-restart").click()
            expect(page.locator("#startup-error")).to_contain_text("Invalid startup settings")
            expect(page.locator("#restart-confirm-dialog")).not_to_be_visible()
            expect(page.locator("#startup-restart")).to_be_enabled()
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_settings_page_navigation_and_save(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#settings")
                expect(page.locator("#settings-section")).to_be_visible()
                expect(page.locator("#settings-title")).to_be_focused()
                expect(page.locator("#section-select")).to_have_value("settings")
                assert page.locator("dialog[open]").count() == 0
                page.locator("#setting-theme").select_option("dark")
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-redaction")).to_be_checked()
                expect(page.locator("#setting-experimental-secret-detection")).to_be_enabled()
                expect(page.locator("#setting-experimental-secret-detection")).not_to_be_checked()
                description = page.locator("#experimental-secret-detection-description")
                expect(description).to_contain_text("Recognized credential formats still alert")
                expect(description).to_contain_text("without deleting evidence or review status")
                expect(description).to_contain_text("missing history cannot be reconstructed")
                expect(description).to_contain_text("outbound S3 sanitization are unchanged")
                page.locator("#setting-experimental-secret-detection").check()
                page.locator("#setting-redaction").uncheck()
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                expect(page.locator("#settings-section")).to_be_visible()
                page.locator("#settings-close").click()
                expect(page.locator("#settings-section")).not_to_be_visible()
                page.go_back()
                expect(page.locator("#settings-section")).to_be_visible()
                page.reload()
                expect(page.locator("#settings-section")).to_be_visible()
                expect(page.locator("#setting-theme")).to_have_value("dark")
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-redaction")).not_to_be_checked()
                expect(page.locator("#setting-experimental-secret-detection")).to_be_checked()
                assert page.request.get(base + "/api/settings").json()["preferences"][
                    "experimental_secret_detection_enabled"
                ] is True
                page.locator("#setting-experimental-secret-detection").uncheck()
                page.locator("#settings-save").click()
                expect(page.locator("#settings-save")).to_be_enabled()
                assert page.request.get(base + "/api/settings").json()["preferences"][
                    "experimental_secret_detection_enabled"
                ] is False
                expect(page.locator("#local-redaction-warning")).to_contain_text(
                    "S3 forwarding remains redacted",
                )
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_experimental_setting_is_safe_with_older_capabilities(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                submitted = []

                def settings_route(route):
                    if route.request.method == "PUT":
                        submitted.append(route.request.post_data_json)
                        route.continue_()
                    else:
                        response = route.fetch()
                        data = response.json()
                        data["capabilities"].pop("experimental_secret_detection_enabled", None)
                        data["preferences"].pop("experimental_secret_detection_enabled", None)
                        route.fulfill(response=response, json=data)

                page.route("**/api/settings", settings_route)
                page.goto(base + "/#settings")
                page.get_by_role("tab", name="Recording", exact=True).click()
                expect(page.locator("#setting-experimental-secret-detection")).to_be_disabled()
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                assert "experimental_secret_detection_enabled" not in submitted[0]
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_experimental_setting_filters_historical_alerts_in_browser(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from uuid import uuid4

    from playwright.sync_api import expect, sync_playwright

    from sitrails.models import Actor, Event, Source
    from sitrails.storage import Store

    store = Store(settings.home)
    store.save_preferences({"experimental_secret_detection_enabled": True})
    for content in (
        "password=synthetic-unclassified-secret",
        "ghp_syntheticBrowserKnownSecret123456789",
    ):
        store.append(Event(
            trail_id=uuid4(), source=Source(type="test", name="Test", instance="local"),
            actor=Actor(type="agent", name="Test"), kind="model.request",
            subject="Synthetic input",
        ), {"content": content})
    store.scan_threats()
    with store.connection() as db:
        original_alerts = db.execute(
            "SELECT alert_id, status FROM threat_alerts ORDER BY alert_id"
        ).fetchall()
    assert len(original_alerts) == 2
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#alerts")
                expect(page.locator(".alert-item")).to_have_count(2)
                page.goto(base + "/#settings")
                page.get_by_role("tab", name="Recording", exact=True).click()
                page.locator("#setting-experimental-secret-detection").uncheck()
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                page.goto(base + "/#alerts")
                expect(page.locator(".alert-item")).to_have_count(1)
                expect(page.locator(".alert-severity")).to_have_text("HIGH")
                with store.connection() as db:
                    after = db.execute(
                        "SELECT alert_id, status FROM threat_alerts ORDER BY alert_id"
                    ).fetchall()
                assert [tuple(row) for row in after] == [tuple(row) for row in original_alerts]
                page.goto(base + "/#settings")
                page.get_by_role("tab", name="Recording", exact=True).click()
                page.locator("#setting-experimental-secret-detection").check()
                page.locator("#settings-save").click()
                expect(page.locator("#settings-saved")).to_be_visible()
                page.goto(base + "/#alerts")
                expect(page.locator(".alert-item")).to_have_count(2)
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
@pytest.mark.parametrize("redaction_enabled", [True, False])
def test_historical_raw_payload_is_labeled_after_redaction_reenabled(
    settings, request, width, redaction_enabled,
):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from uuid import uuid4

    from playwright.sync_api import expect, sync_playwright

    from sitrails.models import Actor, Event, Source

    secret = "ghp_syntheticHistoricalRawBrowser123456789"

    def factory(port):
        app = create_app(replace(settings, port=port))
        store = app.state.store
        store.save_preferences({"redaction_enabled": False})
        event = Event(trail_id=uuid4(), kind="model.request", subject="Raw local fixture",
                      source=Source(type="fixture", name="Fixture", instance="local"),
                      actor=Actor(type="human", name="Fixture"))
        store.append(event, {"password": secret})
        store.save_preferences({"redaction_enabled": redaction_enabled})
        store.scan_threats()
        return app

    with serve(factory) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#alerts")
                page.locator(".alert-details > summary").first.click()
                heading = page.get_by_role("heading", name="Unredacted recorded payload")
                expect(heading).to_be_visible()
                expect(page.locator(".alert-recorded-evidence pre")).to_contain_text(secret)
                preview = page.locator(".alert-captured-secret")
                captured_value = preview.get_by_role("textbox", name="Captured value")
                context = page.locator(".alert-secret-metadata")
                if redaction_enabled:
                    expect(preview).not_to_contain_text(secret)
                    expect(captured_value).to_have_count(0)
                    expect(context).not_to_contain_text(secret)
                else:
                    expect(captured_value).to_have_value(secret)
                    expect(context).to_contain_text(secret)
                    expect(context).not_to_contain_text("[REDACTED]")
                    assert preview.locator(".alert-secret-toggle").count() == 0
                    expect(page.locator(".alert-capture-explanation")).not_to_have_attribute(
                        "open", "",
                    )
                preferences = page.request.get(base + "/api/settings").json()["preferences"]
                updated = page.request.put(base + "/api/settings", data={
                    **preferences, "redaction_enabled": not redaction_enabled,
                })
                assert updated.status == 200
                page.locator("#alerts-refresh").click()
                if redaction_enabled:
                    expect(captured_value).to_have_value(secret)
                else:
                    expect(captured_value).to_have_count(0)
                    expect(preview.locator(".alert-secret-toggle")).to_have_count(1)
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_s3_forwarding_health_messages_and_refresh(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 1000})
                report = {"enabled": False}
                unavailable = False

                def status_route(route):
                    if unavailable:
                        route.abort()
                        return
                    response = route.fetch()
                    route.fulfill(json={**response.json(), "s3_forwarding": report})

                page.route("**/api/status", status_route)
                page.goto(base)
                cases = [
                    ({"enabled": False}, "Forwarding is disabled"),
                    ({"enabled": True, "pending_events": 42, "last_error": None},
                     "42 events pending. No upload error reported"),
                    ({"enabled": True, "pending_events": 0, "last_error": None},
                     "Forwarding up to date"),
                    ({"enabled": True, "pending_events": 42,
                      "last_error": "KeyringUnavailable"},
                     "Forwarding blocked: System-keyring credentials are missing"),
                    ({"enabled": True, "pending_events": 42, "last_error": "ProfileNotFound"},
                     "Forwarding blocked: The configured AWS profile was not found"),
                    ({"enabled": True, "pending_events": 42, "last_error": "ClientError"},
                     "Forwarding blocked: Upload error: ClientError"),
                ]
                for case_report, message in cases:
                    report = case_report
                    page.get_by_role("button", name="Settings", exact=True).first.click()
                    page.get_by_role("tab", name="Forwarding", exact=True).click()
                    expect(page.locator("#forwarding-health")).to_contain_text(message)
                    page.locator("#settings-close").click()
                page.get_by_role("button", name="Settings", exact=True).first.click()
                page.get_by_role("tab", name="Forwarding", exact=True).click()
                expect(page.locator("#forwarding-health")).to_contain_text("ClientError")
                page.locator("#startup-s3_bucket").fill("unsaved-test-bucket")
                report = {"enabled": True, "pending_events": 0, "last_error": None}
                expect(page.locator("#forwarding-health")).to_contain_text(
                    "Forwarding up to date", timeout=10000,
                )
                expect(page.locator("#startup-s3_bucket")).to_have_value("unsaved-test-bucket")
                unavailable = True
                expect(page.locator("#forwarding-health")).to_contain_text(
                    "Forwarding status unavailable", timeout=10000,
                )
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            finally:
                browser.close()


def test_gui_critical_path_and_xss(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    def upstream(request):
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "fixture-model"}]})
        return httpx.Response(
            200,
            json={
                "model": "fixture-model",
                "id": "fixture",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": '<img src=x onerror="window.exploited=true">Observed output',
                            "password": "synthetic-browser-secret",
                            "tool_calls": [
                                {
                                    "id": "call1",
                                    "type": "function",
                                    "function": {
                                        "name": "read_file",
                                        "arguments": '{"path":"auth.py"}',
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {"total_tokens": 13},
            },
        )

    with serve(
        lambda port: create_app(replace(settings, port=port), httpx.MockTransport(upstream))
    ) as (_, base):
        with httpx.Client(trust_env=False) as client:
            response = client.post(
                base + "/v1/chat/completions",
                json={
                    "model": "fixture-model",
                    "messages": [{"role": "user", "content": "Inspect auth"}],
                    "tools": [
                        {
                            "type": "function",
                            "function": {
                                "name": "read_file",
                                "description": "Read source code from the workspace",
                                "parameters": {"type": "object"},
                            },
                        }
                    ],
                },
            )
        assert response.status_code == 200
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                errors = []
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.goto(base)
                expect(page.locator("#recording")).to_have_text("Recording")
                expect(page.locator(".trail-card")).to_have_count(1)
                page.locator(".trail-card").click()
                expect(page.locator(".event-button")).to_have_count(3)
                page.locator(".event-button").nth(1).click()
                expect(page.locator("#inspector-content")).to_contain_text("Observed output")
                expect(page.locator("#inspector-content")).to_contain_text("sensitive_field: 1")
                expect(page.locator("#inspector-content")).not_to_contain_text(
                    "synthetic-browser-secret"
                )
                assert page.locator("#inspector-content img").count() == 0
                assert page.evaluate("window.exploited") is None
                page.get_by_role("tab", name="Relationships").click()
                expect(page.locator(".graph-node")).to_have_count(3)
                page.locator(".graph-node").nth(2).click()
                expect(page.locator("#inspector-content")).to_contain_text("tool.declared")
                page.locator("#query").fill("model:no-match")
                page.get_by_role("button", name="Search", exact=True).click()
                expect(page.locator(".trail-card")).to_have_count(0)
                page.locator("#query").fill("tool:read_file")
                page.get_by_role("button", name="Search", exact=True).click()
                expect(page.locator(".trail-card")).to_have_count(1)
                with page.expect_download() as download:
                    page.locator("#export").click()
                assert download.value.suggested_filename.endswith(".json")
                page.locator("#nav-agent-glass").click()
                expect(page.locator(".glass-pane")).to_have_count(1)
                expect(page.locator(".glass-input")).to_contain_text("Inspect auth")
                expect(page.locator(".glass-descriptions")).to_contain_text(
                    "Read source code from the workspace"
                )
                expect(page.locator(".glass-response")).to_contain_text("Observed output")
                expect(page.locator(".glass-pane")).not_to_contain_text("fixture-model")
                stream = page.locator(".glass-stream")
                stream.evaluate(
                    """(element) => {
                        element.style.minHeight = '0';
                        element.style.height = '80px';
                        element.scrollTop = 0;
                        element.dispatchEvent(new Event('scroll'));
                    }"""
                )
                expect(page.get_by_role("button", name="follow output")).to_be_visible()
                page.wait_for_timeout(700)
                assert stream.evaluate("(element) => element.scrollTop") == 0
                page.evaluate(
                    """async () => {
                        await fetch('/v1/chat/completions', {
                          method: 'POST',
                          headers: {'content-type': 'application/json'},
                          body: JSON.stringify({
                            model: 'fixture-model',
                            messages: [{role: 'user', content: 'Second turn'}]
                          })
                        });
                    }"""
                )
                expect(page.locator(".glass-turn")).to_have_count(2)
                assert stream.evaluate("(element) => element.scrollTop") == 0
                page.get_by_role("button", name="follow output").click()
                assert stream.evaluate(
                    "(element) => element.scrollHeight - element.clientHeight - element.scrollTop"
                ) <= 1
                with page.expect_download() as glass_download:
                    page.get_by_role("button", name="Save JSONL").click()
                assert glass_download.value.suggested_filename.endswith(".jsonl")
                page.locator(".recording-panel > summary").click()
                expect(page.locator("#transparency")).to_contain_text("Not observing")
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert not errors
            finally:
                browser.close()


def test_refresh_reuses_unchanged_focus_and_prevents_overlapping_requests(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from uuid import uuid4

    from playwright.sync_api import expect, sync_playwright

    from sitrails.models import Actor, Event, Source
    from sitrails.storage import Store

    store = Store(settings.home)
    trail = uuid4()

    def append_metric(subject):
        store.append(Event(
            trail_id=trail, source=Source(type="copilot_otel", name="Metrics", instance="local"),
            actor=Actor(type="system", name="Metrics"), kind="metric.reported", subject=subject,
        ))

    append_metric("First metric")
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 1000})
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
                failures = []
                page.on("pageerror", lambda failure: failures.append(str(failure)))
                page.goto(base)
                page.locator(".trail-card").click()
                expect(page.locator(".event-button")).to_have_count(1)
                page.wait_for_load_state("networkidle")
                focus_requests = []
                page.on("request", lambda item: focus_requests.append(item.url)
                        if f"/api/trails/{trail}/turns?" in item.url
                        or f"/api/trails/{trail}/events?" in item.url else None)
                page.evaluate("() => window.refreshTick()")
                assert not focus_requests
                append_metric("Second metric")
                page.evaluate("() => window.refreshTick()")
                expect(page.locator(".event-button")).to_have_count(2)
                page.wait_for_load_state("networkidle")
                assert len(focus_requests) == 2
                with page.expect_response(lambda item: f"/api/trails/{trail}/events?" in item.url):
                    page.locator("#refresh").click()
                page.wait_for_load_state("networkidle")
                page.evaluate("() => window.refreshTick()")
                assert len(focus_requests) == 4

                held = []
                page.route("**/api/status", lambda route: held.append(route))
                with page.expect_request("**/api/status"):
                    page.evaluate("() => {void window.refreshTick();}")
                page.evaluate("""() => {
                    for (let index = 0; index < 4; index++) void window.refreshTick();
                }""")
                assert len(held) == 1
                page.locator("#refresh").click()
                held[0].continue_()
                page.unroute("**/api/status")
                page.evaluate("() => window.refreshTick()")
                page.wait_for_load_state("networkidle")
                assert len(focus_requests) == 6

                page.locator("#relative-window").fill("-24h")
                with page.expect_response(lambda item: f"/api/trails/{trail}/events?" in item.url):
                    page.locator("#window-form").evaluate("form => form.requestSubmit()")
                page.wait_for_load_state("networkidle")
                count = len(focus_requests)
                page.evaluate("() => window.refreshTick()")
                assert len(focus_requests) == count + 2
                page.route(
                    "**/api/status",
                    lambda route: route.fulfill(status=503, json={"detail": "Synthetic failure"}),
                    times=1,
                )
                page.evaluate("() => window.refreshTick()")
                expect(page.locator("#error")).to_have_text("Synthetic failure")
                page.wait_for_load_state("networkidle")
                page.evaluate("() => window.refreshTick()")
                expect(page.locator("#error")).to_be_hidden()
                assert not failures
            finally:
                browser.close()


def test_passive_gui_disclosure_and_incremental_polling(settings, request, tmp_path, monkeypatch):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    import json
    from uuid import uuid4

    from playwright.sync_api import expect, sync_playwright
    from test_copilot import native_document, native_request, write_log

    directory = tmp_path / "workspace/chatSessions"
    monkeypatch.setattr("sitrails.native_tail.MAX_SCALAR_BYTES", 512)
    monkeypatch.setattr("sitrails.app.IDLE_POLL_SECONDS", 0.1)
    directory.mkdir(parents=True)
    source = directory / f"{uuid4()}.jsonl"
    original = [{"kind": 0, "v": native_document()}]
    write_log(source, original)

    def upstream(request):
        raise AssertionError("Passive browser test must not contact a model server")

    with serve(
        lambda port: create_app(
            replace(settings, port=port, copilot_sessions=directory, proxy_enabled=False),
            httpx.MockTransport(upstream),
        )
    ) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                expect(page.locator("#recording")).to_have_text("Watching Copilot")
                expect(page.locator("#capture-source")).to_have_text("Copilot")
                expect(page.locator("#base-url")).to_be_hidden()
                page.locator(".trail-card").click()
                expect(page.locator(".event-button")).to_have_count(3)
                expect(page.locator(".trail-agent")).to_contain_text("Session-reported")
                page.locator(".event-button").nth(1).click()
                expect(page.locator("#inspector-content")).to_contain_text("reported · 100%")
                expect(page.locator("#inspector-content")).to_contain_text("<img src=x")
                assert page.locator("#inspector-content img").count() == 0
                page.locator(".recording-panel > summary").click()
                expect(page.locator("#transparency")).to_contain_text(str(directory))
                expect(page.locator("#transparency")).to_contain_text("No routing changes")
                second = native_request()
                second["requestId"] = "request-2"
                second["timestamp"] += 5000
                second["modelState"]["completedAt"] += 5000
                with source.open("a") as handle:
                    handle.write(json.dumps({"kind": 2, "k": ["requests"], "v": [second]}) + "\n")
                # No API rescan: collector polling plus UI refresh must reveal the new turn.
                expect(page.locator("#detail-summary")).to_contain_text("2 requests", timeout=12000)
                expect(page.locator(".event-button")).to_have_count(6, timeout=12000)
                oversized = native_request()
                oversized["requestId"] = "request-3"
                oversized["message"]["text"] = "synthetic oversize " * 64
                with source.open("a") as handle:
                    handle.write(json.dumps({
                        "kind": 2, "k": ["requests"], "v": [oversized],
                    }) + "\n")
                expect(page.locator("#recording")).to_have_text(
                    "Recording with coverage gaps", timeout=12000
                )
                expect(page.locator("#transparency")).to_contain_text("native capture gaps")
                assert "offline" not in page.locator("#recording-dot").get_attribute("class")
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                source.write_text("bad completed record with synthetic-secret\n")
                expect(page.locator("#recording")).to_have_text("Recording degraded", timeout=12000)
                expect(page.locator("#transparency")).to_contain_text("Malformed complete JSONL")
                expect(page.locator("#transparency")).not_to_contain_text("synthetic-secret")
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            finally:
                browser.close()


def test_passive_gui_refreshes_fully_loaded_large_trails(settings, request, tmp_path, monkeypatch):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    import json
    from uuid import uuid4

    from playwright.sync_api import expect, sync_playwright
    from test_copilot import native_document, native_request, write_log

    directory = tmp_path / "workspace/chatSessions"
    monkeypatch.setattr("sitrails.app.IDLE_POLL_SECONDS", 0.1)
    directory.mkdir(parents=True)
    source = directory / f"{uuid4()}.jsonl"
    requests = []
    for i in range(175):
        turn = native_request()
        turn["requestId"] = f"request-{i}"
        turn["timestamp"] += i * 5000
        turn["modelState"]["completedAt"] += i * 5000
        requests.append(turn)
    write_log(source, [{"kind": 0, "v": native_document(requests)}])
    with serve(
        lambda port: create_app(
            replace(
                settings,
                port=port,
                copilot_sessions=directory,
                proxy_enabled=False,
                capture_content=False,
            )
        )
    ) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page()
                page.goto(base)
                expect(page.locator("#transparency")).to_contain_text("watching", timeout=30000)
                page.locator(".trail-card").click()
                expect(page.locator(".event-button")).to_have_count(25)
                expect(page.locator("#detail-summary")).to_contain_text(
                    "175 requests", timeout=12000
                )
                expect(page.locator("#event-range")).to_contain_text("/ 525", timeout=12000)
                page.locator("#event-jump").fill("501")
                page.locator("#event-jump-form button").click()
                expect(page.locator("#event-range")).to_contain_text("501–525 / 525")
                expect(page.locator(".event-button")).to_have_count(25)
                new = native_request()
                new["requestId"] = "new-request"
                new["timestamp"] += 180 * 5000
                new["modelState"]["completedAt"] += 180 * 5000
                with source.open("a") as handle:
                    handle.write(json.dumps({"kind": 2, "k": ["requests"], "v": [new]}) + "\n")
                expect(page.locator("#detail-summary")).to_contain_text(
                    "176 requests", timeout=12000
                )
                expect(page.locator("#event-range")).to_contain_text("/ 528", timeout=12000)
                page.locator("#event-last").click()
                expect(page.locator(".event-button")).to_have_count(3)
                assert page.evaluate(
                    "document.documentElement.scrollHeight <= window.innerHeight + 1"
                )
            finally:
                browser.close()


def test_automatic_discovery_gui_finds_new_activity(settings, request, tmp_path, monkeypatch):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    import os
    import time

    from playwright.sync_api import expect, sync_playwright
    from test_copilot import sdk_records, write_log

    root = tmp_path / "known-sdk-store"
    root.mkdir()
    archive = root / "archived"
    archive.mkdir()
    (archive / "events.jsonl").write_text("This archive must not be read")
    old = time.time() - 600
    os.utime(archive / "events.jsonl", (old, old))
    monkeypatch.setattr("sitrails.collector.discovery_roots", lambda: [root])
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: tmp_path)
    monkeypatch.setattr("sitrails.app.IDLE_POLL_SECONDS", 0.1)
    with serve(
        lambda port: create_app(
            replace(
                settings,
                port=port,
                copilot_auto_discover=True,
                proxy_enabled=False,
                capture_content=False,
            )
        )
    ) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page()
                page.goto(base)
                expect(page.locator("#recording")).to_have_text("Discovering AI activity")
                expect(page.locator(".trail-card")).to_have_count(0)
                page.locator(".recording-panel > summary").click()
                expect(page.locator("#transparency")).to_contain_text("Automatic Copilot discovery")
                expect(page.locator("#transparency")).to_contain_text("No source selection")
                source = root / "brand-new-session"
                source.mkdir()
                write_log(source / "events.jsonl", sdk_records())
                expect(page.locator(".trail-card")).to_have_count(1, timeout=12000)
                expect(page.locator("#recording")).to_have_text("Watching Copilot")
                expect(page.locator("#transparency")).to_contain_text(str(source))
                expect(page.locator("#transparency")).to_contain_text("Body capture disabled")
                expect(page.locator("#base-url")).to_be_hidden()
                page.locator(".trail-card").click()
                expect(page.locator(".event-button")).to_have_count(4)
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            finally:
                browser.close()


def test_gui_recovers_original_metadata_payload(settings, request, sdk_source):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    from sitrails.collector import CopilotCollector
    from sitrails.storage import Store

    CopilotCollector(sdk_source, Store(settings.home), False, settings.max_body_bytes).scan()
    with serve(
        lambda port: create_app(
            replace(
                settings,
                port=port,
                proxy_enabled=False,
                copilot_sessions=sdk_source,
            )
        )
    ) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page()
                page.goto(base)
                expect(page.locator("#content-mode")).to_have_text("PAYLOADS ON · REDACTED")
                page.locator(".trail-card").click()
                page.locator(".event-button").nth(0).click()
                expect(page.locator("#inspector-content")).to_contain_text("Payload recovered")
                expect(page.locator("#inspector-content")).to_contain_text("Hello [REDACTED]")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1440, 390])
@pytest.mark.parametrize("probe_failed", [False, True])
def test_gui_eva_lineage_and_uncaptured_endpoint(
    settings, request, eva_db, tmp_path, width, probe_failed,
):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    import re

    from playwright.sync_api import expect, sync_playwright

    def upstream(request):
        if probe_failed:
            raise httpx.ConnectTimeout("synthetic optional endpoint timeout")
        if request.url.port == 8080:
            return httpx.Response(200, json={"data": [{"id": "other-server"}]})
        raise httpx.ConnectError("LM Studio is stopped")

    with serve(
        lambda port: create_app(
            replace(
                settings,
                port=port,
                proxy_enabled=False,
                eva_enabled=True,
                eva_db=eva_db,
                lmstudio_enabled=True,
            ),
            httpx.MockTransport(upstream),
        )
    ) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base)
                status = page.request.get(base + "/api/status").json()
                assert status["degraded"] is False
                assert not any("LM Studio" in item for item in status["observing"])
                expect(page.locator("#recording")).not_to_have_text("Recording degraded")
                expect(page.locator("#capture-source")).not_to_contain_text("LM Studio")
                expect(page.locator("#coverage-gap")).not_to_be_visible()
                expect(page.locator(".recording-details #coverage-gap")).to_have_count(1)
                page.locator(".recording-panel > summary").click()
                expect(page.locator("#coverage-gap")).to_be_visible()
                expect(page.locator("#coverage-gap")).to_contain_text("Not monitoring")
                if probe_failed:
                    expect(page.locator("#coverage-gap")).to_contain_text("discovery probe failed")
                    for port in (1234, 8080, 11434):
                        expect(page.locator("#coverage-gap")).to_contain_text(f"127.0.0.1:{port}")
                else:
                    expect(page.locator("#coverage-gap")).to_contain_text("traffic not captured")
                expect(page.locator("#transparency .redacted")).to_have_count(0)
                page.locator("#coverage-gap").scroll_into_view_if_needed()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                page.screenshot(path=str(tmp_path / f"endpoints-{width}-{probe_failed}.png"))
                page.locator(".recording-panel > summary").click()
                expect(page.locator("#coverage-gap")).not_to_be_visible()
                page.set_viewport_size({"width": 1440, "height": 900})
                expect(page.locator("#content-mode")).to_have_text("PAYLOADS ON · REDACTED")
                page.get_by_role(
                    "button", name=re.compile("Inspect Trail: Memory: concise")
                ).click()
                page.locator(".event-button").click()
                expect(page.locator("#inspector-content")).to_contain_text("concise answers")
                page.locator("#inspector-content").get_by_role(
                    "button",
                    name=re.compile("See origin"),
                ).click()
                expect(page.locator("#detail-title")).to_contain_text("Remember this preference")
                expect(page.locator("#inspector-content")).to_contain_text(
                    "Remember this preference"
                )
                expect(page.locator("#inspector-content")).not_to_contain_text(
                    "synthetic-eva-secret"
                )
                page.locator("#back-trail").click()
                expect(page.locator("#detail-title")).to_contain_text("Memory: concise")
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            finally:
                browser.close()


def test_named_trail_filters_sorting_and_reset(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright
    from test_trail_organization import imported_trail

    from sitrails.storage import Store

    store = Store(settings.home)
    imported_trail(store, "Zulu task\nMore context", offset=0, extra=2, agent="Copilot agent")
    imported_trail(
        store,
        "Alpha task",
        offset=1,
        source="eva_sqlite",
        agent="EVA",
        model="eva-model",
        status="error",
    )
    imported_trail(
        store,
        "<img src=x onerror=alert(1)>Beta task",
        offset=2,
        source="eva_sqlite",
        agent="EVA",
        model="eva-model",
        status="ok",
    )
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                expect(page.locator(".trail-card")).to_have_count(3)
                expect(page.locator(".trail-title").first).to_contain_text("Beta task")
                assert page.locator(".trail-card img").count() == 0
                page.locator("#sort-trails").select_option("name:asc")
                expect(page.locator(".trail-title").nth(1)).to_have_text("Alpha task")
                page.locator("#source-filter").select_option("eva_sqlite")
                expect(page.locator(".trail-card")).to_have_count(2)
                page.locator("#status-filter").select_option("error")
                expect(page.locator(".trail-card")).to_have_count(1)
                expect(page.locator(".trail-title")).to_have_text("Alpha task")
                page.locator(".advanced-filters > summary").click()
                page.locator("#model-filter").select_option("eva-model")
                page.locator("#agent-filter").select_option("EVA")
                page.locator(".trail-card").click()
                expect(page.locator("#detail-title")).to_have_text("Alpha task")
                expect(page.locator("#name-origin")).to_contain_text("first recorded input")
                page.locator("#name-origin button").click()
                expect(page.locator("#inspector-content")).to_contain_text("Alpha task")
                page.locator("#refresh").click()
                expect(page.locator(".trail-card")).to_have_count(1)
                assert page.locator("#sort-trails").input_value() == "name:asc"
                page.locator("#reset-filters").click()
                expect(page.locator(".trail-card")).to_have_count(3)
                assert page.locator("#sort-trails").input_value() == "recent:desc"
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_model_inspection_dialog_scans_and_opens_trail(settings, request, tmp_path, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    pytest.importorskip("gguf_radar", reason="Install the sitrails[radar] extra")
    from gguf_radar.cdr import build_benign_zip_overlay, build_test_gguf
    from playwright.sync_api import expect, sync_playwright

    model = build_test_gguf(tmp_path / "Overlay Fixture.gguf",
                            trailing_overlay_bytes=build_benign_zip_overlay())
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base)
                if width <= 760:
                    page.locator("#section-select").select_option("gguf-radar")
                else:
                    page.locator("#nav-gguf-radar").click()
                scanner = page.locator("#gguf-radar-section")
                expect(scanner).to_be_visible()
                expect(scanner.get_by_role("link", name="Root0ne/gguf-radar")).to_have_attribute(
                    "href", "https://github.com/Root0ne/gguf-radar")
                expect(page.locator("#model-inspection-availability")).to_contain_text("GGUF Radar")
                expect(page.locator("#model-inspection-link")).to_be_disabled()
                page.locator("#model-inspection-path").fill("relative.gguf")
                page.locator("#model-inspection-start").click()
                expect(page.locator("#model-inspection-error")).to_contain_text("absolute path")
                page.locator("#model-inspection-path").fill(str(model.resolve()))
                page.locator("#model-inspection-start").click()
                result = page.locator("#model-inspection-result")
                expect(result.locator(".model-verdict")).to_have_text("MALICIOUS", timeout=60000)
                expect(result).to_contain_text("not a safety guarantee")
                result.get_by_role("button", name="Review evidence").click()
                evidence = page.locator("#model-inspection-evidence")
                expect(evidence).to_contain_text("ZIP", timeout=10000)
                assert page.evaluate(
                    "(() => { const d = document.getElementById('gguf-radar-section');"
                    " return d.scrollWidth <= d.clientWidth + 1; })()"
                )
                trail_id = httpx.get(base + "/api/model-inspections").json()["job"]["trail_id"]
                page.locator("#model-inspection-open").click()
                expect(scanner).to_be_hidden()
                expect(page.locator("#detail-id")).to_have_text(trail_id)
                expect(page.locator("#detail-title")).to_have_text(
                    "Model inspection: Overlay Fixture.gguf")
                expect(page.locator(".trail-icon.inspection")).to_have_count(1)
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_model_inspection_folder_progress_and_results(settings, request, tmp_path, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    pytest.importorskip("gguf_radar", reason="Install the sitrails[radar] extra")
    from gguf_radar.cdr import build_benign_zip_overlay, build_test_gguf
    from playwright.sync_api import expect, sync_playwright

    folder = tmp_path / "models"
    nested = folder / "nested"
    nested.mkdir(parents=True)
    build_test_gguf(folder / "first.gguf", trailing_overlay_bytes=build_benign_zip_overlay())
    build_test_gguf(nested / "second.gguf")
    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base)
                if width <= 760:
                    page.locator("#section-select").select_option("gguf-radar")
                else:
                    page.locator("#nav-gguf-radar").click()
                page.locator("#model-inspection-path").fill(str(folder.resolve()))
                page.locator("#model-inspection-parallelism").fill("2")
                page.locator("#model-inspection-start").click()
                result = page.locator("#model-inspection-result")
                expect(result).to_contain_text("2 of 2 models", timeout=60000)
                expect(result.locator("progress")).to_have_attribute("value", "2")
                expect(result.locator(".model-inspection-result-link")).to_have_count(2)
                result.get_by_role("button", name="Review evidence").click()
                expect(page.locator("#model-inspection-evidence")).to_contain_text("ZIP")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                result.locator(".model-inspection-result-link").first.click()
                expect(page.locator("#gguf-radar-section")).to_be_hidden()
                expect(page.locator("#detail-title")).to_contain_text("Model inspection:")
            finally:
                browser.close()


@pytest.mark.parametrize("mode", ["redacted", "unredacted", "metadata"])
@pytest.mark.parametrize("width", [1540, 390])
def test_model_inspection_evidence_uses_recorded_payload(
    settings, request, tmp_path, width, mode,
):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright
    from test_model_inspection import (
        SYNTHETIC_TOKEN,
        fake_runner,
        finding,
        radar_report,
        use_runner,
    )

    model = tmp_path / "synthetic.gguf"
    model.write_bytes(b"GGUF")
    with serve(lambda port: create_app(replace(settings, port=port))) as (app, base):
        use_runner(app, fake_runner(lambda path: radar_report(path, "SUSPICIOUS", [{
            **finding(f"Authorization: token {SYNTHETIC_TOKEN}"),
            "category": "conditional_logic_bomb",
            "trigger_literals": ["synthetic-trigger"],
            "absent_literals": ["synthetic-exclusion"],
            "branch_text": f"Synthetic branch output: {SYNTHETIC_TOKEN}",
        }, {
            **finding(""),
            "category": "conditional_logic_bomb",
            "trigger_literals": [],
            "absent_literals": [],
            "branch_text": "",
        }])))
        if mode != "redacted":
            preferences = httpx.get(base + "/api/settings").json()["preferences"]
            if mode == "metadata":
                preferences["capture_content"] = False
            else:
                preferences["redaction_enabled"] = False
            assert httpx.put(base + "/api/settings", json=preferences).status_code == 200
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                errors = []
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.goto(base + "/#gguf-radar")
                page.locator("#model-inspection-path").fill(str(model))
                page.locator("#model-inspection-start").click()
                result = page.locator("#model-inspection-result")
                expect(result.locator(".model-verdict")).to_have_text("SUSPICIOUS")
                result.get_by_role("button", name="Review evidence").click()
                evidence = page.locator("#model-inspection-evidence")
                if mode == "metadata":
                    expect(evidence).to_contain_text("metadata-only recording")
                    expect(evidence).not_to_contain_text("Synthetic finding")
                    expect(evidence).not_to_contain_text("synthetic-trigger")
                elif mode == "unredacted":
                    expect(evidence).to_contain_text("unredacted sensitive text")
                    expect(evidence).to_contain_text(SYNTHETIC_TOKEN)
                else:
                    expect(evidence).to_contain_text("Synthetic finding")
                    expect(evidence).not_to_contain_text(SYNTHETIC_TOKEN)
                    expect(evidence).to_contain_text("[REDACTED]")
                if mode != "metadata":
                    for text in ("Candidate trigger literals", "synthetic-trigger",
                                 "Required absent", "synthetic-exclusion",
                                 "Potential branch output", "Synthetic branch output"):
                        expect(evidence).to_contain_text(text)
                    expect(evidence.locator(".model-inspection-finding").nth(1)).to_contain_text(
                        "Not reported"
                    )
                page.locator("#model-inspection-open").click()
                page.locator(".event-button").first.click()
                inspector = page.locator("#inspector-content")
                expect(inspector).to_contain_text("Evidence summary")
                if mode == "metadata":
                    expect(inspector).to_contain_text("metadata-only recording")
                elif mode == "unredacted":
                    expect(inspector).to_contain_text("unredacted sensitive text")
                    expect(inspector).to_contain_text(SYNTHETIC_TOKEN)
                else:
                    expect(inspector).to_contain_text("Synthetic finding")
                    expect(inspector).not_to_contain_text(SYNTHETIC_TOKEN)
                if mode != "metadata":
                    for text in ("Candidate trigger literals", "synthetic-trigger",
                                 "Required absent", "synthetic-exclusion",
                                 "Potential branch output", "Synthetic branch output"):
                        expect(inspector.locator(".model-inspection-evidence-summary")).to_contain_text(
                            text,
                        )
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                assert errors == []
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_model_inspection_continues_when_switching_sections(settings, request, tmp_path, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright
    from test_model_inspection import fake_runner, radar_report, use_runner

    model = tmp_path / "synthetic.gguf"
    model.write_bytes(b"GGUF")
    with serve(lambda port: create_app(replace(settings, port=port))) as (app, base):
        use_runner(app, fake_runner(lambda path: radar_report(path), delay=2))
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 900})
                page.goto(base + "/#gguf-radar")
                page.locator("#model-inspection-path").fill(str(model))
                page.locator("#model-inspection-start").click()
                expect(page.locator("#model-inspection-result")).to_contain_text("SCANNING")
                page.locator("#section-select").select_option("trails")
                expect(page.locator("#gguf-radar-section")).to_be_hidden()
                page.locator("#section-select").select_option("gguf-radar")
                expect(page.locator("#model-inspection-result")).to_contain_text(
                    "CLEAN", timeout=10000)
            finally:
                browser.close()


def test_purge_falls_back_to_session_storage_without_browser_storage(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    from sitrails.startup import StartupManager

    startup = StartupManager(settings)
    startup.restart = lambda: None
    with serve(lambda port: create_app(replace(settings, port=port), startup=startup)) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page()
                # Native window engines can expose sessionStorage while
                # localStorage is undefined or throws (the 52ca382 guard path).
                page.add_init_script(
                    "Object.defineProperty(window, 'localStorage', {"
                    " get() {throw new DOMException('The operation is insecure.',"
                    " 'SecurityError');}, configurable: true});"
                )
                page.goto(base + "/#settings")
                page.get_by_role("tablist", name="Settings sections").get_by_role(
                    "tab", name="Storage", exact=True).click()
                expect(page.locator("#purge-open")).to_be_enabled()
                page.locator("#purge-open").click()
                with page.expect_request(
                    lambda req: req.method == "POST" and req.url.endswith("/api/purge")
                ) as sent:
                    page.locator("#purge-confirm").click()
                body = json.loads(sent.value.post_data)
                assert body["confirm"] == "purge-local-events"
                assert body["operation_id"]
                # The operation ID must persist through the fallback store so
                # an interrupted purge can be retried idempotently.
                assert page.evaluate(
                    "sessionStorage.getItem('sitrails-purge-operation')"
                ) == body["operation_id"]
                purge_error = page.locator("#purge-error")
                if purge_error.is_visible():
                    assert "Browser storage is unavailable" not in purge_error.text_content()
            finally:
                browser.close()
