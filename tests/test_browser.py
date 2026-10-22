from __future__ import annotations

from dataclasses import replace

import httpx
import pytest
from network import serve
from test_copilot import sdk_source as sdk_source
from test_eva import eva_db as eva_db

from sitrails.app import create_app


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


def test_passive_gui_refreshes_fully_loaded_large_trails(settings, request, tmp_path):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    import json
    from uuid import uuid4

    from playwright.sync_api import expect, sync_playwright
    from test_copilot import native_document, native_request, write_log

    directory = tmp_path / "workspace/chatSessions"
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


def test_gui_eva_lineage_and_uncaptured_endpoint(settings, request, eva_db):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    import re

    from playwright.sync_api import expect, sync_playwright

    def upstream(request):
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
                page = browser.new_page()
                page.goto(base)
                expect(page.locator("#coverage-gap")).to_contain_text("traffic is NOT captured")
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
