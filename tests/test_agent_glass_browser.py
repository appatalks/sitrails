from __future__ import annotations

import json
from dataclasses import replace
from uuid import uuid4

import httpx
import pytest
from network import serve
from test_copilot import CANARY, native_document, native_request, sdk_records, write_log

from sitrails.app import create_app
from sitrails.copilot import CopilotAdapter
from sitrails.models import Actor, Event, Source, TrailImport
from sitrails.storage import Store


def trace(number: int, window_number: int | None = None) -> dict:
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "copilot-chat"}},
                        {
                            "key": "session.id",
                            "value": {
                                "stringValue": f"vscode-window-{window_number or number}"
                            },
                        },
                    ]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": f"{number:032x}",
                                "spanId": f"{number + 100:016x}",
                                "name": "chat gpt-4o",
                                "startTimeUnixNano": "1791130000000000000",
                                "endTimeUnixNano": "1791130001000000000",
                                "attributes": [
                                    {
                                        "key": "gen_ai.operation.name",
                                        "value": {"stringValue": "chat"},
                                    },
                                    {
                                        "key": "gen_ai.request.model",
                                        "value": {"stringValue": "gpt-4o"},
                                    },
                                    {
                                        "key": "gen_ai.input.messages",
                                        "value": {
                                            "stringValue": json.dumps(
                                                [{"role": "user", "content": f"Input {number}"}]
                                            )
                                        },
                                    },
                                    {
                                        "key": "gen_ai.output.messages",
                                        "value": {
                                            "stringValue": json.dumps(
                                                [
                                                    {
                                                        "role": "assistant",
                                                        "content": f"Output {number}",
                                                    }
                                                ]
                                            )
                                        },
                                    },
                                ],
                                "status": {"code": "STATUS_CODE_OK"},
                            }
                        ]
                    }
                ],
            }
        ]
    }


@pytest.mark.parametrize("width", [1540, 390])
def test_sdk_live_glass_without_audit_retention(settings, request, tmp_path, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    directory = tmp_path / "sdk"
    directory.mkdir()
    records = sdk_records()
    records[1]["data"]["content"] = "Synthetic live request"
    path = directory / "events.jsonl"
    write_log(path, records[:1])
    Store(settings.home).save_preferences({"audit_trails_enabled": False})
    configured = replace(settings, copilot_sessions=directory, proxy_enabled=False)

    with serve(lambda port: create_app(replace(configured, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 844})
                page.goto(base + "/#agent-glass")
                with path.open("a") as handle:
                    handle.write("".join(json.dumps(item) + "\n" for item in records[1:]))
                expect(page.locator("#glass-grid")).to_contain_text(
                    "Synthetic live request", timeout=12000
                )
                expect(page.locator("#glass-grid")).to_contain_text("I will call a tool")
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert Store(settings.home).trails()["total"] == 0
            finally:
                browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_tool_metadata_and_safe_exports(settings, request, tmp_path, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    native = native_request(0)
    native["response"] = [{
        "kind": "toolInvocationSerialized", "toolId": "read_file",
        "toolCallId": "native-call", "isComplete": True,
        "pastTenseMessage": "Read auth.py",
        "toolSpecificData": {
            "filePath": "auth.py", "startLine": 1, "endLine": 80, "api_key": CANARY,
        },
        "resultDetails": "<img src=x onerror=alert('unsafe')>" + "x" * 180,
    }]
    native_path = tmp_path / "native.jsonl"
    sdk_path = tmp_path / "events.jsonl"
    write_log(native_path, [{"kind": 0, "v": native_document([native])}])
    write_log(sdk_path, sdk_records())
    configured = replace(
        settings, proxy_enabled=True, otel_enabled=False, copilot_auto_discover=False,
        eva_enabled=False, lmstudio_enabled=False,
    )

    def create_for_port(port):
        app = create_app(replace(configured, port=port))
        adapter = CopilotAdapter(tmp_path, True, settings.max_body_bytes)
        for path in (native_path, sdk_path):
            batch, _ = adapter.load(path)
            app.state.agent_glass.sync_copilot(batch)
        event = Event(
            trail_id=uuid4(), kind="model.request", subject="Model tool request",
            source=Source(type="openai_proxy", name="Proxy fixture", instance="local"),
            actor=Actor(type="model", name="fixture"), attributes={"agent": "Model request"},
        )
        app.state.agent_glass.start(
            event, {"messages": [{"role": "user", "content": "Run checks"}]},
        )
        app.state.agent_glass.delta(event.event_id, {"choices": [{"delta": {"tool_calls": [{
            "index": 0, "id": "proxy-call", "function": {
                "name": "run_checks", "arguments": '{"command":"pytest -q"}',
            },
        }]}}]})
        return app

    with serve(create_for_port) as (_, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 1000})
            page.goto(base + "/#agent-glass")
            expect(page.locator(".glass-tools")).to_have_count(3)
            native_tools = page.locator(".glass-tools").filter(has_text="native-call")
            expect(native_tools).to_contain_text("Reported:")
            expect(native_tools).to_contain_text("session snapshot; execution time unavailable")
            expect(native_tools).to_contain_text('"filePath": "auth.py"')
            expect(native_tools).to_contain_text('"endLine": 80')
            expect(native_tools).to_contain_text("Result: <img")
            expect(native_tools.locator("img")).to_have_count(0)
            expect(native_tools).to_contain_text("[REDACTED]")
            sdk_tools = page.locator(".glass-tools").filter(has_text="Started:")
            expect(sdk_tools).to_contain_text("Started: 2026-10-04T17:00:04+00:00")
            expect(sdk_tools).to_contain_text("Completed: 2026-10-04T17:00:05+00:00")
            expect(sdk_tools).to_contain_text("Duration: 1000 ms")
            expect(sdk_tools).to_contain_text('"path": "auth.py"')
            expect(sdk_tools).to_contain_text("reported tool output")
            proxy_tools = page.locator(".glass-tools").filter(has_text="proxy-call")
            expect(proxy_tools).to_contain_text("run_checks [requested]")
            expect(proxy_tools).to_contain_text("model response; execution not confirmed")
            expect(proxy_tools).to_contain_text("pytest -q")
            assert CANARY not in page.locator("#glass-grid").inner_text()
            assert page.locator("#glass-grid").evaluate(
                "grid => grid.scrollWidth <= grid.clientWidth"
            )
            assert native_tools.evaluate("node => node.scrollWidth <= node.clientWidth")
            page.screenshot(path=str(tmp_path / f"agent-glass-tools-{width}.png"), full_page=True)
            pane = native_tools.locator("xpath=ancestor::*[contains(@class, 'glass-pane')]")
            session_id = pane.get_attribute("data-session-id")
            exported = page.request.get(f"{base}/api/agent-glass/{session_id}/log")
            assert exported.status == 200
            records = [json.loads(line) for line in exported.text().splitlines()]
            captured = next(
                item["payload"]["tools"][0] for item in records
                if item.get("kind") == "copilot_snapshot"
            )
            assert captured["timestamp_precision"] == "session_snapshot"
            assert captured["call_id"] == "native-call"
            assert captured["details"]["toolSpecificData"]["filePath"] == "auth.py"
            assert CANARY not in exported.text()
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_reports_snapshot_key_limit(settings, request, monkeypatch, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    monkeypatch.setattr("sitrails.agent_glass.MAX_SESSION_SNAPSHOT_SIGNATURES", 1)
    configured = replace(settings, proxy_enabled=False, otel_enabled=True)

    with serve(lambda port: create_app(replace(configured, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": width, "height": 844})
                page.goto(base + "/#agent-glass")

                def send_trace(payload):
                    response = page.request.post(
                        base + "/v1/traces",
                        data=json.dumps(payload),
                        headers={"content-type": "application/json"},
                    )
                    assert response.status == 200

                send_trace(trace(1, window_number=42))
                send_trace(trace(3, window_number=43))
                expect(page.locator(".glass-pane")).to_have_count(2)
                limited = page.locator(".glass-pane").filter(has_text="Input 1")
                unaffected = page.locator(".glass-pane").filter(has_text="Input 3")
                warning = "New snapshot keys are omitted; tracked keys can still update."
                expect(limited).not_to_contain_text(warning)
                send_trace(trace(2, window_number=42))
                expect(limited).to_contain_text(warning)
                expect(limited.locator(".glass-waiting")).to_be_visible()
                expect(limited).to_contain_text("Preview truncated or incomplete")
                expect(limited).not_to_contain_text("Output 2")
                expect(unaffected).not_to_contain_text(warning)

                updated = trace(1, window_number=42)
                attributes = updated["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]
                output = next(
                    item for item in attributes if item["key"] == "gen_ai.output.messages"
                )
                output["value"]["stringValue"] = json.dumps([
                    {"role": "assistant", "content": "Updated tracked output"},
                ])
                send_trace(updated)
                expect(limited).to_contain_text("Updated tracked output")
                page.reload()
                expect(page.locator(".glass-pane").filter(has_text="Input 1")).to_contain_text(
                    warning
                )
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            finally:
                browser.close()


def test_agent_glass_keeps_terminals_and_pages_pinned_during_updates(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    configured = replace(
        settings,
        proxy_enabled=False,
        otel_enabled=True,
        copilot_auto_discover=False,
        eva_enabled=False,
        lmstudio_enabled=False,
    )
    def create_for_port(port: int):
        app = create_app(replace(configured, port=port))
        app.state.agent_glass.start(
            Event(
                trail_id=uuid4(),
                source=Source(type="openai_proxy", name="Sitrails proxy", instance="local"),
                actor=Actor(type="model", name="gpt-4o"),
                kind="model.request",
                subject="Live test stream",
                attributes={"agent": "Live test stream"},
            ),
            {"messages": [{"role": "user", "content": "Keep this stream first."}]},
            group_key="live-first-test",
        )
        return app

    with serve(create_for_port) as (_, base):
        with httpx.Client(base_url=base, trust_env=False) as client:
            for number in range(1, 8):
                response = client.post(
                    "/v1/traces",
                    content=json.dumps(trace(number)),
                    headers={"content-type": "application/json"},
                )
                assert response.status_code == 200

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                page.locator("#nav-agent-glass").click()
                expect(page.locator(".glass-pane")).to_have_count(6)
                expect(page.locator("#glass-pagination")).to_be_visible()
                expect(page.locator("#glass-page-label")).to_have_text("Page 1 of 2")
                expect(page.locator("#glass-count")).to_have_text("1 live · 8 streams")
                first_label = page.locator(".glass-pane h3").first
                expect(first_label).to_have_text("Live test stream")
                expect(page.locator(".glass-pane h3").nth(1)).to_have_text("Input 1")
                columns = page.locator("#glass-grid").evaluate(
                    "(grid) => getComputedStyle(grid).gridTemplateColumns.split(' ').length"
                )
                assert columns == 3

                page.locator("#glass-next").click()
                expect(page.locator(".glass-pane")).to_have_count(2)
                expect(page.locator("#glass-page-label")).to_have_text("Page 2 of 2")
                page_two_ids = page.locator(".glass-pane").evaluate_all(
                    "(panes) => panes.map((pane) => pane.dataset.sessionId)"
                )
                response = page.request.post(
                    base + "/v1/traces",
                    data=json.dumps(trace(99, window_number=7)),
                    headers={"content-type": "application/json"},
                )
                assert response.status == 200
                expect(page.locator("#glass-grid")).to_contain_text("Output 99")
                expect(page.locator("#glass-page-label")).to_have_text("Page 2 of 2")
                assert page.locator(".glass-pane").evaluate_all(
                    "(panes) => panes.map((pane) => pane.dataset.sessionId)"
                ) == page_two_ids
                expect(page.locator(".glass-pane h3").nth(1)).to_have_text("Input 7")

                page.locator("#glass-previous").click()
                expect(page.locator(".glass-pane")).to_have_count(6)
                expect(page.locator(".glass-pane h3").first).to_have_text("Live test stream")
                first_page_ids = page.locator(".glass-pane").evaluate_all(
                    "(panes) => panes.map((pane) => pane.dataset.sessionId)"
                )
                response = page.request.post(
                    base + "/v1/traces",
                    data=json.dumps(trace(100, window_number=4)),
                    headers={"content-type": "application/json"},
                )
                assert response.status == 200
                expect(page.locator("#glass-grid")).to_contain_text("Output 100")
                assert page.locator(".glass-pane").evaluate_all(
                    "(panes) => panes.map((pane) => pane.dataset.sessionId)"
                ) == first_page_ids
                expect(page.locator(".glass-pane h3").nth(4)).to_have_text("Input 4")
                response = page.request.post(
                    base + "/v1/traces",
                    data=json.dumps(trace(101)),
                    headers={"content-type": "application/json"},
                )
                assert response.status == 200
                expect(page.locator("#glass-count")).to_have_text("1 live · 9 streams")
                assert page.locator(".glass-pane").evaluate_all(
                    "(panes) => panes.map((pane) => pane.dataset.sessionId)"
                ) == first_page_ids
                page.locator("#glass-next").click()
                expect(page.locator(".glass-pane h3").last).to_have_text("Input 101")
                page.route("**/api/agent-glass/clear-completed", lambda route: route.fulfill(
                    status=503, json={"detail": "Synthetic clear failure"},
                ))
                page.locator("#glass-clear").click()
                expect(page.locator("#glass-error")).to_contain_text("Could not clear")
                expect(page.locator("#glass-count")).to_have_text("1 live · 9 streams")
                page.wait_for_timeout(500)
                expect(page.locator("#glass-error")).to_be_visible()
                page.unroute("**/api/agent-glass/clear-completed")
                page.locator("#glass-clear").click()
                expect(page.locator("#glass-count")).to_have_text("1 live · 1 streams")
                expect(page.locator(".glass-pane h3")).to_have_text("Live test stream")
                page.reload()
                expect(page.locator("#glass-count")).to_have_text("1 live · 1 streams")
                expect(page.locator(".glass-pane h3")).to_have_text("Live test stream")
                response = page.request.post(
                    base + "/v1/traces",
                    data=json.dumps(trace(102, window_number=7)),
                    headers={"content-type": "application/json"},
                )
                assert response.status == 200
                expect(page.locator("#glass-count")).to_have_text("1 live · 2 streams")
                expect(page.locator("#glass-grid")).to_contain_text("Output 102")
                expect(page.locator("#glass-grid")).not_to_contain_text("Output 99")
            finally:
                browser.close()


def glass_request(number: int) -> Event:
    return Event(
        trail_id=uuid4(), kind="model.request", subject="Synthetic stream",
        source=Source(type="openai_proxy", name="Fixture", instance="local"),
        actor=Actor(type="model", name="fixture"),
        attributes={"agent": f"Synthetic {number}"},
    )


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_bounded_preview_preserves_live_stream(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    def create_for_port(port):
        app = create_app(replace(settings, port=port))
        glass = app.state.agent_glass
        for number in range(66):
            event = glass_request(number)
            glass.start(event, {"prompt": f"Completed {number}"}, group_key=f"done-{number}")
            glass.complete(event.event_id, "ok", {"choices": []}, streamed=False)
        for number in range(25):
            event = glass_request(1000)
            glass.start(event, {"prompt": f"Turn {number}"}, group_key="live")
            glass.delta(event.event_id, {
                "choices": [{"delta": {
                    "content": f"Output {number} " + ("x" * 20000 if number == 24 else ""),
                }}],
            })
            if number < 24:
                glass.complete(event.event_id, "ok", None, streamed=True)
        return app

    with serve(create_for_port) as (app, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 844})
            page.goto(base + "/#agent-glass")
            expect(page.locator("#glass-count")).to_have_text("1 live · 65 streams")
            expect(page.locator("#glass-policy")).to_contain_text("64 completed")
            while page.locator("#glass-next").is_enabled():
                page.locator("#glass-next").click()
            live = page.locator(".glass-pane").filter(has_text="Synthetic 1000")
            expect(live).to_contain_text("Turn 24")
            expect(live).not_to_contain_text("Turn 0")
            expect(live).to_contain_text("Preview truncated")
            expect(live.locator(".glass-waiting")).to_be_visible()
            assert live.locator(".glass-prose").last.inner_text().count("x") < 20000
            active_id = next(iter(app.state.agent_glass.request_sessions))
            app.state.agent_glass.delta(active_id, {
                "choices": [{"delta": {"content": " Incremental tail"}}],
            })
            expect(live).to_contain_text("Incremental tail")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_transcript_utf8_byte_boundary(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    byte_limit = 256 * 1024
    turns = [{
        "context": [], "input": [f"Turn {number}"], "descriptions": [],
        "reasoning": "", "response": "", "tools": {}, "errors": [],
    } for number in range(16)]
    empty_bytes = len(json.dumps(turns, ensure_ascii=False, separators=(",", ":")).encode())
    remaining = byte_limit - empty_bytes - 15 * 16384
    assert 0 < remaining < 16384
    responses = ["\U0001f600" * 4096 for _ in range(15)]
    responses.append("\U0001f600" * (remaining // 4) + "x" * (remaining % 4))
    for turn, response in zip(turns, responses, strict=True):
        turn["response"] = response
    assert len(json.dumps(turns, ensure_ascii=False, separators=(",", ":")).encode()) == byte_limit

    def create_for_port(port):
        app = create_app(replace(settings, port=port))
        glass = app.state.agent_glass
        for number, response in enumerate(responses):
            event = glass_request(1000)
            glass.start(event, {"prompt": f"Turn {number}"}, group_key="byte-boundary")
            glass.delta(event.event_id, {"choices": [{"delta": {"content": response}}]})
            if number < 15:
                glass.complete(event.event_id, "ok", None, streamed=True)
        return app

    with serve(create_for_port) as (app, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 844})
            page.goto(base + "/#agent-glass")
            pane = page.locator(".glass-pane")
            expect(pane.locator(".glass-turn")).to_have_count(16)
            expect(pane).not_to_contain_text("Preview truncated")
            active_id = next(iter(app.state.agent_glass.request_sessions))
            app.state.agent_glass.delta(active_id, {
                "choices": [{"delta": {"reasoning": "x"}}],
            })
            expect(pane.locator(".glass-turn")).to_have_count(15)
            expect(pane).not_to_contain_text("Turn 0")
            expect(pane).to_contain_text("Turn 15")
            expect(pane.locator(".glass-waiting")).to_contain_text("Preview truncated")
            expect(page.locator("#glass-policy")).to_contain_text("256 KiB")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_byte_budget_bounds_single_nested_turn(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    content = "\x01" * 8000

    def create_for_port(port):
        app = create_app(replace(settings, port=port))
        event = glass_request(1)
        glass = app.state.agent_glass
        glass.start(event, {
            "messages": [
                {"role": "system", "content": content},
                {"role": "user", "content": content},
            ],
            "tools": [{"function": {"description": content}}],
        }, group_key="oversized-turn")
        glass.delta(event.event_id, {
            "error": {"message": content},
            "choices": [{"delta": {
                "content": content + "TAIL",
                "reasoning": content,
                "tool_calls": [{"id": "call", "function": {
                    "name": "tool", "arguments": content,
                }}],
            }}],
        })
        return app

    with serve(create_for_port) as (app, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 844})
            page.goto(base + "/#agent-glass")
            pane = page.locator(".glass-pane")
            expect(pane.locator(".glass-turn")).to_have_count(1)
            expect(pane.locator(".glass-waiting")).to_contain_text("Preview truncated")
            assert pane.locator(".glass-input .glass-prose").evaluate(
                "node => node.textContent.length"
            ) <= 4096
            expect(pane.locator(".glass-response")).to_contain_text("TAIL")
            active_id = next(iter(app.state.agent_glass.request_sessions))
            app.state.agent_glass.delta(active_id, {
                "choices": [{"delta": {"content": " NEW"}}],
            })
            expect(pane.locator(".glass-response")).to_contain_text("TAIL NEW")
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_reconciles_eviction_and_clear_orphans(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    def create_for_port(port):
        app = create_app(replace(settings, port=port))
        glass = app.state.agent_glass
        for number in range(2):
            event = glass_request(number)
            glass.start(event, {"prompt": f"Completed {number}"}, group_key=f"done-{number}")
            glass.complete(event.event_id, "ok", None, streamed=True)
        event = glass_request(999)
        glass.start(event, {"prompt": "Live retained"}, group_key="live")
        return app

    with serve(create_for_port) as (app, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 844})
            page.goto(base + "/#agent-glass")
            expect(page.locator("#glass-count")).to_have_text("1 live · 3 streams")
            assert page.request.post(base + "/api/agent-glass/clear-completed").status == 200
            page.locator("#glass-clear").click()
            expect(page.locator("#glass-count")).to_have_text("1 live · 1 streams")
            expect(page.locator("#glass-grid")).to_contain_text("Live retained")

            glass = app.state.agent_glass
            event = glass_request(100)
            glass.start(event, {"prompt": "Will be evicted"}, group_key="evicted")
            glass.complete(event.event_id, "ok", None, streamed=True)
            expect(page.locator("#glass-grid")).to_contain_text("Will be evicted")
            if width < 700:
                page.locator("#section-select").select_option("trails")
            else:
                page.locator("#nav-trails").click()
            for number in range(256):
                event = glass_request(2000 + number)
                glass.start(event, {"prompt": f"New {number}"}, group_key=f"new-{number}")
                glass.complete(event.event_id, "ok", None, streamed=True)
            if width < 700:
                page.locator("#section-select").select_option("agent-glass")
            else:
                page.locator("#nav-agent-glass").click()
            expect(page.locator("#glass-policy")).to_contain_text("64 completed")
            expect(page.locator("#glass-count")).to_have_text("1 live · 65 streams")
            expect(page.locator("#glass-grid")).not_to_contain_text("Will be evicted")
            page.locator("#glass-clear").click()
            expect(page.locator("#glass-count")).to_have_text("1 live · 1 streams")
            expect(page.locator("#glass-grid")).to_contain_text("Live retained")
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_reconnect_retains_unavailable_live_preview(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    def create_for_port(port):
        app = create_app(replace(settings, port=port))
        event = glass_request(1)
        app.state.agent_glass.start(event, {"prompt": "Original live evidence"}, group_key="old")
        app.state.agent_glass.delta(event.event_id, {"choices": [{"delta": {"content": "Before"}}]})
        return app

    with serve(create_for_port) as (app, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 844})
            page.goto(base + "/#agent-glass")
            expect(page.locator("#glass-grid")).to_contain_text("Original live evidence")
            glass = app.state.agent_glass
            glass.sessions.clear()
            glass.request_sessions.clear()
            glass.cursor = 0
            replacement = glass_request(2)
            glass.start(replacement, {"prompt": "Replacement live evidence"}, group_key="new")
            expect(page.locator("#glass-grid")).to_contain_text("Replacement live evidence")
            expect(page.locator("#glass-grid")).to_contain_text("Original live evidence")
            expect(page.locator("#glass-grid")).to_contain_text("Server no longer reports")
            detached = page.locator(".glass-pane").filter(has_text="Original live evidence")
            expect(detached.locator(".glass-save")).to_be_disabled()
            expect(page.locator("#glass-count")).to_have_text("1 live · 2 streams")
            page.locator("#glass-clear").click()
            expect(page.locator("#glass-count")).to_have_text("1 live · 1 streams")
            expect(page.locator("#glass-grid")).to_contain_text("Replacement live evidence")
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_periodically_reconciles_server_clear(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    def create_for_port(port):
        app = create_app(replace(settings, port=port))
        event = glass_request(1)
        app.state.agent_glass.start(event, {"prompt": "Externally cleared"}, group_key="done")
        app.state.agent_glass.complete(event.event_id, "ok", None, streamed=True)
        live = glass_request(2)
        app.state.agent_glass.start(live, {"prompt": "Still live"}, group_key="live")
        return app

    with serve(create_for_port) as (_, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 844})
            page.goto(base + "/#agent-glass")
            expect(page.locator("#glass-count")).to_have_text("1 live · 2 streams")
            assert page.request.post(base + "/api/agent-glass/clear-completed").status == 200
            page.evaluate("Date.now = () => new Date().getTime() + 20000")
            expect(page.locator("#glass-count")).to_have_text("1 live · 1 streams")
            expect(page.locator("#glass-grid")).not_to_contain_text("Externally cleared")
            expect(page.locator("#glass-grid")).to_contain_text("Still live")
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
@pytest.mark.parametrize("legacy_snapshot", [False, True])
def test_agent_glass_retires_oldest_live_previews(settings, request, width, legacy_snapshot):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    def create_for_port(port):
        app = create_app(replace(settings, port=port))
        for number in range(64):
            event = glass_request(number)
            if number == 0:
                app.state.store.import_session(TrailImport(
                    event.trail_id, [(event, {"content": "Durable synthetic evidence"})], [],
                    "active", 1, "fixture", event.timestamp, event.timestamp,
                ))
            app.state.agent_glass.start(event, {"prompt": f"Live {number}"}, group_key=str(number))
        return app

    with serve(create_for_port) as (app, base), sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 844})
            if legacy_snapshot:
                def strip_new_fields(route):
                    response = route.fetch()
                    snapshot = response.json()
                    for field in (
                        "retained_sessions", "retired_session_count",
                        "retired_active_session_count", "preview_coverage_incomplete",
                    ):
                        snapshot.pop(field, None)
                    for session in snapshot["sessions"]:
                        session.pop("preview_id", None)
                    route.fulfill(response=response, json=snapshot)

                page.route("**/api/agent-glass?*", strip_new_fields)
            page.goto(base + "/#agent-glass")
            expect(page.locator("#glass-count")).to_have_text("64 live · 64 streams")
            glass = app.state.agent_glass
            oldest_id = next(iter(glass.request_sessions))
            for number in range(64, 70):
                event = glass_request(number)
                glass.start(event, {"prompt": f"Live {number}"}, group_key=str(number))
            expect(page.locator("#glass-coverage")).to_contain_text("coverage is incomplete")
            expect(page.locator("#glass-coverage")).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            expect(page.locator("#glass-grid")).not_to_contain_text("Live 0")
            expect(page.locator(".glass-pane h3").first).to_have_text("Synthetic 6")
            log = page.request.get(f"{base}/api/agent-glass/{oldest_id}/log")
            assert log.status == 200 and "Live 0" in log.text()
            glass.delta(oldest_id, {"choices": [{"delta": {"content": "Retired update"}}]})
            page.wait_for_timeout(800)
            expect(page.locator("#glass-grid")).not_to_contain_text("Retired update")
            expect(page.locator(".glass-pane h3").first).to_have_text("Synthetic 6")
            while page.locator("#glass-next").is_enabled():
                page.locator("#glass-next").click()
            expect(page.locator("#glass-grid")).to_contain_text("Live 69")
            newest_id = next(reversed(glass.request_sessions))
            glass.delta(newest_id, {"choices": [{"delta": {"content": "Newest update"}}]})
            expect(page.locator("#glass-grid")).to_contain_text("Newest update")
            page.locator("#glass-clear").click()
            expect(page.locator("#glass-count")).to_contain_text("64 live")
            saved = page.request.get(f"{base}/api/events/{oldest_id}/payload")
            assert saved.status == 200
            payload = page.request.get(f"{base}/api/objects/{saved.json()['payload_ref']}")
            assert payload.json() == {"content": "Durable synthetic evidence"}
            for event_id in list(glass.request_sessions)[:65]:
                glass.complete(event_id, "ok", None, streamed=True)
            expect(page.locator("#glass-count")).to_contain_text("5 live · 69 streams")
        finally:
            browser.close()


@pytest.mark.parametrize("width", [1540, 390])
def test_agent_glass_server_retirement_and_preview_identity(settings, request, width):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    original = glass_request(1)

    def create_for_port(port):
        app = create_app(replace(settings, port=port))
        app.state.agent_glass.start(original, {"prompt": "Old preview"}, group_key="one")
        return app

    with serve(create_for_port) as (app, base), sync_playwright() as playwright:
        glass = app.state.agent_glass
        if not hasattr(glass.sessions[original.event_id], "preview_id"):
            pytest.skip("Server does not provide preview identities")
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": width, "height": 844})

            def report_server_retirement(route):
                response = route.fetch()
                snapshot = response.json()
                snapshot.update({
                    "preview_coverage_incomplete": True,
                    "retired_session_count": 4,
                    "retired_active_session_count": 2,
                })
                route.fulfill(response=response, json=snapshot)

            page.route("**/api/agent-glass?*", report_server_retirement)
            page.goto(base + "/#agent-glass")
            expect(page.locator("#glass-grid")).to_contain_text("Old preview")
            expect(page.locator("#glass-coverage")).to_contain_text("4 retired, including 2 active")
            glass.sessions.pop(original.event_id)
            glass.request_sessions.pop(original.event_id)
            glass.start(original, {"prompt": "New preview"}, group_key="one")
            expect(page.locator("#glass-grid")).to_contain_text("New preview")
            expect(page.locator("#glass-grid")).not_to_contain_text("Old preview")
            expect(page.locator("#glass-grid")).to_contain_text("Preview truncated or incomplete")
            expect(page.locator("#glass-coverage")).to_contain_text("Browser retired")
        finally:
            browser.close()
