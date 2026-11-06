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
from sitrails.models import Actor, Event, Source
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
