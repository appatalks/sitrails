from __future__ import annotations

import json
from dataclasses import replace
from uuid import uuid4

import httpx
import pytest
from network import serve

from sitrails.app import create_app
from sitrails.models import Actor, Event, Source


def trace(number: int) -> dict:
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "copilot-chat"}},
                        {
                            "key": "session.id",
                            "value": {"stringValue": f"vscode-window-{number}"},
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


def test_agent_glass_is_compact_paginated_and_live_first(settings, request):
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
                columns = page.locator("#glass-grid").evaluate(
                    "(grid) => getComputedStyle(grid).gridTemplateColumns.split(' ').length"
                )
                assert columns == 3

                page.locator("#glass-next").click()
                expect(page.locator(".glass-pane")).to_have_count(2)
                expect(page.locator("#glass-page-label")).to_have_text("Page 2 of 2")
                page.locator("#glass-previous").click()
                expect(page.locator(".glass-pane")).to_have_count(6)
                expect(page.locator(".glass-pane h3").first).to_have_text("Live test stream")
            finally:
                browser.close()
