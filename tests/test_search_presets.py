from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from importlib.resources import files
from uuid import uuid4

import pytest
from network import serve

from sitrails.app import create_app
from sitrails.models import Actor, Event, Source, TrailImport


class PresetParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_presets = False
        self.value = None
        self.label = ""
        self.presets = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "select":
            self.in_presets = attributes.get("id") == "search-preset"
        elif self.in_presets and tag == "option":
            self.value = attributes.get("value")
            self.label = ""

    def handle_data(self, data):
        if self.in_presets and self.value is not None:
            self.label += data

    def handle_endtag(self, tag):
        if tag == "select":
            self.in_presets = False
        elif self.in_presets and tag == "option":
            if self.value:
                assert self.value not in self.presets
                self.presets[self.value] = self.label
            self.value = None


def presets():
    parser = PresetParser()
    parser.feed(files("sitrails").joinpath("web/index.html").read_text(encoding="utf-8"))
    return parser.presets


def seed_trails(store, anchor):
    fixtures = [
        ("chat", "copilot_otel", "active", "tool.completed", "test commit", 5),
        ("saved", "copilot_session", "error", "user.message", "timeout test", 120),
        ("memory", "eva_sqlite", "ok", "eva.memory.snapshot", "remember a preference", 2880),
        ("gap", "lmstudio_diagnostics", "error", "capture.gap", "missing capture", 11520),
        ("proxy", "openai_proxy", "cancelled", "user.message", "commit changes", 5),
        ("saved_ok", "copilot_session", "ok", "user.message", "routine input", 4320),
        ("old_chat", "copilot_otel", "ok", "user.message", "older input", 14400),
        ("pi", "pi_session", "ok", "user.message", "pi input", 28800),
    ]
    identifiers = {}
    for name, source, status, kind, content, minutes in fixtures:
        stamp = anchor - timedelta(minutes=minutes)
        event = Event(
            trail_id=uuid4(),
            timestamp=stamp,
            source=Source(type=source, name="Fixture", instance="local"),
            actor=Actor(type="human", name="Fixture"),
            kind=kind,
            subject=name,
            attributes={"model": "fixture", "agent": "fixture"},
            status=status,
        )
        store.import_session(
            TrailImport(
                event.trail_id,
                [(event, {"content": content})],
                [],
                status,
                1,
                "fixture",
                stamp,
                stamp,
            )
        )
        identifiers[name] = str(event.trail_id)
    return identifiers


async def test_all_presets_match_expected_recorded_activity(client, monkeypatch):
    anchor = datetime(2026, 10, 13, 12, tzinfo=UTC)
    monkeypatch.setattr("sitrails.timewindow.now", lambda: anchor)
    http, app = client
    identifiers = seed_trails(app.state.store, anchor)
    expected = {
        "after:-15m": {"chat", "proxy"},
        "after:-24h": {"chat", "saved", "proxy"},
        "after:-7d": {"chat", "saved", "memory", "proxy", "saved_ok"},
        "status:active": {"chat"},
        "status:ok": {"memory", "saved_ok", "old_chat", "pi"},
        "status:error": {"saved", "gap"},
        "status:cancelled": {"proxy"},
        "status:error after:-24h": {"saved"},
        "type:activity": {"chat", "saved", "proxy", "saved_ok", "old_chat", "pi"},
        "type:memory": {"memory"},
        "type:issues": {"gap"},
        "source:copilot_otel": {"chat", "old_chat"},
        "source:copilot_session": {"saved", "saved_ok"},
        "source:pi_session": {"pi"},
        "source:eva_sqlite": {"memory"},
        "source:lmstudio_diagnostics": {"gap"},
        "source:openai_proxy": {"proxy"},
        "tool.": {"chat"},
        "test": {"chat", "saved"},
        "commit": {"chat", "proxy"},
        "timeout": {"saved"},
    }
    queries = presets()
    assert len(queries) == 21
    assert len(set(queries.values())) == 21
    assert queries.keys() == expected.keys()
    for query, matching_names in expected.items():
        response = await http.get("/api/trails", params={"q": query})
        assert response.status_code == 200, query
        result = response.json()
        assert result["total"] == len(matching_names), query
        assert {item["trail_id"] for item in result["items"]} == {
            identifiers[name] for name in matching_names
        }, query


def test_search_presets_apply_edit_reset_and_fit_mobile(settings, request):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    def factory(port):
        app = create_app(replace(settings, port=port))
        anchor = datetime.now(UTC)
        seed_trails(app.state.store, anchor)
        for index in range(26):
            app.state.store.append(
                Event(
                    trail_id=uuid4(),
                    timestamp=anchor - timedelta(days=2),
                    source=Source(type="fixture", name="Fixture", instance="local"),
                    actor=Actor(type="human", name="Fixture"),
                    kind="user.message",
                    subject=f"Bulk history {index}",
                ),
                {"content": f"Bulk history {index}"},
            )
        return app

    with serve(factory) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                errors = []
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.goto(base)
                preset = page.get_by_role("combobox", name="Common Trail searches")
                expect(page.locator(".trail-card")).to_have_count(25)
                assert preset.locator("option").count() == 22
                page.get_by_role("button", name="Next →", exact=True).click()
                expect(page.locator(".trail-card")).to_have_count(9)
                preset.select_option("source:pi_session")
                expect(page.locator(".trail-card")).to_have_count(1)
                preset.select_option("status:error")
                expect(page.locator(".trail-card")).to_have_count(2)
                expect(page.locator("#previous")).to_be_disabled()
                page.get_by_role("button", name="Reset", exact=True).click()
                expect(page.locator(".trail-card")).to_have_count(25)
                page.locator("#source-filter").select_option("eva_sqlite")
                expect(page.locator(".trail-card")).to_have_count(1)
                page.locator("#relative-window").fill("-1m")
                page.get_by_role("button", name="Apply time window", exact=True).click()
                expect(page.locator(".trail-card")).to_have_count(0)
                for query in presets():
                    with page.expect_response(
                        lambda response: "/api/trails?" in response.url
                    ) as response:
                        preset.select_option(query)
                    assert response.value.status == 200
                    expect(page.locator("#query")).to_have_value(query)
                    expect(page.locator("#source-filter")).to_have_value("")
                    expect(page.locator("#relative-window")).to_have_value("")
                expect(page.locator(".trail-card")).to_have_count(1)
                page.locator("#query").fill("test")
                page.get_by_role("button", name="Search", exact=True).click()
                expect(page.locator(".trail-card")).to_have_count(2)
                expect(preset).to_have_value("test")
                page.locator("#query").fill("custom phrase")
                expect(preset).to_have_value("")
                page.get_by_role("button", name="Reset", exact=True).click()
                expect(page.locator(".trail-card")).to_have_count(25)
                expect(page.locator("#query")).to_have_value("")
                expect(preset).to_have_value("")

                page.set_viewport_size({"width": 390, "height": 844})
                expect(preset).to_be_visible()
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= window.innerWidth"
                )
                page.locator("#section-select").select_option("monitoring")
                expect(preset).to_be_hidden()
                page.locator("#section-select").select_option("trails")
                expect(preset).to_be_visible()
                assert not errors
            finally:
                browser.close()
