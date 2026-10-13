from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest

from sitrails.app import create_app
from sitrails.models import Actor, Event, EventQuery, Source, TrailQuery
from sitrails.storage import Store
from sitrails.timewindow import time_bound, time_window

ANCHOR = datetime(2024, 2, 29, 12, tzinfo=UTC)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("-15m", ANCHOR - timedelta(minutes=15)),
        ("-24h", ANCHOR - timedelta(hours=24)),
        ("-5d", ANCHOR - timedelta(days=5)),
        ("-36w", ANCHOR - timedelta(weeks=36)),
        ("-1y", datetime(2023, 2, 28, 12, tzinfo=UTC)),
    ],
)
def test_relative_time_is_exact(value, expected):
    assert time_bound(value, ANCHOR) == expected
    assert time_window(value, "now", ANCHOR) == (expected.isoformat(), ANCHOR.isoformat())


@pytest.mark.parametrize("value", ["-0m", "-15", "-15ms", "-1Y", "bad", "-99999y"])
def test_invalid_relative_time_is_rejected(value):
    with pytest.raises(ValueError):
        time_bound(value, ANCHOR)


def test_absolute_half_open_window_and_reversed_window():
    assert time_window("2024-02-29T13:00:00+01:00", "2024-02-29T13:00:00Z") == (
        "2024-02-29T12:00:00+00:00",
        "2024-02-29T13:00:00+00:00",
    )
    with pytest.raises(ValueError, match="before"):
        time_window("2024-03-01", "2024-02-29")


def add_events(store, count=130):
    trail = uuid4()
    ids = []
    for index in range(count):
        input_event = index % 10 == 0
        event = Event(
            trail_id=trail,
            timestamp=ANCHOR + timedelta(minutes=index),
            source=Source(type="fixture", name="Fixture", instance="local"),
            actor=Actor(type="human" if input_event else "tool", name="Fixture"),
            kind="user.message" if input_event else "tool.completed",
            subject=f"Input {index}" if input_event else f"Tool {index}",
            status="error" if index == 77 else "ok",
        )
        store.append(event, {"content": f"Evidence {index}"})
        ids.append(event.event_id)
    return trail, ids


def test_event_paging_filters_locating_and_turns(settings):
    store = Store(settings.home)
    trail, ids = add_events(store)
    query = EventQuery(order="time", include_details=False)
    first = store.events(trail, 25, 0, query)
    next_page = store.events(trail, 25, 25, query)
    assert len(first["items"]) == len(next_page["items"]) == 25
    assert first["items"][0]["event_id"] == str(ids[0])
    assert next_page["items"][0]["event_id"] == str(ids[25])
    located = store.events(trail, 25, 0, query.model_copy(update={"locate": ids[77]}))
    assert located["offset"] == 75 and located["located_index"] == 77
    assert any(event["event_id"] == str(ids[77]) for event in located["items"])
    errors = store.events(trail, 25, 0, EventQuery(status="error", lane="tool"))
    assert errors["total"] == 1 and errors["items"][0]["event_id"] == str(ids[77])
    turns = store.turns(trail, query)
    assert turns["total"] == 13
    selected = store.events(
        trail,
        25,
        0,
        query.model_copy(
            update={
                "turn": turns["items"][7]["turn_key"],
            }
        ),
    )
    assert selected["total"] == 10 and selected["items"][0]["event_id"] == str(ids[70])
    jumped = store.events(
        trail,
        25,
        0,
        query.model_copy(
            update={
                "at": (ANCHOR + timedelta(minutes=110)).isoformat(),
            }
        ),
    )
    assert jumped["offset"] == 100


def test_trail_window_matches_an_event_not_only_last_activity(settings):
    store = Store(settings.home)
    trail, ids = add_events(store)
    options = TrailQuery(
        after=(ANCHOR + timedelta(minutes=5)).isoformat(),
        before=(ANCHOR + timedelta(minutes=6)).isoformat(),
    )
    assert store.trails(options=options)["total"] == 1
    events = store.events(trail, 25, 0, EventQuery(after=options.after, before=options.before))
    assert events["total"] == 1 and events["items"][0]["event_id"] == str(ids[5])


async def test_settings_persist_pause_and_respect_startup_restrictions(settings, monkeypatch):
    monkeypatch.setattr("sitrails.collector.discovery_roots", lambda: [])
    app = create_app(
        replace(settings, proxy_enabled=False, copilot_auto_discover=True, capture_content=False)
    )
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            initial = (await client.get("/api/settings")).json()
            assert initial["capabilities"]["capture_content"] is False
            values = initial["preferences"]
            values.update(
                refresh_seconds=0,
                timezone="utc",
                theme="dark",
                event_page_size=50,
                default_window="-36w",
                copilot_enabled=False,
            )
            response = await client.put("/api/settings", json=values)
            assert response.status_code == 200
            assert (await client.get("/api/status")).json()["paused"]
            values["capture_content"] = True
            assert (await client.put("/api/settings", json=values)).status_code == 409
            values["capture_content"] = False
            values["event_page_size"] = 1000
            assert (await client.put("/api/settings", json=values)).status_code == 422
            assert (await client.put("/api/settings", content=b"x" * 8193)).status_code == 413
            assert (
                await client.put(
                    "/api/settings",
                    json=initial["preferences"],
                    headers={"origin": "https://evil.example"},
                )
            ).status_code == 403
    reopened = create_app(
        replace(settings, proxy_enabled=False, copilot_auto_discover=True, capture_content=False)
    )
    async with reopened.router.lifespan_context(reopened):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=reopened), base_url="http://127.0.0.1:8000"
        ) as client:
            persisted = (await client.get("/api/settings")).json()["preferences"]
            assert persisted["timezone"] == "utc" and persisted["refresh_seconds"] == 0
            assert persisted["theme"] == "dark"
            assert persisted["default_window"] == "-36w"


async def test_visible_copilot_reasoning_is_opt_in_and_requires_payloads(settings, monkeypatch):
    monkeypatch.setattr("sitrails.collector.discovery_roots", lambda: [])
    app = create_app(
        replace(settings, proxy_enabled=False, copilot_auto_discover=True, capture_content=True)
    )
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            initial = (await client.get("/api/settings")).json()
            assert initial["preferences"]["capture_copilot_reasoning"] is False
            assert initial["capabilities"]["capture_copilot_reasoning"] is True
            preferences = initial["preferences"]
            preferences["capture_copilot_reasoning"] = True
            assert (
                await client.put("/api/settings", json=preferences)
            ).status_code == 200
            assert app.state.collector.capture_reasoning is True
            assert app.state.agent_glass.capture_copilot_reasoning is True
            preferences["capture_content"] = False
            assert (
                await client.put("/api/settings", json=preferences)
            ).status_code == 422


async def test_api_navigation_windows_and_busy_recording_settings(client):
    http, app = client
    trail, ids = add_events(app.state.store)
    response = await http.get(
        f"/api/trails/{trail}/events",
        params={
            "order": "time",
            "limit": 25,
            "locate": str(ids[110]),
        },
    )
    assert response.status_code == 200 and response.json()["offset"] == 100
    assert (await http.get(f"/api/trails/{trail}/turns")).json()["total"] == 13
    assert (
        await http.get("/api/trails", params={"after": "-15m", "before": "now"})
    ).status_code == 200
    assert (await http.get("/api/trails", params={"after": "-15banana"})).status_code == 400
    prefs = (await http.get("/api/settings")).json()["preferences"]
    prefs["capture_content"] = False
    app.state.recorder.active = 1
    assert (await http.put("/api/settings", json=prefs)).status_code == 409
    app.state.recorder.active = 0
    assert (await http.put("/api/settings", json=prefs)).status_code == 200
    assert app.state.recorder.settings.capture_content is False


async def test_payload_setting_changes_actual_recording_not_only_indicator(client):
    http, app = client
    preferences = (await http.get("/api/settings")).json()["preferences"]
    preferences["capture_content"] = False
    assert (await http.put("/api/settings", json=preferences)).status_code == 200
    response = await http.post(
        "/v1/chat/completions",
        json={
            "model": "fixture",
            "messages": [{"role": "user", "content": "metadata-only canary"}],
        },
    )
    from uuid import UUID

    first = app.state.store.export(UUID(response.headers["x-sitrails-trail-id"]))
    assert not first["payloads"]
    preferences["capture_content"] = True
    assert (await http.put("/api/settings", json=preferences)).status_code == 200
    response = await http.post(
        "/v1/chat/completions",
        json={
            "model": "fixture",
            "messages": [{"role": "user", "content": "payload canary"}],
        },
    )
    second = app.state.store.export(UUID(response.headers["x-sitrails-trail-id"]))
    assert second["payloads"] and second["trail"]["title"] == "payload canary"


async def test_settings_storage_failure_does_not_apply_policy(client, monkeypatch):
    http, app = client
    preferences = (await http.get("/api/settings")).json()["preferences"]
    preferences["capture_content"] = False

    def fail(value):
        import sqlite3

        raise sqlite3.OperationalError("Synthetic storage failure")

    monkeypatch.setattr(app.state.store, "save_preferences", fail)
    assert (await http.put("/api/settings", json=preferences)).status_code == 503
    assert app.state.recorder.settings.capture_content is True
    assert not app.state.recorder.configuration_transition
