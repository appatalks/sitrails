from __future__ import annotations

from contextlib import nullcontext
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
    paged_turns = store.turns(trail, query, limit=2, offset=10)
    assert paged_turns["total"] == 13
    assert paged_turns["items"] == turns["items"][10:12]
    assert store.turns(trail, query, limit=2, offset=100) == {
        "items": [], "total": 13, "offset": 100,
    }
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


def test_metrics_use_simple_groups_and_detect_new_conversation_events(settings, monkeypatch):
    store = Store(settings.home)
    trail = uuid4()
    for index in range(30):
        store.append(Event(
            trail_id=trail, timestamp=ANCHOR + timedelta(seconds=index),
            source=Source(type="copilot_otel", name="Metrics", instance="local"),
            actor=Actor(type="system", name="Metrics"), kind="metric.reported",
            subject=f"Metric {index}", status="error" if index == 5 else "ok",
        ))
    with monkeypatch.context() as patch:
        patch.setattr("sitrails.storage.EVENT_GROUPS", "General grouping must not be used")
        groups = store.turns(trail)
        assert groups["total"] == 1
        assert groups["items"][0]["turn_key"] == "sequence:0"
        assert groups["items"][0]["event_count"] == 30
        page = store.events(trail, 10, options=EventQuery(turn="sequence:0"))
        assert page["total"] == 30 and len(page["items"]) == 10
        filtered = store.turns(trail, EventQuery(q="Metric", lane="other", status="error"))
        assert filtered["items"][0]["event_count"] == 1
        assert store.turns(trail, EventQuery(lane="input"))["total"] == 0
        assert store.turns(trail, offset=100)["total"] == 1
        assert store.turns(uuid4()) == {"items": [], "total": 0, "offset": 0}
    store.append(Event(
        trail_id=trail, timestamp=ANCHOR + timedelta(minutes=1),
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Human"), kind="user.message", subject="New turn",
    ))
    assert store.turns(trail)["total"] == 2


@pytest.mark.parametrize(
    "source_type,attributes,expected",
    [
        ("fixture", {"request_id": "reported-request"}, "request:reported-request"),
        ("eva_sqlite", {"turn_id": "reported-turn"}, "turn:reported-turn"),
        ("fixture", {"enriches_event_id": str(uuid4())}, "sequence:0"),
    ],
)
def test_metric_with_group_metadata_preserves_general_path(
    settings, monkeypatch, source_type, attributes, expected
):
    store = Store(settings.home)
    event = Event(
        trail_id=uuid4(), source=Source(type=source_type, name="Metrics", instance="local"),
        actor=Actor(type="system", name="Metrics"), kind="metric.reported",
        subject="Metric with explicit request identity",
        attributes=attributes,
    )
    store.append(event)
    monkeypatch.setattr("sitrails.storage.METRIC_EVENT_GROUPS", "Simple grouping must not be used")
    groups = store.turns(event.trail_id)
    assert groups["items"][0]["turn_key"] == expected


@pytest.mark.parametrize("method", ["events", "turns"])
def test_metric_classification_and_page_share_read_snapshot(settings, monkeypatch, method):
    from sitrails import storage

    store = Store(settings.home)
    trail = uuid4()
    store.append(Event(
        trail_id=trail, timestamp=ANCHOR,
        source=Source(type="copilot_otel", name="Metrics", instance="local"),
        actor=Actor(type="system", name="Metrics"), kind="metric.reported", subject="Metric",
    ))
    original = storage._grouped_event_rows

    def concurrent_append(database, trail_id):
        rows = original(database, trail_id)
        store.append(Event(
            trail_id=trail, timestamp=ANCHOR + timedelta(seconds=1),
            source=Source(type="fixture", name="Fixture", instance="local"),
            actor=Actor(type="human", name="Human"), kind="user.message", subject="New input",
        ))
        return rows

    with monkeypatch.context() as patch:
        patch.setattr(storage, "_grouped_event_rows", concurrent_append)
        result = (
            store.events(trail, options=EventQuery(turn="sequence:0"))
            if method == "events" else store.turns(trail)
        )
        assert result["total"] == 1
        if method == "turns":
            assert result["items"][0]["event_count"] == 1
    assert store.turns(trail)["total"] == 2


def test_turn_page_computes_groups_once(settings, monkeypatch):
    store = Store(settings.home)
    trail, _ = add_events(store, 20)
    statements = []
    with store.connection() as database:
        database.set_trace_callback(statements.append)
        monkeypatch.setattr(store, "connection", lambda: nullcontext(database))
        assert store.turns(trail)["total"] == 2
    assert sum(statement.lstrip().startswith("WITH base AS") for statement in statements) == 1


def test_turn_groups_preserve_enrichment_parent(settings):
    store = Store(settings.home)
    trail, ids = add_events(store, 20)
    enrichment = Event(
        trail_id=trail,
        timestamp=ANCHOR + timedelta(minutes=25),
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="system", name="Fixture"),
        kind="capture.payload",
        subject="Earlier turn payload",
        attributes={"enriches_event_id": str(ids[0])},
    )
    store.append(enrichment, {"content": "Earlier input"})
    groups = store.turns(trail, EventQuery(include_details=True))
    assert groups["total"] == 2
    assert groups["items"][0]["event_count"] == 11
    page = store.events(
        trail, options=EventQuery(turn=groups["items"][0]["turn_key"]),
    )
    assert page["total"] == 11
    assert str(enrichment.event_id) in {event["event_id"] for event in page["items"]}


def test_all_turns_pages_do_not_compute_turn_groups(settings, monkeypatch):
    store = Store(settings.home)
    trail, ids = add_events(store)
    monkeypatch.setattr("sitrails.storage.EVENT_GROUPS", "Turn grouping must not be used")
    page = store.events(trail, 25)
    assert page["total"] == 130
    assert page["items"][0]["event_id"] == str(ids[0])
    errors = store.events(trail, 25, options=EventQuery(lane="tool", status="error"))
    assert errors["total"] == 1
    assert errors["items"][0]["event_id"] == str(ids[77])
    located = store.events(trail, 25, options=EventQuery(order="time", locate=ids[77]))
    assert located["located_index"] == 77 and located["offset"] == 75
    jumped = store.events(
        trail, 25,
        options=EventQuery(order="time", at=(ANCHOR + timedelta(minutes=110)).isoformat()),
    )
    assert jumped["offset"] == 100
    filtered = store.events(
        trail, 25,
        options=EventQuery(
            q="Tool", lane="tool", include_details=False,
            after=(ANCHOR + timedelta(minutes=76)).isoformat(),
            before=(ANCHOR + timedelta(minutes=79)).isoformat(),
        ),
    )
    assert filtered["total"] == 3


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
                pi_enabled=False,
                claude_code_enabled=False,
                codex_enabled=False,
                gemini_cli_enabled=False,
                mcp_inventory_enabled=False,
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
            assert persisted["pi_enabled"] is False
            assert persisted["claude_code_enabled"] is False
            assert persisted["codex_enabled"] is False
            assert persisted["gemini_cli_enabled"] is False
            assert persisted["mcp_inventory_enabled"] is False


async def test_experimental_secret_setting_defaults_validates_and_persists(settings):
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            initial = (await client.get("/api/settings")).json()
            preferences = initial["preferences"]
            key = "experimental_secret_detection_enabled"
            assert preferences[key] is False
            assert initial["capabilities"][key] is True
            for invalid in ("true", 1, None):
                assert (await client.put(
                    "/api/settings", json=preferences | {key: invalid}
                )).status_code == 422
            app.state.recorder.active = 1
            collector = app.state.collector
            response = await client.put("/api/settings", json=preferences | {key: True})
            assert response.status_code == 200 and response.json()["preferences"][key] is True
            assert app.state.collector is collector
            assert not app.state.recorder.configuration_transition
            legacy = {name: value for name, value in preferences.items() if name != key}
            response = await client.put("/api/settings", json=legacy)
            assert response.status_code == 200 and response.json()["preferences"][key] is True
            assert response.json()["preferences"]["redaction_enabled"] is True
            app.state.recorder.active = 0

    reopened = create_app(settings)
    async with reopened.router.lifespan_context(reopened):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=reopened), base_url="http://127.0.0.1:8000"
        ) as client:
            assert (await client.get("/api/settings")).json()["preferences"][key] is True
            response = await client.put("/api/settings", json=legacy | {key: False})
            assert response.status_code == 200 and response.json()["preferences"][key] is False


async def test_experimental_secret_setting_defaults_for_legacy_saved_preferences(settings):
    initial_app = create_app(settings)
    async with initial_app.router.lifespan_context(initial_app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=initial_app), base_url="http://127.0.0.1:8000"
        ) as client:
            preferences = (await client.get("/api/settings")).json()["preferences"]
            preferences.pop("experimental_secret_detection_enabled")
            initial_app.state.store.save_preferences(preferences)

    reopened = create_app(settings)
    async with reopened.router.lifespan_context(reopened):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=reopened), base_url="http://127.0.0.1:8000"
        ) as client:
            assert (await client.get("/api/settings")).json()["preferences"][
                "experimental_secret_detection_enabled"
            ] is False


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
