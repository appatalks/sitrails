from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from uuid import uuid4

import pytest
from pydantic import ValidationError

from sitrails.models import Actor, Event, Source, TrailImport, TrailQuery
from sitrails.redaction import sanitize
from sitrails.storage import SCHEMA_VERSION, ObjectStore, Store, first_line

START = datetime(2026, 10, 4, 12, tzinfo=UTC)


def imported_trail(
    store,
    text,
    offset=0,
    source="copilot_session",
    model="model-a",
    agent="agent-a",
    status="ok",
    extra=0,
    seconds=10,
):
    trail = uuid4()
    start = START + timedelta(minutes=offset)
    event = Event(
        trail_id=trail,
        timestamp=start,
        source=Source(type=source, name="Fixture", instance="local"),
        actor=Actor(type="human", name="User"),
        kind="user.message",
        subject="User request",
        attributes={"agent": agent, "model": model},
    )
    events = [(event, {"content": text})]
    for index in range(extra):
        events.append(
            (
                event.model_copy(
                    update={
                        "event_id": uuid4(),
                        "kind": "assistant.message",
                        "timestamp": start + timedelta(seconds=seconds),
                    }
                ),
                {"content": f"Response {index}"},
            )
        )
    store.import_session(
        TrailImport(
            trail,
            events,
            [],
            status,
            1,
            model,
            start,
            start + timedelta(seconds=seconds),
        )
    )
    return event


def test_first_line_rules_are_deterministic():
    assert (
        first_line("\n  # Build an authentication flow\nmore text")
        == "Build an authentication flow"
    )
    assert (
        first_line("<current_datetime>2026-10-04T12:00:00Z</current_datetime>\nFix a bug")
        == "Fix a bug"
    )
    assert first_line("x" * 200) == "x" * 119 + "\u2026"
    assert first_line("\n\t") is None


def test_title_uses_first_redacted_input_and_not_later_messages(settings):
    store = Store(settings.home)
    first = imported_trail(
        store,
        "Fix auth; password=synthetic-title-secret\nSecond line should not name this",
        extra=1,
    )
    summary = store.trail(first.trail_id)
    assert summary["title"] == "Fix auth; password=[REDACTED]"
    assert summary["title_kind"] == "user_input"
    assert summary["title_event_id"] == str(first.event_id)
    store.append(
        first.model_copy(update={"event_id": uuid4(), "timestamp": START + timedelta(hours=1)}),
        {"content": "Later request must not rename it"},
    )
    assert store.trail(first.trail_id)["title"] == summary["title"]
    assert "synthetic-title-secret" not in json.dumps(store.export(first.trail_id))


def test_earlier_input_and_recovered_metadata_can_supply_names(settings):
    store = Store(settings.home)
    event = imported_trail(store, "Later captured input", offset=1)
    earlier = event.model_copy(update={"event_id": uuid4(), "timestamp": START})
    store.append(earlier, {"content": "Earlier input wins"})
    assert store.trail(event.trail_id)["title"] == "Earlier input wins"
    metadata = event.model_copy(update={"event_id": uuid4(), "trail_id": uuid4()})
    batch = TrailImport(
        metadata.trail_id,
        [(metadata, None)],
        [],
        "ok",
        1,
        "model-a",
        metadata.timestamp,
        metadata.timestamp,
    )
    store.import_session(batch)
    assert store.trail(metadata.trail_id)["title"] is None
    assert store.trail(metadata.trail_id)["display_name"].startswith("agent-a Trail ")
    batch.events = [(metadata, {"content": "Recovered original input"})]
    store.import_session(batch)
    summary = store.trail(metadata.trail_id)
    assert summary["title"] == "Recovered original input"
    assert summary["title_event_id"] != str(metadata.event_id)


def test_proxy_names_skip_system_content_and_accept_text_parts(settings):
    store = Store(settings.home)
    event = Event(
        trail_id=uuid4(),
        source=Source(type="openai_proxy", name="Proxy", instance="local"),
        actor=Actor(type="model", name="fixture"),
        kind="model.request",
        subject="Request",
        attributes={"model": "fixture", "agent": "client"},
    )
    store.begin(
        event,
        {
            "messages": [
                {"role": "system", "content": "Do not use system text as the title"},
                {
                    "role": "user",
                    "content": [
                        {"type": "image_url", "image_url": {"url": "not-read"}},
                        {"type": "text", "text": "Describe this diagram\nMore context"},
                    ],
                },
            ]
        },
    )
    assert store.trail(event.trail_id)["title"] == "Describe this diagram"
    assert "<system" not in store.trail(event.trail_id)["title"]


def test_all_sorts_are_global_stable_and_paginated(settings):
    store = Store(settings.home)
    zulu = imported_trail(store, "Zulu", offset=0, extra=2, seconds=40)
    alpha = imported_trail(store, "Alpha", offset=2, extra=0, seconds=10)
    beta = imported_trail(store, "Beta", offset=1, extra=1, seconds=20)

    def ids(options):
        return [row["trail_id"] for row in store.trails(options=options)["items"]]

    assert ids(TrailQuery(sort="name", order="asc")) == [
        str(alpha.trail_id),
        str(beta.trail_id),
        str(zulu.trail_id),
    ]
    assert ids(TrailQuery(sort="started", order="asc")) == [
        str(zulu.trail_id),
        str(beta.trail_id),
        str(alpha.trail_id),
    ]
    assert ids(TrailQuery(sort="events")) == [
        str(zulu.trail_id),
        str(beta.trail_id),
        str(alpha.trail_id),
    ]
    assert ids(TrailQuery(sort="duration")) == [
        str(zulu.trail_id),
        str(beta.trail_id),
        str(alpha.trail_id),
    ]
    assert ids(TrailQuery()) == [str(alpha.trail_id), str(beta.trail_id), str(zulu.trail_id)]
    options = TrailQuery(sort="name", order="asc")
    pages = [
        store.trails(limit=1, offset=index, options=options)["items"][0]["trail_id"]
        for index in range(3)
    ]
    assert pages == ids(options)


def test_filters_compose_with_search_and_use_any_recorded_model(settings):
    store = Store(settings.home)
    one = imported_trail(
        store,
        "Authentication failure",
        status="error",
        agent="Eva agent",
        source="eva_sqlite",
        model="model-a",
    )
    imported_trail(store, "Authentication success", source="copilot_session", model="model-b")
    match = store.trails(
        "Authentication",
        options=TrailQuery(
            source="eva_sqlite",
            status="error",
            agent="Eva agent",
            model="model-a",
            trail_type="activity",
        ),
    )
    assert match["total"] == 1 and match["items"][0]["trail_id"] == str(one.trail_id)
    assert store.trails("source:eva_sqlite type:activity")["total"] == 1
    assert store.trails(options=TrailQuery(source="' OR 1=1 --"))["total"] == 0
    facets = store.facets()
    assert facets["sources"] == ["copilot_session", "eva_sqlite"]
    assert facets["models"] == ["model-a", "model-b"]
    for kwargs in (
        {"sort": "invalid"},
        {"order": "drop table"},
        {"status": "unknown"},
        {"source": "x" * 101},
        {"model": "x" * 201},
    ):
        with pytest.raises(ValidationError):
            TrailQuery(**kwargs)


def test_schema_two_backfills_names_without_modifying_evidence(settings):
    settings.home.mkdir()
    body = sanitize({"content": "Historical first input\nMore context"}).value
    ref = ObjectStore(settings.home / "objects").put(body)
    event = Event(
        trail_id=uuid4(),
        timestamp=START,
        source=Source(type="copilot_session", name="Fixture", instance="local"),
        actor=Actor(type="human", name="User"),
        kind="user.message",
        subject="User request",
        payload_ref=ref,
    )
    original = event.model_dump_json()
    with sqlite3.connect(settings.home / "sitrails.db") as db:
        for version in (1, 2):
            db.executescript(files("sitrails").joinpath(f"migrations/{version:03}.sql").read_text())
        db.execute("PRAGMA user_version=2")
        stamp = START.isoformat()
        db.execute(
            "INSERT INTO trails(trail_id,started_at,last_activity,status,model,agent)"
            "VALUES (?,?,?,'ok','fixture','Fixture')",
            (str(event.trail_id), stamp, stamp),
        )
        db.execute(
            "INSERT INTO events(event_id,trail_id,timestamp,kind,status,envelope,search_text)"
            "VALUES (?,?,?,?,?,?,?)",
            (
                str(event.event_id),
                str(event.trail_id),
                stamp,
                event.kind,
                "ok",
                original,
                "historical",
            ),
        )
    store = Store(settings.home)
    assert store.trail(event.trail_id)["title"] == "Historical first input"
    with store.connection() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert db.execute("SELECT envelope FROM events").fetchone()[0] == original
    assert Store(settings.home).trail(event.trail_id)["title"] == "Historical first input"


async def test_api_filters_sorts_facets_and_validation(client):
    http, app = client
    zulu = imported_trail(app.state.store, "Zulu", extra=2)
    alpha = imported_trail(app.state.store, "Alpha", offset=1, status="error", source="eva_sqlite")
    response = await http.get("/api/trails", params={"sort": "name", "order": "asc", "limit": 1})
    assert response.status_code == 200 and response.json()["items"][0]["title"] == "Alpha"
    next_page = (
        await http.get(
            "/api/trails",
            params={
                "sort": "name",
                "order": "asc",
                "limit": 1,
                "offset": 1,
            },
        )
    ).json()
    assert next_page["items"][0]["trail_id"] == str(zulu.trail_id)
    filtered = (
        await http.get("/api/trails", params={"source": "eva_sqlite", "status": "error"})
    ).json()
    assert filtered["total"] == 1 and filtered["items"][0]["trail_id"] == str(alpha.trail_id)
    assert (await http.get("/api/trails/facets")).json()["sources"] == [
        "copilot_session",
        "eva_sqlite",
    ]
    for params in (
        {"sort": "bogus"},
        {"order": "sql"},
        {"status": "invalid"},
        {"source": "x" * 101},
        {"agent": "x" * 201},
    ):
        assert (await http.get("/api/trails", params=params)).status_code == 422


def test_title_migration_failure_rolls_back_schema_and_can_retry(settings, monkeypatch):
    settings.home.mkdir()
    with sqlite3.connect(settings.home / "sitrails.db") as db:
        for version in (1, 2):
            db.executescript(files("sitrails").joinpath(f"migrations/{version:03}.sql").read_text())
        db.execute("PRAGMA user_version=2")
    original = Store._backfill_titles

    def fail(self, db):
        raise RuntimeError("Synthetic naming failure")

    monkeypatch.setattr(Store, "_backfill_titles", fail)
    with pytest.raises(RuntimeError):
        Store(settings.home)
    with sqlite3.connect(settings.home / "sitrails.db") as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 2
        assert "title" not in {row[1] for row in db.execute("PRAGMA table_info(trails)")}
    monkeypatch.setattr(Store, "_backfill_titles", original)
    store = Store(settings.home)
    with store.connection() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION


def test_facets_have_explicit_bounded_choices(settings):
    store = Store(settings.home)
    for index in range(201):
        event = Event(
            trail_id=uuid4(),
            source=Source(type="fixture", name="Fixture", instance="local"),
            actor=Actor(type="system", name="Fixture"),
            kind="fixture.event",
            subject="Metadata",
            attributes={"model": f"model-{index:03}"},
        )
        store.append(event)
    facets = store.facets()
    assert len(facets["models"]) == 200 and facets["truncated"] is True
