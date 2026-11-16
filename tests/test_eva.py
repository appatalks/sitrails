from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from uuid import UUID

import httpx
import pytest

from sitrails.app import create_app
from sitrails.eva import EvaCollector
from sitrails.storage import Store

SCHEMA = """
CREATE TABLE Conversations(SessionId TEXT,Timestamp TEXT,Role TEXT,Provider TEXT,Model TEXT,
    Content TEXT,TurnId TEXT);
CREATE TABLE MemoryAtoms(MemoryId TEXT,Entity TEXT,Relation TEXT,Value TEXT,Kind TEXT,Trust TEXT,
    Status TEXT,Scope TEXT,SourceRef TEXT,CreatedAt TEXT,UpdatedAt TEXT,Confidence REAL);
CREATE TABLE MemoryEvidenceLinks(LinkId TEXT,MemoryId TEXT,SessionId TEXT,TurnId TEXT,
    ConversationRowId TEXT,Role TEXT);
"""


@pytest.fixture
def eva_db(tmp_path):
    path = tmp_path / "eva/memory.db"
    path.parent.mkdir()
    with sqlite3.connect(path) as db:
        db.executescript(SCHEMA)
        for role, content in (
            ("user", "Remember this preference. password=synthetic-eva-secret"),
            ("assistant", "Preference saved."),
            ("system", "System content must not be captured"),
        ):
            db.execute(
                "INSERT INTO Conversations VALUES (?,?,?,?,?,?,?)",
                (
                    "session-one",
                    "2026-10-04T17:00:00Z",
                    role,
                    "LM Studio",
                    "eva-fixture-model",
                    content,
                    "turn-one",
                ),
            )
        db.execute(
            "INSERT INTO MemoryAtoms VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "memory-one",
                "User",
                "prefers",
                "concise answers; token=synthetic-eva-memory-secret",
                "preference",
                "user_confirmed",
                "active",
                "user",
                "conversation:session-one:turn-one",
                "2026-10-04T17:00:01Z",
                "2026-10-04T17:00:01Z",
                0.8,
            ),
        )
        db.execute(
            "INSERT INTO MemoryEvidenceLinks VALUES (?,?,?,?,?,?)",
            (
                "link-one",
                "memory-one",
                "session-one",
                "turn-one",
                "1",
                "user",
            ),
        )
    return path


def test_eva_payloads_readonly_lineage_and_restart(settings, eva_db):
    original = eva_db.read_bytes()
    mtime = eva_db.stat().st_mtime_ns
    store = Store(settings.home)
    collector = EvaCollector(eva_db, store, True, settings.max_body_bytes)
    collector.scan()
    assert collector.status == "watching" and collector.imported_events == 3
    assert eva_db.read_bytes() == original and eva_db.stat().st_mtime_ns == mtime
    assert store.trails()["total"] == 2
    batches = collector.load()
    memory = next(batch for batch in batches if batch.model == "Memory store")
    exported = store.export(memory.trail_id)
    edge = exported["relationships"][0]
    assert edge["kind"] == "derived_from"
    parent = store.event(UUID(edge["target_event_id"]))
    assert parent["kind"] == "eva.turn.user"
    all_evidence = json.dumps([store.export(batch.trail_id) for batch in batches])
    assert "Preference saved." in all_evidence
    assert "concise answers" in all_evidence
    for secret in (
        "synthetic-eva-secret",
        "synthetic-eva-memory-secret",
        "System content must not be captured",
    ):
        assert secret not in all_evidence
        assert all(
            secret.encode() not in file.read_bytes()
            for file in settings.home.rglob("*")
            if file.is_file()
        )
    for batch in batches:
        assert all(
            event["evidence"]["type"] == "reported"
            for event in store.events(batch.trail_id)["items"]
        )
    collector.scan()
    assert collector.imported_events == 3
    restarted = EvaCollector(eva_db, store, True, settings.max_body_bytes)
    restarted.scan()
    assert restarted.imported_events == 0


def test_temporary_eva_history_does_not_reappear_after_restart(settings, eva_db):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    collector = EvaCollector(eva_db, store, True, settings.max_body_bytes)
    collector.scan()
    assert store.trails()["total"] == 2
    restarted_store = Store(settings.home)
    restarted = EvaCollector(eva_db, restarted_store, True, settings.max_body_bytes)
    restarted.scan()
    assert restarted_store.trails()["total"] == 0
    with sqlite3.connect(eva_db) as db:
        db.execute(
            "UPDATE MemoryAtoms SET Value=?,UpdatedAt=? WHERE MemoryId='memory-one'",
            ("Synthetic updated memory", "2026-10-04T17:00:03Z"),
        )
    restarted.scan()
    assert restarted.status == "watching"
    trails = restarted_store.trails()["items"]
    assert len(trails) == 1
    exported = json.dumps(restarted_store.export(UUID(trails[0]["trail_id"])))
    assert "Synthetic updated memory" in exported
    assert "concise answers" not in exported


def test_temporary_eva_revision_preserves_saved_lineage_without_double_counting(settings, eva_db):
    store = Store(settings.home)
    collector = EvaCollector(eva_db, store, True, settings.max_body_bytes)
    collector.scan()
    saved = store.trails()["items"]
    conversation = next(item for item in saved if item["model"] != "Memory store")
    memory = next(item for item in saved if item["model"] == "Memory store")
    store.save_preferences({"audit_trails_enabled": False})
    with sqlite3.connect(eva_db) as db:
        db.execute(
            "UPDATE MemoryAtoms SET Value=?,UpdatedAt=? WHERE MemoryId='memory-one'",
            ("Synthetic temporary memory revision", "2026-10-04T17:00:03Z"),
        )
    collector.scan()
    assert collector.status == "watching"
    assert (
        store.trail(UUID(conversation["trail_id"]))["request_count"]
        == conversation["request_count"]
    )
    edges = store.relationships(UUID(memory["trail_id"]))
    assert len(edges) == 2
    assert "Synthetic temporary memory revision" in json.dumps(
        store.export(UUID(memory["trail_id"]))
    )
    with store.connection() as db:
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 3


def test_temporary_eva_revision_links_to_saved_conversation_after_restart(settings, eva_db):
    store = Store(settings.home)
    collector = EvaCollector(eva_db, store, True, settings.max_body_bytes)
    collector.scan()
    with store.connection() as db:
        saved_relations = db.execute("SELECT count(*) FROM relationships").fetchone()[0]
    store.save_preferences({"audit_trails_enabled": False})
    temporary_collector = EvaCollector(eva_db, store, True, settings.max_body_bytes)
    temporary_collector.scan()
    restarted_store = Store(settings.home)
    restarted = EvaCollector(eva_db, restarted_store, True, settings.max_body_bytes)
    restarted.scan()
    with sqlite3.connect(eva_db) as db:
        db.execute(
            "UPDATE MemoryAtoms SET Value=?,UpdatedAt=? WHERE MemoryId='memory-one'",
            ("Synthetic fresh memory revision", "2026-10-04T17:00:03Z"),
        )
    restarted.scan()
    assert restarted.status == "watching"
    memory = next(item for item in restarted_store.trails()["items"]
                  if item["model"] == "Memory store")
    edges = restarted_store.relationships(UUID(memory["trail_id"]))
    assert len(edges) == 2
    newest = next(edge for edge in edges
                  if edge["source_event_id"] != store.relationships(UUID(memory["trail_id"]))[0][
                      "source_event_id"
                  ])
    assert restarted_store.event(UUID(newest["target_event_id"]))["kind"] == "eva.turn.user"
    with restarted_store.connection() as db:
        assert db.execute("SELECT count(*) FROM relationships").fetchone()[0] == saved_relations


def test_temporary_eva_new_link_between_saved_events_is_not_replayed(settings, eva_db):
    store = Store(settings.home)
    collector = EvaCollector(eva_db, store, True, settings.max_body_bytes)
    collector.scan()
    memory = next(item for item in store.trails()["items"] if item["model"] == "Memory store")
    memory_id = UUID(memory["trail_id"])
    store.save_preferences({"audit_trails_enabled": False})
    EvaCollector(eva_db, store, True, settings.max_body_bytes).scan()
    restarted_store = Store(settings.home)
    restarted = EvaCollector(eva_db, restarted_store, True, settings.max_body_bytes)
    restarted.scan()
    with sqlite3.connect(eva_db) as db:
        db.execute(
            "INSERT INTO MemoryEvidenceLinks VALUES (?,?,?,?,?,?)",
            ("link-two", "memory-one", "session-one", "turn-one", "2", "assistant"),
        )
    restarted.scan()
    assert restarted.status == "watching"
    assert len(restarted_store.relationships(memory_id)) == 2
    assert restarted_store.trail(memory_id)["retention"] == "mixed"
    with restarted_store.connection() as db:
        assert db.execute("SELECT count(*) FROM relationships").fetchone()[0] == 2
    fresh_store = Store(settings.home)
    fresh_collector = EvaCollector(eva_db, fresh_store, True, settings.max_body_bytes)
    fresh_collector.scan()
    assert len(fresh_store.relationships(memory_id)) == 1
    assert fresh_store.trail(memory_id)["retention"] == "saved"


def test_eva_changes_and_new_links_are_preserved(settings, eva_db):
    store = Store(settings.home)
    collector = EvaCollector(eva_db, store, True, settings.max_body_bytes)
    collector.scan()
    with sqlite3.connect(eva_db) as db:
        db.execute(
            "UPDATE MemoryAtoms SET Value='updated preference',UpdatedAt='2026-10-04T17:00:03Z'"
        )
        db.execute(
            "INSERT INTO MemoryEvidenceLinks VALUES (?,?,?,?,?,?)",
            (
                "link-two",
                "memory-one",
                "session-one",
                "turn-one",
                "2",
                "assistant",
            ),
        )
    collector.scan()
    batches = collector.load()
    memory = next(batch for batch in batches if batch.model == "Memory store")
    assert store.events(memory.trail_id)["total"] == 2
    with sqlite3.connect(eva_db) as db:
        db.execute("DELETE FROM MemoryEvidenceLinks WHERE LinkId='link-two'")
        db.execute(
            "INSERT INTO MemoryEvidenceLinks VALUES (?,?,?,?,?,?)",
            (
                "link-three",
                "memory-one",
                "session-one",
                "turn-one",
                "2",
                "assistant",
            ),
        )
    collector.scan()
    assert store.events(memory.trail_id)["total"] == 2
    assert len(store.relationships(memory.trail_id)) == 3


def test_eva_invalid_unresolved_and_oversized_content(settings, eva_db):
    store = Store(settings.home)
    with sqlite3.connect(eva_db) as db:
        db.execute("UPDATE MemoryEvidenceLinks SET ConversationRowId='missing',TurnId='missing'")
        db.execute("UPDATE Conversations SET Content=? WHERE Role='user'", ("huge " * 1000,))
    collector = EvaCollector(eva_db, store, True, 1024)
    collector.scan()
    assert collector.status == "watching" and collector.unresolved_links == 1
    memory = next(batch for batch in collector.load() if batch.model == "Memory store")
    assert not store.relationships(memory.trail_id)
    user = next(
        event
        for batch in collector.load()
        for event, _ in batch.events
        if event.kind == "eva.turn.user"
    )
    assert store.event(user.event_id)["payload_ref"] is None
    assert store.event(user.event_id)["attributes"]["capture"] == "oversized"
    with sqlite3.connect(eva_db) as db:
        db.execute("UPDATE Conversations SET Timestamp='invalid synthetic-secret'")
    collector.scan()
    assert collector.status == "degraded"
    assert "synthetic-secret" not in json.dumps(collector.disclosure())


def test_eva_metadata_only_and_protected_scope(settings, eva_db, tmp_path):
    store = Store(settings.home)
    collector = EvaCollector(eva_db, store, False, settings.max_body_bytes)
    collector.scan()
    assert collector.status == "watching" and not list(store.objects.path.iterdir())
    vault = tmp_path / "protected.sqlite3"
    vault.write_bytes(eva_db.read_bytes())
    protected = EvaCollector(vault, store, True, settings.max_body_bytes)
    protected.scan()
    assert protected.status == "degraded"
    assert "Protected EVA memory" in protected.errors[0]
    absent = EvaCollector(tmp_path / "absent.db", store, True, 1024)
    absent.scan()
    assert absent.status == "not_found"


@pytest.mark.parametrize("retain", [True, False])
async def test_eva_api_cross_trail_inspection(settings, eva_db, retain):
    from network import wait_for_catch_up

    Store(settings.home).save_preferences({"audit_trails_enabled": retain})
    app = create_app(replace(settings, eva_enabled=True, eva_db=eva_db, proxy_enabled=False))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            await wait_for_catch_up(client)
            status = (await client.get("/api/status")).json()
            assert status["eva"]["status"] == "watching"
            trails = (await client.get("/api/trails")).json()["items"]
            memory = next(trail for trail in trails if trail["model"] == "Memory store")
            edges = (await client.get(f"/api/trails/{memory['trail_id']}/relationships")).json()
            parent = (await client.get(f"/api/events/{edges[0]['target_event_id']}")).json()
            assert parent["kind"] == "eva.turn.user"
            assert parent["trail_id"] != memory["trail_id"]
            if not retain:
                with app.state.store.connection() as db:
                    assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 0
