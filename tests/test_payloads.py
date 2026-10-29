from __future__ import annotations

import json
from uuid import UUID, uuid4

from test_copilot import CANARY, native_document, sdk_records, write_log
from test_copilot import native_source as native_source
from test_copilot import sdk_source as sdk_source

from sitrails.collector import CopilotCollector
from sitrails.storage import Store


def test_sdk_metadata_capture_can_recover_payloads(settings, sdk_source):
    store = Store(settings.home)
    metadata = CopilotCollector(sdk_source, store, False, settings.max_body_bytes)
    metadata.scan()
    original, _ = metadata.adapter.load(sdk_source / "events.jsonl")
    user = next(e for e, _ in original.events if e.kind == "user.message")
    assert store.event_payload(user.event_id)["payload_ref"] is None
    capture = CopilotCollector(sdk_source, store, True, settings.max_body_bytes)
    capture.scan()
    evidence = store.event_payload(user.event_id)
    assert evidence["recovered"] and evidence["payload_ref"]
    assert evidence["evidence_event_id"] != str(user.event_id)
    assert CANARY not in json.dumps(store.objects.get(evidence["payload_ref"]))
    assert store.event(user.event_id)["payload_ref"] is None
    assert store.event(user.event_id)["attributes"]["capture"] == "metadata_only"
    enrichment = store.event(UUID(evidence["evidence_event_id"]))
    assert enrichment["kind"] == "capture.payload"
    total = store.events(user.trail_id)["total"]
    restarted = CopilotCollector(sdk_source, store, True, settings.max_body_bytes)
    restarted.scan()
    assert store.events(user.trail_id)["total"] == total
    assert store.trail(user.trail_id)["request_count"] == 1
    assert any(
        edge["target_event_id"] == str(user.event_id) and edge["kind"] == "derived_from"
        for edge in store.relationships(user.trail_id)
    )


def test_native_metadata_event_resolves_richer_source_revision(settings, native_source):
    path = native_source / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document()}])
    store = Store(settings.home)
    metadata = CopilotCollector(native_source, store, False, settings.max_body_bytes)
    metadata.scan()
    batch, _ = metadata.adapter.load(path)
    user = batch.events[0][0]
    CopilotCollector(native_source, store, True, settings.max_body_bytes).scan()
    evidence = store.event_payload(user.event_id)
    assert evidence["recovered"] and evidence["payload_ref"]
    assert "Inspect auth.py" in json.dumps(store.objects.get(evidence["payload_ref"]))
    assert CANARY not in json.dumps(store.objects.get(evidence["payload_ref"]))


def test_tagged_reasoning_is_removed_before_persistence(settings, sdk_source):
    records = sdk_records()
    records[3]["data"]["content"] = "<think>synthetic-hidden-thought</think>Visible answer."
    write_log(sdk_source / "events.jsonl", records)
    store = Store(settings.home)
    collector = CopilotCollector(sdk_source, store, True, settings.max_body_bytes)
    collector.scan()
    batch, _ = collector.adapter.load(sdk_source / "events.jsonl")
    exported = store.export(batch.trail_id)
    assert "synthetic-hidden-thought" not in json.dumps(exported)
    assert "Visible answer." in json.dumps(exported)


def test_native_local_redaction_setting_preserves_original_content(settings, native_source):
    path = native_source / f"{uuid4()}.jsonl"
    write_log(path, [{"kind": 0, "v": native_document()}])
    store = Store(settings.home)
    store.save_preferences({"redaction_enabled": False})
    collector = CopilotCollector(native_source, store, True, settings.max_body_bytes)
    collector.scan()
    batch, _ = collector.adapter.load(path)
    user = next(event for event, _ in batch.events if event.kind == "user.message")
    descriptor = store.event_payload(user.event_id)
    payload = store.objects.get(descriptor["payload_ref"])
    assert CANARY in json.dumps(payload)
    assert "synthetic-hidden-reasoning" not in json.dumps(store.export(batch.trail_id))
    store.scan_threats()
    assert store.event(user.event_id)["redactions"].get("credential_format")
