from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import uuid4

import pytest

from sitrails.models import (
    Actor,
    Event,
    MonitoringQuery,
    MonitoringUrlQuery,
    PriceOverride,
    PricingOverrides,
    Source,
)
from sitrails.monitoring import Monitoring, estimate, model_of, provider_of, usage_for
from sitrails.storage import Store


def response(
    store,
    model="gpt-4o",
    usage=None,
    source="openai_proxy",
    endpoint="https://api.openai.com/v1",
    attrs=None,
    stamp=None,
    trail=None,
):
    event = Event(
        trail_id=trail or uuid4(),
        timestamp=stamp or datetime(2026, 10, 4, 12, tzinfo=UTC),
        kind="model.response" if source != "copilot_session" else "assistant.message",
        subject="Response",
        source=Source(type=source, name="Fixture", instance=endpoint),
        actor=Actor(type="model", name=model),
        attributes={
            "model": model,
            **({"usage": usage} if usage is not None else {}),
            **(attrs or {}),
        },
    )
    store.append(event)
    return event


def test_monitoring_includes_temporary_usage_until_restart(settings):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": False})
    response(store, usage={"prompt_tokens": 100, "completion_tokens": 20})
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["responses"] == 1
    assert report["summary"]["reported_total_tokens"] == 120
    reopened = Monitoring(Store(settings.home)).report(MonitoringQuery())
    assert reopened["summary"]["responses"] == 0


@pytest.mark.parametrize("temporary", [False, True])
@pytest.mark.parametrize("redaction", [False, True])
def test_monitoring_urls_scan_recorded_evidence_and_respect_filters(settings, temporary, redaction):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": not temporary, "redaction_enabled": redaction})
    stamp = datetime(2026, 10, 4, 12, tzinfo=UTC)
    item = Event(
        trail_id=uuid4(), timestamp=stamp, kind="user.message", subject="URL fixture",
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"),
        attributes={"link": "https://metadata.example/path"},
    )
    store.append(item, {
        "content": (
            "See (https://example.test/a?x=1). https://example.test/a?x=1 "
            "file:///tmp/fixture.txt mailto:review@example.test custom://host/opaque-value"
        ),
        "nested": json.dumps({"value": "https://nested.example/path"}),
        "exact": "https://punctuation.example/path!",
        "password": "https://secret.example/private",
    })
    later = item.model_copy(update={"event_id": uuid4(), "timestamp": stamp + timedelta(hours=1)})
    store.append(later, {"content": "https://example.test/a?x=1"})
    monitor = Monitoring(store)
    result = monitor.urls(MonitoringUrlQuery())
    by_url = {row["url"]: row for row in result["urls"]}
    assert by_url["https://example.test/a?x=1"]["events"] == 2
    assert by_url["https://metadata.example/path"]["events"] == 2
    assert "https://nested.example/path" in by_url
    assert "https://punctuation.example/path!" in by_url
    assert "file:///tmp/fixture.txt" not in by_url
    assert "mailto:review@example.test" in by_url
    assert "custom://host/opaque-value" in by_url
    assert ("https://secret.example/private" in by_url) is not redaction
    assert "https://example.test/a?x=1)." not in by_url
    filtered = monitor.urls(MonitoringUrlQuery(before=(stamp + timedelta(hours=1)).isoformat()))
    match = next(row for row in filtered["urls"] if row["url"] == "https://example.test/a?x=1")
    assert match["events"] == 1
    assert monitor.urls(MonitoringUrlQuery(source="other"))["urls"] == []
    if temporary:
        assert Monitoring(Store(settings.home)).urls(MonitoringUrlQuery())["urls"] == []


async def test_monitoring_urls_api_is_not_cached_and_validates_window(client):
    http, app = client
    response(app.state.store)
    result = await http.get("/api/monitoring/urls")
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    assert any(row["url"] == "https://api.openai.com/v1" for row in result.json()["urls"])
    assert (await http.get("/api/monitoring/urls?after=bad")).status_code == 400
    assert (await http.get("/api/monitoring/urls?offset=-1")).status_code == 422


def test_monitoring_url_index_limits_are_explicit(settings, monkeypatch):
    import sitrails.recorded_urls as url_module

    store = Store(settings.home)
    monkeypatch.setattr(url_module, "MAX_URLS", 1)
    event = Event(
        trail_id=uuid4(), kind="user.message", subject="Fixture",
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"),
    )
    store.append(event, {"content": "https://one.example/ https://two.example/"})
    result = Monitoring(store).urls(MonitoringUrlQuery())
    assert result["urls"] == []
    assert result["events_indexed"] == 1
    assert result["incomplete_events"] == 1


def test_monitoring_url_index_handles_more_than_fifty_thousand_events(settings):
    store = Store(settings.home)
    item = response(store, endpoint="local")
    with store.connection() as db:
        rows = [
            (
                f"synthetic-{index}", str(item.trail_id), item.timestamp.isoformat(),
                item.kind, item.status, item.model_dump_json(), "",
            )
            for index in range(50000)
        ]
        db.executemany(
            "INSERT INTO events(event_id,trail_id,timestamp,kind,status,envelope,search_text) "
            "VALUES (?,?,?,?,?,?,?)", rows,
        )
        db.executemany(
            "INSERT INTO url_index_events VALUES (?,?,?,0)",
            [(row[0], row[2], "fixture") for row in rows],
        )
        db.execute(
            "INSERT INTO url_observations VALUES (?,?)",
            ("synthetic-49999", "https://late.example/path"),
        )
    result = Monitoring(store).urls(MonitoringUrlQuery())
    assert result["events_indexed"] == 50001
    assert result["incomplete_events"] == 0
    assert [row["url"] for row in result["urls"]] == ["https://late.example/path"]


def test_monitoring_url_index_paginates_and_cascades(settings):
    store = Store(settings.home)
    event = Event(
        trail_id=uuid4(), kind="user.message", subject="Fixture",
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"),
    )
    urls = [f"https://example.test/{index:03d}" for index in range(105)]
    store.append(event, {"content": " ".join(urls)})
    monitor = Monitoring(store)
    first = monitor.urls(MonitoringUrlQuery())
    second = monitor.urls(MonitoringUrlQuery(offset=100))
    assert first["has_more"] is True and second["has_more"] is False
    assert [row["url"] for row in first["urls"] + second["urls"]] == urls
    with store.connection() as db:
        db.execute("UPDATE trails SET title_event_id=NULL WHERE trail_id=?", (str(event.trail_id),))
        db.execute("DELETE FROM events WHERE event_id=?", (str(event.event_id),))
        assert db.execute("SELECT count(*) FROM url_observations").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM url_index_events").fetchone()[0] == 0
    assert monitor.urls(MonitoringUrlQuery())["urls"] == []


def test_monitoring_url_index_upgrade_does_not_backfill(settings):
    store = Store(settings.home)
    old = response(store, endpoint="https://old.example/v1")
    with store.connection() as db:
        db.execute("DROP TABLE url_observations")
        db.execute("DROP TABLE url_index_events")
        db.execute("PRAGMA user_version=5")
    upgraded = Store(settings.home)
    result = Monitoring(upgraded).urls(MonitoringUrlQuery())
    assert result["events_indexed"] == 0
    assert result["urls"] == []
    assert upgraded.event(old.event_id)["event_id"] == str(old.event_id)
    response(upgraded, endpoint="https://new.example/v1")
    result = Monitoring(upgraded).urls(MonitoringUrlQuery())
    assert [row["url"] for row in result["urls"]] == ["https://new.example/v1"]


def test_monitoring_url_index_combines_saved_and_temporary_evidence(settings):
    store = Store(settings.home)
    response(store, endpoint="https://shared.example/v1", source="openai_proxy")
    store.save_preferences({"audit_trails_enabled": False})
    response(store, endpoint="https://shared.example/v1", source="copilot_session")
    result = Monitoring(store).urls(MonitoringUrlQuery())
    assert result["events_indexed"] == 2
    row = next(item for item in result["urls"] if item["url"] == "https://shared.example/v1")
    assert row["events"] == 2
    assert set(row["sources"]) == {"openai_proxy", "copilot_session"}
    filtered = Monitoring(store).urls(MonitoringUrlQuery(source="copilot_session"))
    assert filtered["events_indexed"] == 1
    assert filtered["urls"][0]["events"] == 1
    reopened = Monitoring(Store(settings.home)).urls(MonitoringUrlQuery())
    assert reopened["events_indexed"] == 1
    assert reopened["urls"][0]["events"] == 1


def test_monitoring_url_index_long_candidate_does_not_block_capture(settings):
    store = Store(settings.home)
    event = Event(
        trail_id=uuid4(), kind="user.message", subject="Fixture",
        source=Source(type="fixture", name="Fixture", instance="local"),
        actor=Actor(type="human", name="Fixture"),
    )
    store.append(event, {"content": "https://example.test/" + "a" * 8192})
    result = Monitoring(store).urls(MonitoringUrlQuery())
    assert result["events_indexed"] == 1
    assert result["incomplete_events"] == 1
    assert result["urls"] == []
    assert store.event(event.event_id)["event_id"] == str(event.event_id)


@pytest.mark.parametrize("temporary", [False, True])
def test_monitoring_url_index_follows_retention(settings, temporary):
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": not temporary, "retention_days": 1})
    response(
        store, endpoint="https://expired.example/v1",
        stamp=datetime.now(UTC) - timedelta(days=3),
    )
    monitor = Monitoring(store)
    assert monitor.urls(MonitoringUrlQuery())["urls"]
    store.expire_evidence()
    result = monitor.urls(MonitoringUrlQuery())
    assert result["urls"] == []
    assert result["events_indexed"] == 0


def test_monitoring_url_index_is_deleted_by_purge(settings):
    store = Store(settings.home)
    response(store, endpoint="https://purge.example/v1")
    assert Monitoring(store).urls(MonitoringUrlQuery())["urls"]
    store.purge_evidence()
    with store.connection() as db:
        assert db.execute("SELECT count(*) FROM url_observations").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM url_index_events").fetchone()[0] == 0


def test_recorded_urls_excludes_embedded_data_and_hashes():
    from sitrails.recorded_urls import recorded_urls

    digest = "a" * 64
    content = (
        f"sha256:{digest} data:image/png;base64,AAAA "
        "https://example.test/a?sha256=abc custom://host/path sha256://example.test/path"
    )
    assert recorded_urls(content) == {
        "https://example.test/a?sha256=abc",
        "custom://host/path",
        "sha256://example.test/path",
    }
    assert recorded_urls({
        "nested": json.dumps({"image": "DATA:image/svg+xml;base64,AAAA", "url": "ftp://host/a"}),
        "incomplete": "sha256:abc",
        "query": "https://example.test/data:image/png;base64,AAAA",
    }) == {
        "ftp://host/a", "https://example.test/data:image/png;base64,AAAA",
    }


def test_recorded_urls_rejects_non_url_labels_and_local_files():
    from sitrails.recorded_urls import recorded_urls

    text = (
        f"{'a' * 32}:{'b' * 32} {'c' * 32}:{'d' * 32} "
        "k:d[k] Footprint:** NUM:.7f v:0 "
        "file:/home/example/document file:///tmp/example.txt custom:opaque-value "
        "https://example.test/a?x=1 custom://host/path mailto:review@example.test"
    )
    assert recorded_urls(text) == {
        "https://example.test/a?x=1",
        "custom://host/path",
        "mailto:review@example.test",
    }
    assert recorded_urls({
        "nested": json.dumps({
            "body": "FTP://example.test/x mailto:user@example.test magnet:?xt=urn:example:123",
        }),
        "custom": "custom:///path",
        "with_url": "label:https://example.test/resource",
        "invalid": "http:///missing-host https://",
        "embedded": "data:text/plain,https://embedded.example/path",
        "local": "FILE://host/path",
    }) == {
        "FTP://example.test/x",
        "mailto:user@example.test",
        "magnet:?xt=urn:example:123",
        "custom:///path",
        "https://example.test/resource",
    }


def test_verified_provider_costs_cached_input_and_missing_data(settings):
    store = Store(settings.home)
    response(
        store,
        usage={
            "prompt_tokens": 100000,
            "completion_tokens": 50000,
            "total_tokens": 150000,
            "prompt_tokens_details": {"cached_tokens": 10000},
        },
    )
    response(store, model="unpriced-model", usage={"prompt_tokens": 100, "completion_tokens": 20})
    response(store, model="missing-usage")
    report = Monitoring(store).report(MonitoringQuery())
    summary = report["summary"]
    assert summary["responses"] == 3 and summary["token_records"] == 2
    assert summary["reported_total_tokens"] == 150120
    assert summary["estimated_cost_usd"] == "0.737500"
    assert summary["priced_records"] == 1 and summary["unpriced_records"] == 2
    missing = next(row for row in report["models"] if row["model"] == "missing-usage")
    assert missing["total_tokens"] is None and missing["estimated_cost_usd"] is None


def test_copilot_and_local_models_are_not_charged_as_openai(settings):
    store = Store(settings.home)
    copied = response(
        store, source="copilot_session", usage={"input_tokens": 1000, "output_tokens": 100}
    )
    local = response(
        store,
        endpoint="http://127.0.0.1:8080/v1",
        usage={"prompt_tokens": 1000, "completion_tokens": 100},
    )
    assert provider_of(copied) == "unknown" and provider_of(local) == "local"
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["estimated_cost_usd"] == "0.003500"
    assert report["summary"]["unpriced_records"] == 1
    copied_row = next(row for row in report["models"] if row["access"] == "GitHub Copilot")
    assert copied_row["provider"] == "unknown"
    assert "API-equivalent openai/gpt-4o" in copied_row["rate_basis"][0]
    assert "not Copilot billing" in copied_row["rate_basis"][0]
    override = PricingOverrides(
        rates=[
            PriceOverride(provider="*", model="gpt-4o", input=Decimal(2), output=Decimal(4)),
            PriceOverride(provider="local", model="gpt-4o", input=Decimal(0), output=Decimal(0)),
        ]
    )
    Monitoring(store).save_pricing(override)
    priced = Monitoring(store).report(MonitoringQuery())
    assert priced["summary"]["estimated_cost_usd"] == "0.002400"
    assert priced["summary"]["priced_records"] == 2
    assert Monitoring(Store(settings.home)).overrides() == override


def test_eva_routes_separate_model_provider_from_access_channel(settings):
    store = Store(settings.home)
    routed = response(
        store,
        source="eva_sqlite",
        model="cog:aig:lmstudio:qwen-local+lmstudio/c1/act1",
        attrs={"provider": "copilot-acp"},
    )
    direct = response(
        store,
        source="eva_sqlite",
        model="aig:gpt-direct+openai-direct+local-web-search",
        attrs={"provider": "copilot-acp"},
    )
    opaque = response(
        store,
        source="eva_sqlite",
        model="aig:custom-model",
        attrs={"provider": "copilot-acp"},
    )

    assert model_of(routed) == "qwen-local"
    assert provider_of(routed) == "local"
    assert model_of(direct) == "gpt-direct"
    assert provider_of(direct) == "openai"
    assert provider_of(opaque) == "unknown"
    rows = Monitoring(store).report(MonitoringQuery())["models"]
    assert {(row["model"], row["provider"], row["access"]) for row in rows} == {
        ("qwen-local", "local", "Copilot ACP"),
        ("gpt-direct", "openai", "Copilot ACP"),
        ("custom-model", "unknown", "Copilot ACP"),
    }


def test_native_revisions_recovered_payloads_and_sdk_receipts_do_not_double_count(settings):
    store = Store(settings.home)
    trail = uuid4()
    original = response(
        store,
        source="copilot_session",
        trail=trail,
        attrs={"request_id": "request-one"},
        usage={"input_tokens": 100, "output_tokens": 20},
    )
    store.append(original.model_copy(update={"event_id": uuid4()}))
    store.append(original.model_copy(update={"event_id": uuid4(), "kind": "capture.payload"}))
    sdk = response(
        store, source="copilot_session", trail=trail, attrs={"original_event_id": "sdk-msg"}
    )
    receipt = sdk.model_copy(
        update={
            "event_id": uuid4(),
            "kind": "usage.response",
            "attributes": {**sdk.attributes, "api_call_id": "api-one"},
        }
    )
    store.append(receipt)
    store.append(
        receipt.model_copy(
            update={
                "event_id": uuid4(),
                "kind": "usage.reported",
                "attributes": {
                    **receipt.attributes,
                    "usage": {"input_tokens": 200, "output_tokens": 30},
                },
            }
        )
    )
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["responses"] == 2
    assert report["summary"]["reported_total_tokens"] == 350


def test_partial_invalid_and_total_only_usage_are_not_zero(settings):
    store = Store(settings.home)
    response(store, model="partial", usage={"completion_tokens": 12})
    response(store, model="total-only", usage={"total_tokens": 90})
    response(store, model="invalid", usage={"prompt_tokens": True, "completion_tokens": 10})
    response(
        store,
        model="mismatch",
        usage={"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 99},
    )
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["reported_total_tokens"] == 90
    assert report["summary"]["reported_output_tokens"] == 12
    assert report["summary"]["invalid_usage_records"] == 2
    partial = next(row for row in report["models"] if row["model"] == "partial")
    assert partial["input_tokens"] is None and partial["output_tokens"] == 12
    assert report["summary"]["estimated_cost_usd"] is None


def test_window_filters_and_trend_totals_match_summary(settings):
    store = Store(settings.home)
    start = datetime(2026, 10, 4, 12, tzinfo=UTC)
    for day in range(3):
        response(
            store,
            usage={"prompt_tokens": 10, "completion_tokens": 2},
            stamp=start + timedelta(days=day),
        )
    report = Monitoring(store).report(
        MonitoringQuery(
            after=start.isoformat(),
            before=(start + timedelta(days=2)).isoformat(),
            bucket="day",
        )
    )
    assert report["summary"]["responses"] == 2
    assert report["summary"]["reported_total_tokens"] == 24
    assert sum(row["total_tokens"] for row in report["trend"]) == 24
    assert len(report["trend"]) == 2


def test_anthropic_cache_write_rates_and_context_limit(settings):
    store = Store(settings.home)
    event = response(
        store,
        model="claude-sonnet-4-6",
        source="fixture",
        attrs={"provider": "anthropic"},
        usage={
            "input_tokens": 1000,
            "output_tokens": 100,
            "cache_read_input_tokens": 200,
            "cache_creation_input_tokens": 300,
            "cache_creation": {"ephemeral_5m_input_tokens": 100, "ephemeral_1h_input_tokens": 200},
        },
    )
    cost, basis = estimate(usage_for(event), PricingOverrides())
    assert cost == Decimal("0.006135") and "Official snapshot" in basis
    too_large = event.model_copy(
        update={
            "attributes": {
                **event.attributes,
                "usage": {
                    "input_tokens": 200001,
                    "output_tokens": 100,
                },
            }
        }
    )
    assert estimate(usage_for(too_large), PricingOverrides())[0] is None
    priority = event.model_copy(
        update={"attributes": {**event.attributes, "service_tier": "priority"}}
    )
    assert estimate(usage_for(priority), PricingOverrides())[0] is None


def test_lmstudio_stats_and_subscription_checkpoint_scope(settings):
    store = Store(settings.home)
    event = response(
        store,
        source="lmstudio_diagnostics",
        model="local-model",
        attrs={
            "stats": {"promptTokensCount": 40, "predictedTokensCount": 10, "totalTokensCount": 50}
        },
    )
    checkpoint = event.model_copy(
        update={
            "event_id": uuid4(),
            "kind": "usage.checkpoint",
            "attributes": {"model": "copilot-model", "premium_requests_total": 3},
            "source": Source(type="copilot_session", name="Copilot", instance="local"),
        }
    )
    store.append(checkpoint)
    store.append(
        checkpoint.model_copy(
            update={
                "event_id": uuid4(),
                "attributes": {**checkpoint.attributes, "premium_requests_total": 5},
            }
        )
    )
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["reported_total_tokens"] == 50
    assert report["subscription"]["latest_premium_requests_total"] == 5
    filtered = Monitoring(store).report(MonitoringQuery(source="lmstudio_diagnostics"))
    assert filtered["subscription"]["latest_premium_requests_total"] is None


def test_sdk_long_identifiers_usage_and_fractional_checkpoints(settings, tmp_path):
    from test_copilot import record, sdk_records

    from sitrails.copilot import CopilotAdapter

    records = sdk_records()
    records[3]["data"]["apiCallId"] = "opaque-id-" + "x" * 500
    records.extend(
        [
            record(
                "assistant.usage",
                {
                    "model": "copilot-sdk-fixture",
                    "apiCallId": records[3]["data"]["apiCallId"],
                    "inputTokens": 100,
                    "outputTokens": 20,
                },
                9,
            ),
            record(
                "session.usage_checkpoint", {"totalPremiumRequests": 1.5, "totalNanoAiu": 2.5}, 10
            ),
        ]
    )
    batch = CopilotAdapter(tmp_path, True, settings.max_body_bytes).sdk(records)
    store = Store(settings.home)
    store.import_session(batch)
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["responses"] == 1
    assert report["summary"]["reported_total_tokens"] == 120
    assert report["subscription"]["latest_premium_requests_total"] == 1.5
    records[3]["data"]["apiCallId"] = ""
    assert CopilotAdapter(tmp_path, True, settings.max_body_bytes).sdk(records).events


async def test_monitoring_and_pricing_api_validation_and_origin(client):
    http, app = client
    response(app.state.store, usage={"prompt_tokens": 1000, "completion_tokens": 100})
    result = await http.get("/api/monitoring")
    assert result.status_code == 200 and result.json()["summary"]["reported_total_tokens"] == 1100
    assert (await http.get("/api/pricing")).json()["catalog"]["verified_at"] == "2026-10-04"
    body = {"rates": [{"provider": "openai", "model": "gpt-4o", "input": "1", "output": "2"}]}
    assert (await http.put("/api/pricing", json=body)).status_code == 200
    assert (await http.get("/api/monitoring")).json()["summary"]["estimated_cost_usd"] == "0.001200"
    body["rates"][0]["input"] = "-1"
    assert (await http.put("/api/pricing", json=body)).status_code == 422
    assert (await http.put("/api/pricing", content=b"x" * 65537)).status_code == 413
    assert (
        await http.put(
            "/api/pricing", json={"rates": []}, headers={"origin": "https://evil.example"}
        )
    ).status_code == 403


def test_existing_otel_receipts_deduplicate_and_fill_usage_without_rewriting(settings):
    store = Store(settings.home)
    event = Event(
        trail_id=uuid4(),
        source=Source(type="copilot_otel", name="Copilot OpenTelemetry", instance="local"),
        actor=Actor(type="model", name="gpt-4o-mini-2024-07-18"),
        kind="assistant.message",
        subject="OTLP response",
        trace_id="a" * 32,
        span_id="b" * 16,
        attributes={
            "model": "gpt-4o-mini-2024-07-18",
            "operation": "chat",
            "provider": "copilot",
            "input_tokens": 1000,
            "output_tokens": 100,
        },
    )
    store.append(event)
    store.append(
        event.model_copy(
            update={
                "event_id": uuid4(),
                "kind": "usage.reported",
                "attributes": {
                    **event.attributes,
                    "usage": {"input_tokens": 1000, "output_tokens": 100, "total_tokens": 1100},
                },
            }
        )
    )
    # Agent totals and cumulative metric snapshots must not be counted as calls.
    store.append(
        event.model_copy(
            update={
                "event_id": uuid4(),
                "span_id": "c" * 16,
                "attributes": {**event.attributes, "operation": "invoke_agent"},
            }
        )
    )
    store.append(event.model_copy(update={"event_id": uuid4(), "kind": "metric.reported"}))
    with store.connection() as db:
        before = list(db.execute("SELECT envelope FROM events ORDER BY seq"))
    monitor = Monitoring(store)
    report = monitor.report(MonitoringQuery(source="copilot_otel"))
    summary = report["summary"]
    assert summary["responses"] == summary["usage_observations"] == 1
    assert summary["token_records"] == summary["priced_records"] == 1
    assert summary["missing_token_records"] == 0
    assert summary["reported_input_tokens"] == 1000
    assert summary["reported_output_tokens"] == 100
    assert summary["reported_total_tokens"] == 1100
    assert summary["estimated_cost_usd"] == "0.000210"
    row = report["models"][0]
    assert row["usage_observations"] == 1
    assert "exact model alias verified" in row["rate_basis"][0]
    assert "API-equivalent openai/gpt-4o-mini" in row["rate_basis"][0]
    assert sum(point["total_tokens"] for point in report["trend"]) == 1100
    assert monitor.report(MonitoringQuery(model="gpt-4o-mini-2024-07-18"))["summary"] == summary
    with store.connection() as db:
        assert [row[0] for row in db.execute("SELECT envelope FROM events ORDER BY seq")] == [
            row[0] for row in before
        ]


@pytest.mark.parametrize("capture_content", [True, False])
def test_otel_call_usage_cache_reasoning_cost_and_retry_coverage(settings, capture_content):
    from test_otel import int_attr, trace_request

    from sitrails.otel import CopilotOTelCollector

    store = Store(settings.home)
    collector = CopilotOTelCollector(store, capture_content, settings.max_body_bytes)
    trace = trace_request()
    spans = trace["resourceSpans"][0]["scopeSpans"][0]["spans"]
    chat = spans[1]
    for item in chat["attributes"]:
        if item["key"] == "gen_ai.request.model":
            item["value"]["stringValue"] = "gpt-4o-mini-2024-07-18"
        elif item["key"] == "gen_ai.usage.input_tokens":
            item["value"]["intValue"] = "1000"
        elif item["key"] == "gen_ai.usage.output_tokens":
            item["value"]["intValue"] = "100"
    chat["attributes"].extend(
        [
            int_attr("gen_ai.usage.cache_read.input_tokens", 200),
            int_attr("gen_ai.usage.reasoning.output_tokens", 20),
        ]
    )
    body = json.dumps(trace).encode()
    collector.ingest(body, "application/json")
    collector.ingest(body, "application/json")
    report = Monitoring(store).report(MonitoringQuery(source="copilot_otel"))
    assert report["summary"]["usage_observations"] == 1
    assert report["summary"]["responses"] == 1
    assert report["summary"]["priced_records"] == 1
    assert report["summary"]["estimated_cost_usd"] == "0.000195"
    row = report["models"][0]
    assert row["input_tokens"] == 1000
    assert row["output_tokens"] == 100
    assert row["total_tokens"] == 1100
    assert row["cached_input_tokens"] == 200
    assert row["reasoning_tokens"] == 20
    assert row["missing_token_records"] == row["unpriced_records"] == 0


@pytest.mark.parametrize(
    "counts,priced,basis",
    [
        ({"input_tokens": 1000, "output_tokens": 100}, True, "API-equivalent"),
        ({"output_tokens": 100}, False, "Token breakdown unavailable"),
        ({"input_tokens": 1000}, False, "Token breakdown unavailable"),
        (
            {"input_tokens": 1000, "output_tokens": 100, "unclassified_cache_write_tokens": 50},
            False,
            "Cache-write pricing duration is not reported",
        ),
        ({"input_tokens": True, "output_tokens": 100}, False, "Invalid reported token counters"),
    ],
)
def test_historic_otel_scalar_usage_pricing_guards(settings, counts, priced, basis):
    store = Store(settings.home)
    event = response(
        store,
        source="copilot_otel",
        attrs={"operation": "chat", **counts},
    )
    cost, reason = estimate(usage_for(event), PricingOverrides())
    assert (cost is not None) == priced
    assert basis in reason


def test_otel_unknown_models_and_overrides_remain_explicit(settings):
    store = Store(settings.home)
    event = response(
        store,
        source="copilot_otel",
        model="gpt-4o-mini-unknown-snapshot",
        attrs={"operation": "chat"},
        usage={"input_tokens": 1000, "output_tokens": 100},
    )
    assert estimate(usage_for(event), PricingOverrides()) == (None, "No verified matching rate")
    overrides = PricingOverrides(
        rates=[
            PriceOverride(
                provider="*", model=event.actor.name, input=Decimal(9), output=Decimal(9)
            ),
            PriceOverride(
                provider="copilot", model=event.actor.name, input=Decimal(1), output=Decimal(2)
            ),
        ]
    )
    cost, basis = estimate(usage_for(event), overrides)
    assert cost == Decimal("0.0012")
    assert "Local override" in basis and "not Copilot subscription billing" in basis


def test_otel_reported_provider_and_unsupported_cache_details_are_not_guessed(settings):
    store = Store(settings.home)
    event = response(
        store,
        source="copilot_otel",
        model="gpt-4o-mini-2024-07-18",
        attrs={"provider": "anthropic", "operation": "chat"},
        usage={"input_tokens": 1000, "output_tokens": 100},
    )
    assert provider_of(event) == "anthropic"
    assert estimate(usage_for(event), PricingOverrides())[0] is None
    for invalid_usage in (
        {"input_tokens": 1000, "output_tokens": 100, "cached_input_tokens": 1001},
        {"input_tokens": 1000, "output_tokens": 100, "reasoning_tokens": 101},
        {
            "input_tokens": 1000,
            "output_tokens": 100,
            "cached_input_tokens": 800,
            "unclassified_cache_write_tokens": 300,
        },
    ):
        invalid = event.model_copy(
            update={"attributes": {**event.attributes, "usage": invalid_usage}}
        )
        assert usage_for(invalid).invalid
        assert estimate(usage_for(invalid), PricingOverrides())[0] is None


def test_otel_calls_without_content_or_tokens_still_count_as_missing(settings):
    from test_otel import trace_request

    from sitrails.otel import CopilotOTelCollector

    store = Store(settings.home)
    trace = trace_request()
    chat = trace["resourceSpans"][0]["scopeSpans"][0]["spans"][1]
    chat["attributes"] = [
        item for item in chat["attributes"] if item["key"].startswith(
            ("gen_ai.operation.", "gen_ai.provider.", "gen_ai.request.")
        )
    ]
    trace["resourceSpans"][0]["scopeSpans"][0]["spans"] = [chat]
    CopilotOTelCollector(store, False, settings.max_body_bytes).ingest(
        json.dumps(trace).encode(), "application/json"
    )
    report = Monitoring(store).report(MonitoringQuery(source="copilot_otel"))
    summary = report["summary"]
    assert summary["responses"] == summary["usage_observations"] == 1
    assert summary["missing_token_records"] == summary["unpriced_records"] == 1
    assert summary["reported_total_tokens"] is None
    assert summary["estimated_cost_usd"] is None


def test_otel_input_only_chat_counts_as_a_completed_call(settings):
    from test_otel import trace_request

    from sitrails.otel import CopilotOTelCollector

    store = Store(settings.home)
    trace = trace_request()
    chat = trace["resourceSpans"][0]["scopeSpans"][0]["spans"][1]
    chat["attributes"] = [
        item for item in chat["attributes"] if item["key"] != "gen_ai.output.messages"
    ]
    chat["attributes"].append(
        {
            "key": "gen_ai.input.messages",
            "value": {"stringValue": '[{"role":"user","content":"Hi"}]'},
        }
    )
    trace["resourceSpans"][0]["scopeSpans"][0]["spans"] = [chat]
    CopilotOTelCollector(store, True, settings.max_body_bytes).ingest(
        json.dumps(trace).encode(), "application/json"
    )
    summary = Monitoring(store).report(MonitoringQuery(source="copilot_otel"))["summary"]
    assert summary["responses"] == summary["usage_observations"] == 1
    assert summary["reported_total_tokens"] == 12
    with store.connection() as db:
        assert db.execute("SELECT count(*) FROM events WHERE kind='model.call'").fetchone()[0] == 1


def test_missing_usage_is_tracked_per_source_without_hiding_reported_subset(settings):
    store = Store(settings.home)
    response(store, source="copilot_session", model="gpt-4o-mini")
    response(
        store,
        source="copilot_otel",
        model="gpt-4o-mini",
        attrs={"operation": "chat"},
        usage={"input_tokens": 1000, "output_tokens": 100},
    )
    response(
        store,
        source="copilot_session",
        model="partial-fixture",
        usage={"output_tokens": 12},
    )
    response(
        store,
        source="copilot_session",
        model="invalid-fixture",
        usage={"input_tokens": True},
    )
    rows = {
        row["model"]: row for row in Monitoring(store).report(MonitoringQuery())["models"]
    }
    mixed = rows["gpt-4o-mini"]
    assert mixed["usage_observations"] == 2
    assert mixed["reported_usage_records"] == mixed["missing_usage_records"] == 1
    assert mixed["missing_usage_sources"] == {"copilot_session": 1}
    assert set(mixed["source_types"]) == {"copilot_session", "copilot_otel"}
    assert mixed["total_tokens"] == 1100
    assert rows["partial-fixture"]["reported_usage_records"] == 1
    assert rows["partial-fixture"]["missing_usage_records"] == 0
    assert rows["invalid-fixture"]["reported_usage_records"] == 0
    assert rows["invalid-fixture"]["invalid_usage_records"] == 1
