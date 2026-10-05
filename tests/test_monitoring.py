from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import uuid4

from sitrails.models import Actor, Event, MonitoringQuery, PriceOverride, PricingOverrides, Source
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
    assert report["summary"]["estimated_cost_usd"] is None
    assert report["summary"]["unpriced_records"] == 2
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
