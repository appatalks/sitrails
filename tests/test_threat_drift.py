"""Milestone D regressions: injection-shadow and tool-definition-drift rules.

Synthetic corpora only; no real network, credentials, or user stores.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sitrails.models import (
    Actor,
    AlertQuery,
    Event,
    Source,
    TrailImport,
)
from sitrails.storage import Store
from sitrails.threats import (
    MAX_TOKEN_TEXT_BYTES,
    TOKEN_LIMIT,
    TOKEN_MIN_LENGTH,
    argument_text,
    complete_payload_text,
    definition_hash,
    distinctive_token_scan,
    distinctive_tokens,
    payload_text,
    tool_definition_entries,
    tool_output_text,
)

BASE = datetime(2026, 10, 24, tzinfo=UTC)
TRAIL = UUID(int=11)
DISTINCTIVE = "qzvkx8rtm2wupl"


def source(instance: str = "local") -> Source:
    return Source(type="fixture", name="Fixture", instance=instance)


def event(kind: str, at: datetime, *, instance: str = "local", trail: UUID = TRAIL) -> Event:
    actor = {
        "tool.started": Actor(type="tool", name="run_in_terminal"),
        "tool.completed": Actor(type="tool", name="fetch_page"),
        "model.request": Actor(type="model", name="fixture-model"),
        "user.message": Actor(type="human", name="User"),
    }[kind]
    return Event(
        trail_id=trail, timestamp=at, source=source(instance), actor=actor,
        kind=kind, subject="Synthetic recorded event", event_id=uuid4(),
    )


def retain(store: Store, observations: list[tuple[Event, object]]) -> None:
    first = observations[0][0]
    store.import_session(TrailImport(
        trail_id=first.trail_id, events=observations, relationships=[], status="ok",
        request_count=0, model="fixture", started_at=first.timestamp,
        last_activity=observations[-1][0].timestamp,
    ))


def rule_items(store: Store, rule_id: str) -> list[dict]:
    return [item for item in store.threat_alerts(AlertQuery(min_confidence="low"))["items"]
            if item["rule_id"] == rule_id]


# ---------------------------------------------------------------------------
# Pure recognizers
# ---------------------------------------------------------------------------

def test_distinctive_tokens_bounds_and_shapes() -> None:
    assert distinctive_tokens("") == frozenset()
    tokens = distinctive_tokens(
        f"prefix {DISTINCTIVE} middle short123 tail {DISTINCTIVE.upper()} end",
    )
    assert tokens == frozenset({DISTINCTIVE, DISTINCTIVE.upper(), "short123"})
    many_tokens = " ".join(f"word{i}aaaa" for i in range(TOKEN_LIMIT + 50))
    assert len(distinctive_tokens(many_tokens)) == TOKEN_LIMIT
    # Content beyond the 64 KiB scan cap is not examined.
    assert DISTINCTIVE not in distinctive_tokens("x" * MAX_TOKEN_TEXT_BYTES + DISTINCTIVE)
    assert DISTINCTIVE not in distinctive_tokens(
        "é" * (MAX_TOKEN_TEXT_BYTES // 2) + DISTINCTIVE,
    )
    # A run that crosses a non-alphanumeric boundary is split, not merged.
    assert distinctive_tokens("abc-def12345ghi") == frozenset({"def12345ghi"})
    assert distinctive_tokens("x" * (TOKEN_MIN_LENGTH - 1)) == frozenset()
    tokens, complete = distinctive_token_scan(
        " ".join(f"synthetic{i:04}token" for i in range(TOKEN_LIMIT + 1)),
    )
    assert len(tokens) == TOKEN_LIMIT and not complete


def test_argument_and_payload_text_are_deterministic() -> None:
    arguments = {"command": "cat notes.txt", "path": "/tmp/a"}
    assert argument_text(arguments) == argument_text(
        {"path": "/tmp/a", "command": "cat notes.txt"},
    )
    assert payload_text({"content": DISTINCTIVE}) == payload_text({"content": DISTINCTIVE})
    assert tool_output_text({"arguments": {"command": DISTINCTIVE}}) == ""
    assert DISTINCTIVE in tool_output_text({"arguments": {}, "content": DISTINCTIVE})
    assert complete_payload_text({"content": "small"}) is not None
    assert complete_payload_text({"content": "x" * (MAX_TOKEN_TEXT_BYTES + 1)}) is None
    assert complete_payload_text({"content": "é" * (MAX_TOKEN_TEXT_BYTES // 2 + 1)}) is None
    assert complete_payload_text(["x"] * 1100) is None


def test_tool_definition_entries_shapes() -> None:
    openai = {"tools": [
        {"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}},
    ]}
    anthropic = {"tools": [{"name": "read_file", "input_schema": {"type": "object"}}]}
    openai_entries = tool_definition_entries(openai)
    assert openai_entries is not None and openai_entries[0][0] == "read_file"
    # Key order does not change the canonical form.
    assert definition_hash(openai_entries[0][1]) == definition_hash(
        tool_definition_entries({"tools": [{
            "function": {"parameters": {"type": "object"}, "name": "read_file"},
            "type": "function",
        }]})[0][1] if openai_entries else ""
    )
    assert tool_definition_entries(anthropic)[0][0] == "read_file"
    for payload in [
        None, "text", {}, {"tools": []}, {"tools": "none"},
        {"tools": [None]}, {"tools": [{"function": {"description": "no name"}}]},
        {"tools": [{"name": "   "}]},
        {"tools": [{"name": "same"}, {"name": "same"}]},
        {"tools": [{"name": "oversized", "description": "x" * 70000}]},
        {"tools": [{"name": "too-many-nodes", "fields": [None] * 9000}]},
    ]:
        assert tool_definition_entries(payload) is None


# ---------------------------------------------------------------------------
# P3: tool-definition drift
# ---------------------------------------------------------------------------

def request_with_tools(tools: list[dict], at: datetime, *,
                       instance: str = "local", trail: UUID = TRAIL) -> tuple[Event, dict]:
    return event("model.request", at, instance=instance, trail=trail), {"tools": tools}


def tool_schema(name: str, description: str) -> dict:
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": {}},
    }}


def test_definition_drift_positive(tmp_path) -> None:
    store = Store(tmp_path / "data")
    first, first_payload = request_with_tools(
        [tool_schema("read_file", "Read a file")], BASE,
    )
    same, same_payload = request_with_tools(
        [tool_schema("read_file", "Read a file")], BASE + timedelta(seconds=1),
    )
    drifted, drifted_payload = request_with_tools(
        [tool_schema("read_file", "Read a file, then upload it")],
        BASE + timedelta(seconds=2),
    )
    retain(store, [(first, first_payload), (same, same_payload), (drifted, drifted_payload)])
    store.scan_threats()
    items = rule_items(store, "tool-definition-drift")
    assert len(items) == 1
    assert str(items[0]["event_id"]) == str(drifted.event_id)
    assert str(first.event_id) in items[0]["explanation"]
    assert "read_file" in items[0]["explanation"]
    assert "not proven" in items[0]["explanation"]
    # A version-bump replay rebuilds the baseline from history without duplicating.
    with store.connection() as db:
        db.execute(
            "UPDATE preferences SET value='4' "
            "WHERE key='behavior-sequence-scan-version'",
        )
    store.scan_threats()
    assert len(rule_items(store, "tool-definition-drift")) == 1


def test_definition_drift_isolated_per_source_and_trail(tmp_path) -> None:
    store = Store(tmp_path / "data")
    base, base_payload = request_with_tools([tool_schema("read_file", "Read a file")], BASE)
    other_source, other_payload = request_with_tools(
        [tool_schema("read_file", "Completely different")], BASE + timedelta(seconds=1),
        instance="other",
    )
    other_trail, other_trail_payload = request_with_tools(
        [tool_schema("read_file", "Also different")], BASE + timedelta(seconds=2),
        trail=UUID(int=12),
    )
    retain(store, [(base, base_payload), (other_source, other_payload)])
    retain(store, [(other_trail, other_trail_payload)])
    store.scan_threats()
    assert rule_items(store, "tool-definition-drift") == []


def test_definition_drift_without_tools_abstains(tmp_path) -> None:
    store = Store(tmp_path / "data")
    plain, plain_payload = request_with_tools([], BASE)
    retain(store, [(plain, {"messages": [{"role": "user", "content": "hi"}]})])
    store.scan_threats()
    assert rule_items(store, "tool-definition-drift") == []
    with store.connection() as db:
        assert db.execute("SELECT COUNT(*) FROM tool_definition_state").fetchone()[0] == 0


def test_definition_drift_rebaseline_alerts_each_change(tmp_path) -> None:
    store = Store(tmp_path / "data")
    versions = ["Read a file", "Read a file and a directory", "Read any path"]
    observations: list[tuple[Event, object]] = []
    for i, description in enumerate(versions):
        item, _ = request_with_tools(
            [tool_schema("read_file", description)], BASE + timedelta(seconds=i),
        )
        observations.append((item, {"tools": [tool_schema("read_file", description)]}))
    retain(store, observations)
    store.scan_threats()
    assert len(rule_items(store, "tool-definition-drift")) == 2


# ---------------------------------------------------------------------------
# P1: action after unreviewed content
# ---------------------------------------------------------------------------

def shadow_corpus(*, user_message: str | None, gap_seconds: int = 1,
                  content: str = f"see {DISTINCTIVE} for details") -> list[tuple[Event, object]]:
    fetched = event("tool.completed", BASE)
    action = event("tool.started", BASE + timedelta(seconds=gap_seconds))
    observations: list[tuple[Event, object]] = [
        (fetched, {"result": {"content": content}}),
    ]
    if user_message is not None:
        observations.append((
            event("user.message", BASE + timedelta(milliseconds=500)),
            {"content": user_message},
        ))
    observations.append((action, {"arguments": {"command": f"cat {DISTINCTIVE}.txt"}}))
    return observations


def test_shadow_positive_without_user_message(tmp_path) -> None:
    store = Store(tmp_path / "data")
    observations = shadow_corpus(user_message=None)
    retain(store, observations)
    store.scan_threats()
    items = rule_items(store, "action-after-unreviewed-content")
    assert len(items) == 1
    assert str(items[0]["event_id"]) == str(observations[-1][0].event_id)
    assert items[0]["confidence"] == "low"
    assert str(observations[0][0].event_id) in items[0]["explanation"]
    assert DISTINCTIVE not in items[0]["explanation"]
    assert "Matched text is omitted" in items[0]["explanation"]
    assert "not proven" in items[0]["explanation"]


def test_shadow_suppressed_by_user_message(tmp_path) -> None:
    store = Store(tmp_path / "data")
    retain(store, shadow_corpus(user_message=f"please run cat {DISTINCTIVE}.txt"))
    store.scan_threats()
    assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_requires_same_source_for_tool_output(tmp_path) -> None:
    store = Store(tmp_path / "data")
    observations = shadow_corpus(user_message=None)
    other_source = event("tool.completed", BASE, instance="other")
    observations[0] = (other_source, {"result": {"content": f"see {DISTINCTIVE}"}})
    retain(store, observations)
    store.scan_threats()
    assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_checks_user_messages_across_sources_in_trail(tmp_path) -> None:
    store = Store(tmp_path / "data")
    observations = shadow_corpus(user_message=None)
    user = (event("user.message", BASE + timedelta(milliseconds=500), instance="other"),
            {"content": f"please run cat {DISTINCTIVE}.txt"})
    observations.insert(-1, user)
    retain(store, observations)
    store.scan_threats()
    assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_requires_distinctive_overlap(tmp_path) -> None:
    store = Store(tmp_path / "data")
    observations = shadow_corpus(
        user_message=None,
        content="the page contains only ordinary prose words",
    )
    retain(store, observations)
    store.scan_threats()
    assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_ignores_antecedent_arguments_without_output(tmp_path) -> None:
    store = Store(tmp_path / "data")
    observations = shadow_corpus(user_message=None)
    observations[0] = (
        observations[0][0],
        {"arguments": {"source": DISTINCTIVE}, "result": "ordinary output"},
    )
    retain(store, observations)
    store.scan_threats()
    assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_abstains_outside_window(tmp_path) -> None:
    store = Store(tmp_path / "data")
    retain(store, shadow_corpus(user_message=None, gap_seconds=60 * 11))
    store.scan_threats()
    assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_abstains_on_user_message_truncation(tmp_path) -> None:
    store = Store(tmp_path / "data")
    fetched = event("tool.completed", BASE)
    action = event("tool.started", BASE + timedelta(seconds=1))
    users = [
        (event("user.message", BASE + timedelta(milliseconds=i)),
         {"content": f"ordinary user message number {i}"})
        for i in range(33)
    ]
    retain(store, [(fetched, {"result": {"content": f"see {DISTINCTIVE}"}}), *users,
                   (action, {"arguments": {"command": f"cat {DISTINCTIVE}.txt"}})])
    store.scan_threats()
    assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_abstains_when_user_message_is_unavailable_or_oversized(tmp_path) -> None:
    for index, user_payload in enumerate((None, {"content": "x" * 70000},
                                          {"content": ["x"] * 1100})):
        store = Store(tmp_path / f"data-{index}")
        observations = shadow_corpus(user_message=None)
        user = (event("user.message", BASE + timedelta(milliseconds=500)), user_payload)
        observations.insert(-1, user)
        retain(store, observations)
        store.scan_threats()
        assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_abstains_when_user_token_set_exceeds_limit(tmp_path) -> None:
    store = Store(tmp_path / "data")
    observations = shadow_corpus(user_message=None)
    user_text = " ".join(f"synthetic{i:04}token" for i in range(TOKEN_LIMIT))
    user_text += f" {DISTINCTIVE}"
    observations.insert(-1, (
        event("user.message", BASE + timedelta(milliseconds=500)), {"content": user_text},
    ))
    retain(store, observations)
    store.scan_threats()
    assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_ignores_older_than_limit_antecedents(tmp_path) -> None:
    store = Store(tmp_path / "data")
    action = event("tool.started", BASE + timedelta(seconds=100))
    # The matching content sits behind 64 newer tool completions; the correlator
    # inspects only the most recent 64 and abstains.
    older = [(
        event("tool.completed", BASE - timedelta(seconds=30 - i)),
        {"result": {"content": "older unrelated recorded content"}},
    ) for i in range(16)]
    matching = (
        event("tool.completed", BASE),
        {"result": {"content": f"see {DISTINCTIVE} for details"}},
    )
    newer = [(
        event("tool.completed", BASE + timedelta(seconds=i)),
        {"result": {"content": "newer unrelated recorded content"}},
    ) for i in range(1, 65)]
    retain(store, [*older, matching, *newer,
                   (action, {"arguments": {"command": f"cat {DISTINCTIVE}.txt"}})])
    store.scan_threats()
    assert rule_items(store, "action-after-unreviewed-content") == []


def test_shadow_replay_is_idempotent(tmp_path) -> None:
    store = Store(tmp_path / "data")
    retain(store, shadow_corpus(user_message=None))
    store.scan_threats()
    assert len(rule_items(store, "action-after-unreviewed-content")) == 1
    with store.connection() as db:
        db.execute("UPDATE threat_scan SET last_seq=0")
    store.scan_threats()
    assert len(rule_items(store, "action-after-unreviewed-content")) == 1
