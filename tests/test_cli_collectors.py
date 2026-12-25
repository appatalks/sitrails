from __future__ import annotations

import json
import os
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import httpx
import pytest
import zstandard

from sitrails.agent_glass import AgentGlass
from sitrails.app import create_app
from sitrails.capture import identified
from sitrails.cli_sessions import (
    McpInventoryScanner,
    claude_code_collector,
    codex_collector,
    gemini_cli_collector,
)
from sitrails.models import MonitoringQuery
from sitrails.monitoring import Monitoring
from sitrails.storage import Store

SECRET = "sk-" + "SyntheticCredential1234567890"


def write_lines(path: Path, records: list[dict]) -> None:
    with path.open("ab") as handle:
        for record in records:
            handle.write((json.dumps(record, ensure_ascii=False) + "\n").encode())


def claude_records() -> list[dict]:
    return [
        {"type": "queue-operation", "operation": "enqueue",
         "timestamp": "2026-01-01T00:00:00Z", "sessionId": "session-1"},
        {"type": "user", "uuid": "u1", "parentUuid": None, "isSidechain": False,
         "sessionId": "session-1", "timestamp": "2026-01-01T00:00:01Z",
         "message": {"role": "user", "content": [
             {"type": "text", "text": "Inspect the project ünïcode"}]}},
        {"type": "assistant", "uuid": "a1", "parentUuid": "u1", "isSidechain": False,
         "sessionId": "session-1", "timestamp": "2026-01-01T00:00:02Z",
         "message": {"role": "assistant", "id": "msg_1", "type": "message",
                     "model": "fixture-claude", "stop_reason": "tool_use",
                     "content": [
                         {"type": "thinking", "thinking": "private reasoning"},
                         {"type": "text", "text": "Checking."},
                         {"type": "tool_use", "id": "toolu_1", "name": "bash",
                          "input": {"command": "echo hello"}},
                     ],
                     "usage": {"input_tokens": 10, "output_tokens": 5,
                               "cache_read_input_tokens": 3,
                               "cache_creation_input_tokens": 2,
                               "cache_creation": {"ephemeral_5m_input_tokens": 2,
                                                  "ephemeral_1h_input_tokens": 0}}}},
        {"type": "user", "uuid": "u2", "parentUuid": "a1", "isSidechain": False,
         "sessionId": "session-1", "timestamp": "2026-01-01T00:00:03Z",
         "message": {"role": "user", "content": [
             {"type": "tool_result", "tool_use_id": "toolu_1", "content": "hello",
              "is_error": True}]}},
        {"type": "system", "uuid": "s1", "parentUuid": "u2",
         "timestamp": "2026-01-01T00:00:04Z", "subtype": "stop_hook_summary"},
    ]


@pytest.fixture
def claude_source(tmp_path):
    root = tmp_path / "user" / ".claude" / "projects" / "-synthetic-project"
    root.mkdir(parents=True)
    path = root / "session-1.jsonl"
    write_lines(path, claude_records())
    return root, path


@pytest.mark.parametrize("capture_content", [True, False])
@pytest.mark.parametrize("retain", [True, False])
def test_claude_imports_messages_tools_and_usage(
    settings, claude_source, capture_content, retain,
):
    root, path = claude_source
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = claude_code_collector(store, capture_content, settings.max_body_bytes,
                                      root=root)
    original = path.read_bytes()
    collector.scan()
    assert collector.status == "watching"
    assert path.read_bytes() == original
    assert collector.files == 1
    assert collector.imported_events == 5
    # queue-operation, system, and the excluded thinking block are counted.
    assert collector.omitted_entries == 3
    trail = store.trails()["items"][0]
    assert trail["source_types"] == "claude_code_session"
    assert trail["request_count"] == 1
    exported = store.export(trail["trail_id"])
    kinds = [event["kind"] for event in exported["events"]]
    assert sorted(kinds) == sorted([
        "user.message", "assistant.message", "tool.declared", "tool.completed",
        "usage.reported",
    ])
    assert trail["model"] == "fixture-claude"
    completed = next(event for event in exported["events"]
                     if event["kind"] == "tool.completed")
    assert completed["status"] == "error"
    assert completed["attributes"]["tool_call_id"] == "toolu_1"
    assert len(exported["relationships"]) >= 3
    encoded = json.dumps(exported, ensure_ascii=False)
    assert "private reasoning" not in encoded
    assert ("Inspect the project ünïcode" in encoded) == capture_content
    assert ("Checking." in encoded) == capture_content
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["responses"] == 1
    assert report["summary"]["reported_input_tokens"] == 15
    assert report["summary"]["reported_output_tokens"] == 5
    assert report["models"][0]["cached_input_tokens"] == 3


def test_claude_tool_use_only_turn_keeps_usage(settings, tmp_path):
    # Regression: usage on an assistant turn with only tool_use blocks
    # (no text block) must still be captured.
    root = tmp_path / "user" / ".claude" / "projects" / "-synthetic-tool-turn"
    root.mkdir(parents=True)
    records = [
        {"type": "user", "uuid": "u1", "parentUuid": None, "isSidechain": False,
         "sessionId": "session-tool", "timestamp": "2026-01-01T00:00:01Z",
         "message": {"role": "user", "content": [
             {"type": "text", "text": "Run the tool"}]}},
        {"type": "assistant", "uuid": "a1", "parentUuid": "u1", "isSidechain": False,
         "sessionId": "session-tool", "timestamp": "2026-01-01T00:00:02Z",
         "message": {"role": "assistant", "id": "msg_tool", "type": "message",
                     "model": "fixture-claude", "stop_reason": "tool_use",
                     "content": [
                         {"type": "tool_use", "id": "toolu_t1", "name": "bash",
                          "input": {"command": "echo hi"}},
                     ],
                     "usage": {"input_tokens": 7, "output_tokens": 4,
                               "cache_read_input_tokens": 1}}},
    ]
    path = root / "session-tool.jsonl"
    write_lines(path, records)
    store = Store(settings.home)
    collector = claude_code_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "watching"
    exported = store.export(store.trails()["items"][0]["trail_id"])
    kinds = [event["kind"] for event in exported["events"]]
    assert sorted(kinds) == sorted([
        "user.message", "tool.declared", "usage.reported",
    ])
    usage = next(event for event in exported["events"]
                 if event["kind"] == "usage.reported")
    assert usage["attributes"]["usage"] == {
        "input_tokens": 7, "output_tokens": 4, "cache_read_input_tokens": 1,
    }
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["responses"] == 0
    assert report["summary"]["reported_input_tokens"] == 8


@pytest.mark.parametrize("retain", [True, False])
def test_claude_malformed_line_degrades_then_recovers(settings, claude_source, retain):
    root, path = claude_source
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = claude_code_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.imported_events == 5
    with path.open("a") as handle:
        handle.write("{not json\n")
    collector.scan()
    assert collector.status == "degraded"
    assert collector.errors == ["Malformed complete JSONL record"]
    assert collector.imported_events == 5


def test_claude_partial_trailing_line_waits(settings, claude_source):
    root, path = claude_source
    store = Store(settings.home)
    collector = claude_code_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    record = json.dumps({"type": "user", "uuid": "u3", "parentUuid": "u2",
                         "sessionId": "session-1", "timestamp": "2026-01-01T00:00:05Z",
                         "message": {"role": "user", "content": "Later"}}).encode()
    with path.open("ab") as handle:
        handle.write(record[:20])
    collector.scan()
    assert collector.status == "waiting_for_write"
    assert collector.partial_files == 1
    with path.open("ab") as handle:
        handle.write(record[20:] + b"\n")
    collector.scan()
    assert collector.status == "watching"
    assert collector.imported_events == 6


def test_claude_freshness_skips_old_files_until_changed(settings, claude_source, monkeypatch):
    root, path = claude_source
    old = time.time() - 3600
    os.utime(path, (old, old))
    store = Store(settings.home)
    collector = claude_code_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "searching"
    assert collector.files == 0
    assert collector.imported_events == 0
    os.utime(path, None)
    collector.scan()
    assert collector.status == "watching"
    assert collector.files == 1
    assert collector.imported_events == 5
    # A second scan of an unchanged file reuses signatures without reimporting.
    before = collector.imported_events
    collector.scan()
    assert collector.imported_events == before


def test_claude_append_reuses_prior_normalization(settings, claude_source, monkeypatch):
    root, path = claude_source
    store = Store(settings.home)
    collector = claude_code_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    identify = Mock(wraps=identified)
    monkeypatch.setattr("sitrails.cli_sessions.identified", identify)
    write_lines(path, [
        {"type": "user", "uuid": "u3", "parentUuid": "a1", "sessionId": "session-1",
         "timestamp": "2026-01-01T00:00:05Z",
         "message": {"role": "user", "content": "Synthetic later request"}},
    ])
    collector.scan()
    assert collector.status == "watching"
    assert identify.call_count == 1
    assert collector.imported_events == 6


def test_claude_oversized_payload_is_omitted(settings, claude_source):
    root, path = claude_source
    store = Store(settings.home)
    collector = claude_code_collector(store, True, 20, root=root)
    collector.scan()
    trail = store.trails()["items"][0]
    exported = store.export(trail["trail_id"])
    assert any(event["attributes"].get("capture") in {"oversized", "metadata_only"}
               for event in exported["events"])
    assert collector.status == "watching"


def test_claude_discovery_entry_limit(settings, claude_source, monkeypatch):
    root, _ = claude_source
    store = Store(settings.home)
    monkeypatch.setattr("sitrails.cli_sessions.MAX_DISCOVERY_ENTRIES", 0)
    collector = claude_code_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "degraded"
    assert collector.errors == ["Discovery exceeds the 10000-entry limit"]


def test_claude_agent_glass_snapshot_masks_secret(settings, claude_source):
    root, path = claude_source
    write_lines(path, [
        {"type": "user", "uuid": "u9", "parentUuid": None, "sessionId": "session-1",
         "timestamp": "2026-01-01T00:00:06Z",
         "message": {"role": "user", "content": f"Use {SECRET} carefully"}},
    ])
    store = Store(settings.home)
    glass = AgentGlass(True, settings.max_body_bytes)
    collector = claude_code_collector(store, True, settings.max_body_bytes, root=root,
                                      on_session_update=glass.sync_cli)
    collector.scan()
    sessions = glass.snapshot()["sessions"]
    assert len(sessions) == 1
    session = sessions[0]
    assert session["agent"] == "Claude Code"
    encoded = json.dumps(session)
    assert SECRET not in encoded
    assert "[REDACTED]" in encoded
    assert any(item["kind"] == "cli_snapshot" for item in session["items"])


def codex_records() -> list[dict]:
    return [
        {"timestamp": "2026-01-01T00:00:00Z", "type": "session_meta", "payload": {
            "session_id": "codex-session-1", "id": "codex-session-1",
            "timestamp": "2026-01-01T00:00:00Z", "cwd": "/synthetic",
            "cli_version": "0.166.0", "originator": "codex-tui", "source": "vscode"}},
        {"timestamp": "2026-01-01T00:00:01Z", "type": "response_item", "payload": {
            "type": "message", "id": "msg_u1", "role": "user",
            "content": [{"type": "input_text", "text": "Run the fixture"}]}},
        {"timestamp": "2026-01-01T00:00:02Z", "type": "event_msg", "payload": {
            "type": "thread_settings_applied", "thread_id": "thread-1",
            "thread_settings": {"model": "fixture-codex",
                                "model_provider_id": "openai"}}},
        {"timestamp": "2026-01-01T00:00:03Z", "type": "response_item", "payload": {
            "type": "message", "id": "msg_a1", "role": "assistant",
            "content": [{"type": "output_text", "text": "Running."}]}},
        {"timestamp": "2026-01-01T00:00:04Z", "type": "response_item", "payload": {
            "type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "shell",
            "arguments": "{\"command\": \"echo hello\"}"}},
        {"timestamp": "2026-01-01T00:00:05Z", "type": "response_item", "payload": {
            "type": "function_call_output", "call_id": "call_1", "output": "hello"}},
        {"timestamp": "2026-01-01T00:00:06Z", "type": "event_msg", "payload": {
            "type": "token_count", "info": {"total_token_usage": {
                "input_tokens": 100, "cached_input_tokens": 10, "output_tokens": 20,
                "reasoning_output_tokens": 5, "total_tokens": 125}}}},
        {"timestamp": "2026-01-01T00:00:07Z", "type": "event_msg", "payload": {
            "type": "token_count", "info": {"total_token_usage": {
                "input_tokens": 150, "cached_input_tokens": 20, "output_tokens": 30,
                "reasoning_output_tokens": 5, "total_tokens": 185}}}},
        {"timestamp": "2026-01-01T00:00:08Z", "type": "world_state",
         "payload": {"full": True}},
    ]


def write_rollout(path: Path, records: list[dict], *, compressed: bool = True) -> None:
    data = "".join(json.dumps(record) + "\n" for record in records).encode()
    if compressed:
        data = zstandard.ZstdCompressor().compress(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


@pytest.fixture
def codex_source(tmp_path):
    root = tmp_path / "user" / ".codex" / "sessions"
    write_rollout(
        root / "2026" / "01" / "01" / "rollout-2026-01-01T00-00-00-codex-session-1.jsonl.zst",
        codex_records(),
    )
    return root


@pytest.mark.parametrize("capture_content", [True, False])
@pytest.mark.parametrize("retain", [True, False])
def test_codex_imports_rollout_with_cumulative_usage(
    settings, codex_source, capture_content, retain,
):
    root = codex_source
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = codex_collector(store, capture_content, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "watching"
    assert collector.files == 1
    assert collector.imported_events == 6
    assert collector.omitted_entries == 2
    trail = store.trails()["items"][0]
    assert trail["source_types"] == "codex_session"
    assert trail["model"] == "fixture-codex"
    assert trail["request_count"] == 1
    exported = store.export(trail["trail_id"])
    kinds = [event["kind"] for event in exported["events"]]
    assert kinds.count("user.message") == 1
    assert kinds.count("assistant.message") == 1
    assert kinds.count("tool.declared") == 1
    assert kinds.count("tool.completed") == 1
    assert kinds.count("usage.session") == 2
    declared = next(event for event in exported["events"]
                    if event["kind"] == "tool.declared")
    assert declared["attributes"]["tool_name"] == "shell"
    completed = next(event for event in exported["events"]
                     if event["kind"] == "tool.completed")
    assert completed["attributes"]["tool_call_id"] == "call_1"
    assert len(exported["relationships"]) == 1
    snapshots = [event for event in exported["events"] if event["kind"] == "usage.session"]
    assert all(event["attributes"]["usage_scope"] == "cumulative_session_model"
               for event in snapshots)
    report = Monitoring(store).report(MonitoringQuery())
    cumulative = report["cumulative_usage"]
    assert cumulative["sessions"] == 1
    assert cumulative["models"][0]["input_tokens"] == 150
    assert cumulative["models"][0]["output_tokens"] == 30
    # The reported total includes reasoning output; normalized totals stay
    # consistent with the reported input/output counters.
    assert cumulative["models"][0]["total_tokens"] == 180
    encoded = json.dumps(exported)
    assert ("Running." in encoded) == capture_content


def test_codex_plain_jsonl_and_malformed_compression(settings, codex_source):
    root = codex_source
    write_rollout(
        root / "2026" / "01" / "02" / "rollout-plain.jsonl",
        codex_records(), compressed=False,
    )
    broken = root / "2026" / "01" / "03" / "rollout-broken.jsonl.zst"
    broken.parent.mkdir(parents=True)
    broken.write_bytes(b"not a zstd frame at all")
    store = Store(settings.home)
    collector = codex_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "degraded"
    assert collector.files == 3
    assert any("compressed" in error.lower() or "malformed" in error.lower()
               for error in collector.errors)
    trails = store.trails()["items"]
    # Both valid files describe the same Codex session; events deduplicate.
    assert len(trails) == 1


def test_codex_freshness_and_unchanged_rescan(settings, codex_source):
    root = codex_source
    path = next(root.rglob("*.jsonl.zst"))
    old = time.time() - 3600
    os.utime(path, (old, old))
    store = Store(settings.home)
    collector = codex_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.files == 0
    assert collector.imported_events == 0
    os.utime(path, None)
    collector.scan()
    assert collector.files == 1
    imported = collector.imported_events
    collector.scan()
    assert collector.imported_events == imported


def gemini_logs() -> list[dict]:
    return [
        {"sessionId": "g-session-1", "messageId": 0, "type": "user", "message": "/help",
         "timestamp": "2026-01-01T00:00:00Z"},
        {"sessionId": "abcd1234-0000-0000-0000-000000000000", "messageId": 1,
         "type": "user", "message": "covered by the chats session file",
         "timestamp": "2026-01-01T00:00:01Z"},
    ]


def gemini_session() -> dict:
    return {
        "sessionId": "abcd1234-0000-0000-0000-000000000000", "projectHash": "synthetic",
        "startTime": "2026-01-01T00:00:00Z", "lastUpdated": "2026-01-01T00:00:03Z",
        "messages": [
            {"id": "m1", "timestamp": "2026-01-01T00:00:00Z", "type": "user",
             "content": "Look at this"},
            {"id": "m2", "timestamp": "2026-01-01T00:00:02Z", "type": "gemini",
             "content": "Checking.", "model": "fixture-gemini",
             "thoughts": [{"subject": "t", "description": "private thought"}],
             "tokens": {"input": 10, "output": 5, "cached": 2, "thoughts": 1, "total": 15},
             "toolCalls": [{"id": "call_1", "name": "read_file",
                            "args": {"path": "synthetic.txt"}}]},
        ],
    }


@pytest.fixture
def gemini_source(tmp_path):
    root = tmp_path / "user" / ".gemini" / "tmp"
    project = root / ("a" * 64)
    (project / "chats").mkdir(parents=True)
    (project / "logs.json").write_text(json.dumps(gemini_logs()))
    (project / "chats" / "session-2026-01-01T00-00-abcd1234.json").write_text(
        json.dumps(gemini_session())
    )
    return root


@pytest.mark.parametrize("capture_content", [True, False])
@pytest.mark.parametrize("retain", [True, False])
def test_gemini_imports_logs_and_session_files(
    settings, gemini_source, capture_content, retain,
):
    root = gemini_source
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = gemini_cli_collector(store, capture_content, settings.max_body_bytes,
                                     root=root)
    collector.scan()
    assert collector.status == "watching"
    assert collector.files == 2
    assert collector.imported_events == 5
    trails = store.trails()["items"]
    # logs.json and the chats session file are separate Trails.
    assert len(trails) == 2
    assert all(trail["source_types"] == "gemini_cli_session" for trail in trails)
    assert sum(int(str(trail["event_count"])) for trail in trails) == 5
    exported = json.dumps([store.export(trail["trail_id"])
                           for trail in store.trails()["items"]])
    assert ("/help" in exported) == capture_content
    assert "covered by the chats session file" not in exported
    assert ("Look at this" in exported) == capture_content
    assert ("Checking." in exported) == capture_content
    assert "private thought" not in exported
    kinds = json.loads(exported)
    flat = [event for trail in kinds for event in trail["events"]]
    assert sorted(event["kind"] for event in flat) == sorted([
        "user.message", "user.message", "assistant.message", "usage.reported",
        "tool.declared",
    ])
    usage = next(event for event in flat if event["kind"] == "usage.reported")
    assert usage["attributes"]["usage"] == {
        "input_tokens": 10, "output_tokens": 5, "cached_input_tokens": 2,
        "reasoning_tokens": 1, "total_tokens": 15,
    }
    tool = next(event for event in flat if event["kind"] == "tool.declared")
    assert tool["attributes"]["tool_name"] == "read_file"
    report = Monitoring(store).report(MonitoringQuery())
    assert report["summary"]["responses"] == 1
    assert report["summary"]["reported_input_tokens"] == 10


def test_gemini_malformed_store_degrades(settings, gemini_source):
    root = gemini_source
    (root / ("a" * 64) / "logs.json").write_text("{broken json")
    store = Store(settings.home)
    collector = gemini_cli_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    assert collector.status == "degraded"
    assert collector.files == 2


def test_gemini_unchanged_rescan_and_empty_log(settings, gemini_source):
    root = gemini_source
    store = Store(settings.home)
    collector = gemini_cli_collector(store, True, settings.max_body_bytes, root=root)
    collector.scan()
    imported = collector.imported_events
    collector.scan()
    assert collector.imported_events == imported
    empty = root / ("b" * 64)
    empty.mkdir()
    (empty / "logs.json").write_text("[]")
    collector.scan()
    assert collector.status == "watching"
    assert collector.files == 3
    assert collector.imported_events == imported


def mcp_home(tmp_path: Path) -> Path:
    home = tmp_path / "mcp-home"
    (home / ".config" / "Code" / "User").mkdir(parents=True)
    (home / ".gemini").mkdir()
    (home / ".claude.json").write_text(json.dumps({
        "mcpServers": {"filesafe": {"command": "npx", "args": ["-y", "filesafe"],
                                    "env": {"TOKEN": SECRET}}},
        "projects": {"/synthetic": {"mcpServers": {
            "proj-server": {"type": "http",
                            "url": "https://mcp.example.invalid/v1?token=" + SECRET}}}},
    }))
    (home / ".codex").mkdir()
    (home / ".codex" / "config.toml").write_text(
        '[mcp_servers.node_repl]\ncommand = "node-repl"\nargs = []\nenv = {}\n'
        '[mcp_servers.remote]\nurl = "https://remote.example.invalid:8443/mcp'
        '?token=' + SECRET + '"\n'
    )
    (home / ".gemini" / "settings.json").write_text(json.dumps({
        "mcpServers": {"gserver": {"httpUrl": "https://g.example.invalid/sse",
                                   "command": "gcmd"}},
    }))
    (home / ".config" / "Code" / "User" / "mcp.json").write_text("{broken json")
    return home


def test_mcp_inventory_discovers_and_sanitizes(tmp_path, monkeypatch):
    home = mcp_home(tmp_path)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / ".mcp.json").write_text(json.dumps({
        "mcpServers": {"local": {"command": "local-cmd", "args": ["a"]}},
    }))
    monkeypatch.setattr("sitrails.cli_sessions.Path.home", lambda: home)
    store = Store(tmp_path / "data")
    scanner = McpInventoryScanner(store, workspace_roots=[str(workspace)])
    scanner.scan()
    by_name = {str(server["name"]): server for server in scanner.servers}
    assert set(by_name) == {"filesafe", "proj-server", "node_repl", "remote",
                            "gserver", "local"}
    assert by_name["filesafe"]["transport"] == "stdio"
    assert by_name["filesafe"]["source"] == "claude_code"
    assert by_name["filesafe"]["args_count"] == 2
    assert by_name["filesafe"]["env_count"] == 1
    assert by_name["proj-server"]["transport"] == "http"
    assert by_name["proj-server"]["url_host"] == "mcp.example.invalid"
    assert by_name["node_repl"]["source"] == "codex"
    assert by_name["node_repl"]["transport"] == "stdio"
    assert by_name["remote"]["source"] == "codex"
    assert by_name["remote"]["transport"] == "http"
    assert by_name["remote"]["url_host"] == "remote.example.invalid:8443"
    assert by_name["gserver"]["source"] == "gemini_cli"
    assert by_name["gserver"]["transport"] == "http"
    assert by_name["gserver"]["url_host"] == "g.example.invalid"
    assert by_name["local"]["source"] == "project:workspace"
    encoded = json.dumps(scanner.servers)
    assert SECRET not in encoded
    assert scanner.status == "degraded"
    assert any("vscode: Malformed JSON configuration" in error for error in scanner.errors)
    checkpoint = store.source_checkpoint("mcp-inventory")
    assert checkpoint is not None
    assert checkpoint["last_scan"] == scanner.last_scan
    disclosure = scanner.disclosure()
    assert disclosure["status"] == "degraded"
    assert disclosure["scope"]


def test_mcp_inventory_missing_configs_are_quiet(tmp_path, monkeypatch):
    home = tmp_path / "empty-home"
    home.mkdir()
    # A configuration file without the servers key is normal, not an error.
    (home / ".claude.json").write_text(json.dumps({"projects": {}}))
    monkeypatch.setattr("sitrails.cli_sessions.Path.home", lambda: home)
    store = Store(tmp_path / "data")
    scanner = McpInventoryScanner(store)
    scanner.scan()
    assert scanner.status == "watching"
    assert scanner.servers == []
    assert scanner.errors == []


def test_mcp_inventory_non_object_servers_value_degrades(tmp_path, monkeypatch):
    home = tmp_path / "bad-home"
    home.mkdir()
    (home / ".claude.json").write_text(json.dumps({"mcpServers": "nope"}))
    monkeypatch.setattr("sitrails.cli_sessions.Path.home", lambda: home)
    store = Store(tmp_path / "data")
    scanner = McpInventoryScanner(store)
    scanner.scan()
    assert scanner.status == "degraded"
    assert any("not an object" in error for error in scanner.errors)
    assert scanner.servers == []


def test_mcp_inventory_bounded_count(tmp_path, monkeypatch):
    home = mcp_home(tmp_path)
    monkeypatch.setattr("sitrails.cli_sessions.Path.home", lambda: home)
    monkeypatch.setattr("sitrails.cli_sessions.MAX_MCP_SERVERS", 2)
    store = Store(tmp_path / "data")
    scanner = McpInventoryScanner(store)
    scanner.scan()
    assert len(scanner.servers) == 2
    assert scanner.status == "degraded"
    assert any("limit" in error for error in scanner.errors)


def test_mcp_inventory_malformed_codex_toml_degrades(tmp_path, monkeypatch):
    home = tmp_path / "toml-home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text("[mcp_servers\nbroken = =\n")
    monkeypatch.setattr("sitrails.cli_sessions.Path.home", lambda: home)
    store = Store(tmp_path / "data")
    scanner = McpInventoryScanner(store)
    scanner.scan()
    assert scanner.status == "degraded"
    assert any(error.startswith("codex:") for error in scanner.errors)


@pytest.mark.asyncio
async def test_cli_status_disclosure_and_toggle(settings, tmp_path, monkeypatch):
    home = tmp_path / "fake-home"
    (home / ".claude" / "projects").mkdir(parents=True)
    (home / ".codex" / "sessions").mkdir(parents=True)
    (home / ".gemini" / "tmp").mkdir(parents=True)
    monkeypatch.setattr("sitrails.cli_sessions.Path.home", lambda: home)
    monkeypatch.setattr("sitrails.collector.Path.home", lambda: home)
    monkeypatch.setattr("sitrails.pi.Path.home", lambda: home)
    app_settings = replace(
        settings, copilot_auto_discover=True, proxy_enabled=False,
        copilot_sessions=None,
    )
    app = create_app(app_settings)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            status = (await client.get("/api/status")).json()
            assert "Claude Code persisted sessions and tool reports (read-only)" \
                in status["observing"]
            assert "Codex persisted sessions and tool reports (read-only)" \
                in status["observing"]
            assert "Gemini CLI persisted sessions and tool reports (read-only)" \
                in status["observing"]
            assert "Configured MCP server inventory (configuration-reported)" \
                in status["observing"]
            assert status["claude_code"]["enabled"] is True
            assert status["codex"]["enabled"] is True
            assert status["gemini_cli"]["enabled"] is True
            assert status["mcp_inventory"]["enabled"] is True
            current = (await client.get("/api/settings")).json()["preferences"]
            updated = await client.put(
                "/api/settings", json={**current, "claude_code_enabled": False},
            )
            assert updated.status_code == 200
            status = (await client.get("/api/status")).json()
            assert status["claude_code"] == {"enabled": False}
            assert status["codex"]["enabled"] is True