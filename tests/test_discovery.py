from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import time
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from test_copilot import native_document, sdk_records, write_log

from sitrails.app import create_app
from sitrails.collector import AutomaticCopilotCollector, CopilotCollector, discover_directories
from sitrails.config import Settings
from sitrails.storage import Store
from sitrails.vscode_usage import VSCodeUsageCollector


@pytest.fixture
def discovery_home(tmp_path, monkeypatch):
    home = tmp_path / "user"
    home.mkdir()
    monkeypatch.setattr("sitrails.collector.Path.home", lambda: home)
    monkeypatch.setattr("sitrails.collector.sys.platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    return home


def sdk_directory(home, name):
    source = home / ".copilot/session-state" / name
    source.mkdir(parents=True)
    write_log(source / "events.jsonl", sdk_records())
    return source


def test_discovery_reuses_directory_entry_metadata(discovery_home, monkeypatch):
    root = discovery_home / "stores"
    expected = []
    for index in range(12):
        candidate = root / f"workspace-{index}" / "chatSessions"
        candidate.mkdir(parents=True)
        expected.append(candidate)
    original_stat = os.stat
    original_lstat = os.lstat
    child_stats = []

    def stat(path, *args, **kwargs):
        if Path(path).parent == root:
            child_stats.append(path)
        return original_stat(path, *args, **kwargs)

    def lstat(path, *args, **kwargs):
        if Path(path).parent == root:
            child_stats.append(path)
        return original_lstat(path, *args, **kwargs)

    with monkeypatch.context() as scoped:
        scoped.setattr(os, "stat", stat)
        scoped.setattr(os, "lstat", lstat)
        result = discover_directories([root])
    assert result == sorted(expected)
    assert not child_stats


def test_discovery_entry_limit_counts_unsupported_files(discovery_home, monkeypatch):
    root = discovery_home / "stores"
    root.mkdir()
    for index in range(3):
        (root / f"unrelated-{index}").touch()
    monkeypatch.setattr("sitrails.collector.MAX_DISCOVERY_ENTRIES", 2)
    with pytest.raises(ValueError, match="entry limit"):
        discover_directories([root])


@pytest.mark.skipif(os.name == "nt", reason="Symlinks require Windows privileges")
def test_discovery_still_rejects_symlinked_roots_and_children(discovery_home):
    root = discovery_home / "stores"
    root.mkdir()
    external = discovery_home / "external"
    (external / "chatSessions").mkdir(parents=True)
    (root / "linked").symlink_to(external, target_is_directory=True)
    assert discover_directories([root]) == []
    linked_root = discovery_home / "linked-stores"
    linked_root.symlink_to(root, target_is_directory=True)
    with pytest.raises(ValueError, match="Symlinked"):
        discover_directories([linked_root])


def test_archived_discovery_shares_checkpoint_connection(settings, discovery_home, monkeypatch):
    old = time.time() - 600
    for index in range(12):
        source = sdk_directory(discovery_home, f"archive-{index}")
        os.utime(source / "events.jsonl", (old, old))
    collector = AutomaticCopilotCollector(Store(settings.home), False, settings.max_body_bytes)
    original_connect = sqlite3.connect
    connections = []

    def connect(*args, **kwargs):
        connections.append(args[0])
        return original_connect(*args, **kwargs)

    with monkeypatch.context() as scoped:
        scoped.setattr(sqlite3, "connect", connect)
        collector.scan()
        collector.scan()
    assert not collector.state.errors
    assert collector.state.files == 0
    assert collector.directories_found == 12
    assert collector.store.trails()["total"] == 0
    assert len(connections) <= 2


def test_empty_discovery_does_not_open_checkpoint_database(settings, discovery_home, monkeypatch):
    collector = AutomaticCopilotCollector(Store(settings.home), False, settings.max_body_bytes)
    with monkeypatch.context() as scoped:
        scoped.setattr(sqlite3, "connect", lambda *args, **kwargs: pytest.fail("Unneeded database"))
        collector.scan()
    assert collector.state.status == "searching"
    assert collector.directories_found == 0


def test_archive_eligibility_observes_new_checkpoints(settings, discovery_home):
    source = sdk_directory(discovery_home, "archive-with-new-checkpoint")
    path = source / "events.jsonl"
    old = time.time() - 600
    os.utime(path, (old, old))
    collector = AutomaticCopilotCollector(Store(settings.home), False, settings.max_body_bytes)
    collector.scan()
    assert collector.state.files == 0
    explicit = CopilotCollector(source, collector.store, False, settings.max_body_bytes)
    explicit.scan()
    assert not explicit.state.errors
    assert path.stat().st_mtime == old
    collector.scan()
    assert not collector.state.errors
    assert collector.state.files == 1
    assert collector.store.trails()["total"] == 1


def test_shared_checkpoint_connection_failure_is_masked_and_recovers(
    settings, discovery_home, monkeypatch,
):
    sdk_directory(discovery_home, "healthy-sdk")
    collector = AutomaticCopilotCollector(Store(settings.home), False, settings.max_body_bytes)

    def unavailable(*args, **kwargs):
        raise sqlite3.OperationalError("synthetic-private-database-location")

    with monkeypatch.context() as scoped:
        scoped.setattr(sqlite3, "connect", unavailable)
        collector.scan()
    assert collector.state.status == "degraded"
    assert "OperationalError" in json.dumps(collector.disclosure())
    assert "synthetic-private-database-location" not in json.dumps(collector.disclosure())
    collector.scan()
    assert collector.state.status == "watching"
    assert collector.store.trails()["total"] == 1


async def test_idle_polling_discovers_new_session_without_manual_scan(
    settings, discovery_home, monkeypatch,
):
    from network import wait_for_catch_up

    monkeypatch.setattr("sitrails.app.IDLE_POLL_SECONDS", 0.3)
    monkeypatch.setattr("sitrails.app.HOUSEKEEPING_INTERVAL_SECONDS", 0.02)
    app = create_app(replace(settings, copilot_auto_discover=True, proxy_enabled=False))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            await wait_for_catch_up(client)
            assert app.state.store.trails()["total"] == 0
            sdk_directory(discovery_home, "new-sdk")
            await asyncio.sleep(0.08)
            assert app.state.store.trails()["total"] == 0
            deadline = asyncio.get_running_loop().time() + 2
            while app.state.store.trails()["total"] == 0:
                assert asyncio.get_running_loop().time() < deadline
                await asyncio.sleep(0.01)
            status = (await client.get("/api/status")).json()
            assert status["copilot"]["poll_seconds"] == 60
            assert status["pi"]["poll_seconds"] == 60
            assert VSCodeUsageCollector(app.state.store, []).disclosure()["poll_seconds"] == 60


async def test_native_coverage_gaps_do_not_mark_automatic_recording_failed(
    settings, discovery_home, monkeypatch
):
    from network import wait_for_catch_up

    monkeypatch.setattr("sitrails.native_tail.MAX_SCALAR_BYTES", 512)
    directory = discovery_home / ".config/Code/User/workspaceStorage/workspace/chatSessions"
    directory.mkdir(parents=True)
    for index in range(2):
        document = native_document()
        document["sessionId"] = f"coverage-session-{index}"
        document["requests"][0]["message"]["text"] = "synthetic oversize " * 64
        write_log(directory / f"{uuid4()}.jsonl", [{"kind": 0, "v": document}])
    app = create_app(replace(settings, copilot_auto_discover=True, proxy_enabled=False))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            await wait_for_catch_up(client)
            status = (await client.get("/api/status")).json()
            assert status["recording"] is True
            assert status["degraded"] is False
            assert status["coverage_gaps"] == 2
            assert status["copilot"]["coverage_gaps"] == 2
            assert status["copilot"]["sources"][0]["coverage_gaps"] == 2
            assert status["copilot"]["coverage_warnings"]
            assert not status["copilot"]["errors"]


@pytest.mark.parametrize("retain", [True, False])
def test_auto_discovers_multiple_sources_and_skips_archives(settings, discovery_home, retain):
    sdk = sdk_directory(discovery_home, "recent-sdk")
    native = discovery_home / ".config/Code - Insiders/User/workspaceStorage/workspace/chatSessions"
    native.mkdir(parents=True)
    active = native / f"{uuid4()}.jsonl"
    archived = native / f"{uuid4()}.jsonl"
    write_log(active, [{"kind": 0, "v": native_document()}])
    archived.write_text("Malformed historical content must not even be parsed\n")
    old = time.time() - 600
    os.utime(archived, (old, old))
    old_sdk = sdk_directory(discovery_home, "archived-sdk")
    os.utime(old_sdk / "events.jsonl", (old, old))
    originals = {path: path.read_bytes() for path in [active, archived, sdk / "events.jsonl"]}
    stamps = {path: path.stat().st_mtime_ns for path in originals}
    store = Store(settings.home)
    store.save_preferences({"audit_trails_enabled": retain})
    collector = AutomaticCopilotCollector(store, False, settings.max_body_bytes)
    collector.scan()
    assert collector.state.status == "watching"
    assert collector.state.files == 2
    assert store.trails()["total"] == 2
    assert collector.directories_found == 3
    disclosure = collector.disclosure()
    assert disclosure["mode"] == "automatic"
    assert len(disclosure["sources"]) == 2
    assert disclosure["recent_seconds"] == 300
    assert all(
        path.read_bytes() == content and path.stat().st_mtime_ns == stamps[path]
        for path, content in originals.items()
    )
    imported = collector.state.imported_events
    collector.scan()
    assert collector.state.imported_events == imported
    assert not list(store.objects.path.iterdir())
    if not retain:
        restarted_store = Store(settings.home)
        restarted = AutomaticCopilotCollector(restarted_store, False, settings.max_body_bytes)
        restarted.scan()
        assert not restarted.state.errors
        assert restarted_store.trails()["total"] == 0


def test_discovery_finds_sources_created_after_startup(settings, discovery_home):
    collector = AutomaticCopilotCollector(Store(settings.home), False, settings.max_body_bytes)
    collector.scan()
    assert collector.state.status == "searching"
    assert not collector.disclosure()["sources"]
    source = sdk_directory(discovery_home, "new-session")
    collector.scan()
    assert collector.state.status == "watching"
    assert collector.store.trails()["total"] == 1
    assert collector.disclosure()["sources"][0]["directory"] == str(source)
    (source / "events.jsonl").unlink()
    source.rmdir()
    collector.scan()
    assert collector.state.status == "searching"
    assert collector.store.trails()["total"] == 1


def test_old_session_is_picked_up_when_it_changes(settings, discovery_home):
    source = sdk_directory(discovery_home, "old-session")
    old = time.time() - 600
    os.utime(source / "events.jsonl", (old, old))
    collector = AutomaticCopilotCollector(Store(settings.home), False, settings.max_body_bytes)
    collector.scan()
    assert collector.state.files == 0
    write_log(source / "events.jsonl", sdk_records())
    collector.scan()
    assert collector.state.files == 1 and collector.store.trails()["total"] == 1


def test_discovery_errors_do_not_block_healthy_roots(settings, discovery_home, monkeypatch):
    sdk_directory(discovery_home, "healthy-sdk")
    real_discover = discover_directories

    def discovery(roots):
        if roots[0].name == "workspaceStorage":
            raise PermissionError("synthetic-private-path")
        return real_discover(roots)

    monkeypatch.setattr("sitrails.collector.discover_directories", discovery)
    collector = AutomaticCopilotCollector(Store(settings.home), False, settings.max_body_bytes)
    collector.scan()
    assert collector.state.status == "degraded"
    assert collector.store.trails()["total"] == 1
    assert "synthetic-private-path" not in json.dumps(collector.disclosure())
    monkeypatch.setattr("sitrails.collector.discover_directories", real_discover)
    collector.scan()
    assert collector.state.status == "watching"


async def test_automatic_passive_api_with_no_source_selection(settings, discovery_home):
    from network import wait_for_catch_up

    source = sdk_directory(discovery_home, "auto-session")

    def upstream(request):
        raise AssertionError("Automatic passive capture must not send model traffic")

    app = create_app(
        replace(
            settings,
            proxy_enabled=False,
            copilot_auto_discover=True,
            capture_content=False,
        ),
        httpx.MockTransport(upstream),
    )
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            await wait_for_catch_up(client)
            status = (await client.get("/api/status")).json()
            assert not status["proxy_enabled"] and status["copilot"]["mode"] == "automatic"
            assert status["copilot"]["status"] == "watching"
            assert status["copilot"]["sources"][0]["directory"] == str(source)
            assert (await client.get("/api/trails")).json()["total"] == 1
            assert (await client.get("/v1/models")).status_code == 404
            scan = (await client.post("/api/collectors/copilot/scan")).json()
            assert scan["imported_events"] == status["copilot"]["imported_events"]


def test_new_default_and_explicit_proxy_environment(monkeypatch, settings):
    for key in (
        "SITRAILS_UPSTREAM",
        "SITRAILS_PROXY_ENABLED",
        "SITRAILS_COPILOT_SESSIONS",
        "SITRAILS_COPILOT_AUTO_DISCOVER",
    ):
        monkeypatch.delenv(key, raising=False)
    default = Settings.from_env()
    assert default.copilot_auto_discover and not default.proxy_enabled
    assert default.copilot_sessions is None
    monkeypatch.setenv("SITRAILS_UPSTREAM", "http://127.0.0.1:8080/v1")
    assert Settings.from_env().proxy_enabled
    monkeypatch.setenv("SITRAILS_PROXY_ENABLED", "false")
    assert not Settings.from_env().proxy_enabled
    monkeypatch.setenv("SITRAILS_COPILOT_AUTO_DISCOVER", "invalid")
    with pytest.raises(ValueError, match="AUTO_DISCOVER"):
        Settings.from_env()


def test_explicit_source_overrides_automatic_discovery(settings, discovery_home):
    one = sdk_directory(discovery_home, "one")
    sdk_directory(discovery_home, "two")
    app = create_app(replace(settings, copilot_auto_discover=True, copilot_sessions=one))
    assert app.state.collector.directory == one
    assert app.state.collector.disclosure()["mode"] == "explicit"


@pytest.fixture
def cli_apps(monkeypatch):
    apps = []

    class Server:
        def __init__(self, config):
            apps.append(config.app)

        def run(self):
            pass

    monkeypatch.setattr("sitrails.runtime.uvicorn.Server", Server)
    return apps


def test_default_cli_start_needs_no_source_argument(
    settings, discovery_home, monkeypatch, capsys, cli_apps
):
    from sitrails.cli import main

    monkeypatch.setenv("SITRAILS_HOME", str(settings.home))
    for key in (
        "SITRAILS_UPSTREAM",
        "SITRAILS_PROXY_ENABLED",
        "SITRAILS_COPILOT_SESSIONS",
        "SITRAILS_COPILOT_AUTO_DISCOVER",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr("sys.argv", ["sitrails", "start", "--metadata-only"])
    apps = cli_apps
    main()
    assert isinstance(apps[0].state.collector, AutomaticCopilotCollector)
    assert not apps[0].state.recorder.settings.proxy_enabled
    output = capsys.readouterr().out
    assert "Automatically discovering active Copilot sessions" in output


def test_explicit_proxy_cli_preserves_proxy_only_workflow(
    settings,
    discovery_home,
    monkeypatch,
    capsys,
    cli_apps,
):
    from sitrails.cli import main

    monkeypatch.setenv("SITRAILS_HOME", str(settings.home))
    monkeypatch.setattr(
        "sys.argv",
        [
            "sitrails",
            "start",
            "--upstream",
            "http://127.0.0.1:8080/v1",
            "--no-discovery",
        ],
    )
    apps = cli_apps
    main()
    assert apps[0].state.collector is None
    assert apps[0].state.recorder.settings.proxy_enabled
    assert apps[0].state.recorder.settings.upstream == "http://127.0.0.1:8080/v1"


def test_default_doctor_does_not_require_upstream(settings, discovery_home, monkeypatch, capsys):
    from sitrails.cli import doctor

    monkeypatch.setattr(
        "sitrails.cli.httpx.Client", lambda **kwargs: pytest.fail("Unexpected model I/O")
    )
    assert doctor(replace(settings, proxy_enabled=False, copilot_auto_discover=True))
    assert "automatic discovery" in capsys.readouterr().out
