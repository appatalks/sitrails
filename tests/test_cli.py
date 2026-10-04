from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace

import httpx
from network import serve

from sitrails.app import create_app
from sitrails.cli import doctor


def cli(base, *args):
    port = base.rsplit(":", 1)[1]
    return subprocess.run(
        [sys.executable, "-c", "from sitrails.cli import main; main()", "--port", port, *args],
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_cli_workflows_against_live_recorder(settings):
    def upstream(request):
        return httpx.Response(200, json={"model": "fixture", "choices": []})

    with serve(
        lambda port: create_app(replace(settings, port=port), httpx.MockTransport(upstream))
    ) as (_, base):
        with httpx.Client(trust_env=False) as client:
            response = client.post(
                base + "/v1/chat/completions",
                json={
                    "model": "fixture",
                    "messages": [{"role": "user", "content": "CLI sorted Trail"}],
                },
            )
        trail = response.headers["x-sitrails-trail-id"]
        status = cli(base, "status")
        assert status.returncode == 0 and json.loads(status.stdout)["recording"]
        trails = cli(base, "trails", "--query", "model:fixture")
        assert trails.returncode == 0 and json.loads(trails.stdout)["total"] == 1
        sorted_trails = cli(
            base,
            "trails",
            "--sort",
            "name",
            "--order",
            "asc",
            "--source",
            "openai_proxy",
            "--type",
            "activity",
        )
        assert sorted_trails.returncode == 0
        assert json.loads(sorted_trails.stdout)["items"][0]["title_event_id"]
        inspect = cli(base, "inspect", trail, "--limit", "1", "--offset", "1")
        assert inspect.returncode == 0
        assert json.loads(inspect.stdout)["items"][0]["kind"] == "model.response"
        export = cli(base, "export", trail)
        assert export.returncode == 0 and json.loads(export.stdout)["format"] == "sitrails.trail"
        bad_query = cli(base, "trails", "--query", "status:unknown")
        assert bad_query.returncode == 1 and "Invalid status" in bad_query.stderr


def test_doctor_without_model_server(settings, monkeypatch, capsys):
    real_client = httpx.Client

    def unavailable(request):
        raise httpx.ConnectError("synthetic-secret")

    monkeypatch.setattr(
        "sitrails.cli.httpx.Client",
        lambda **kwargs: real_client(
            transport=httpx.MockTransport(unavailable),
            **kwargs,
        ),
    )
    assert not doctor(settings)
    output = capsys.readouterr().out
    assert "Upstream: unreachable" in output and "synthetic-secret" not in output


def test_cli_discovery_does_not_read_sources(tmp_path):
    import os

    root = tmp_path / "Code/User/workspaceStorage/workspace/chatSessions"
    root.mkdir(parents=True)
    (root / "unreadable.jsonl").write_text("This is not session data")
    environment = {**os.environ, "XDG_CONFIG_HOME": str(tmp_path), "HOME": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, "-c", "from sitrails.cli import main; main()", "copilot-paths"],
        env=environment,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0 and str(root) in result.stdout
    assert "This is not session data" not in result.stdout
