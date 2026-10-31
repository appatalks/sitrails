from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
import pytest_asyncio

from sitrails.app import create_app
from sitrails.config import Settings


def pytest_addoption(parser):
    parser.addoption("--browser-tests", action="store_true", default=False)


@pytest.fixture(autouse=True)
def windows_symlink_privilege(monkeypatch, tmp_path):
    if os.name != "nt":
        return
    original = Path.symlink_to

    def symlink(path, target, target_is_directory=False):
        try:
            return original(path, target, target_is_directory=target_is_directory)
        except OSError as error:
            if error.winerror == 1314 and path.is_relative_to(tmp_path):
                pytest.skip("Windows symlink tests require Developer Mode or symlink privilege")
            raise

    monkeypatch.setattr(Path, "symlink_to", symlink)


@pytest.fixture
def directory_junction():
    if os.name != "nt":
        pytest.skip("Directory junctions are Windows-only")
    import subprocess

    created = []

    def create(link, target):
        subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
            capture_output=True, check=True,
        )
        created.append(link)

    yield create
    for link in reversed(created):
        os.rmdir(link)


@pytest.fixture
def aws_signed_url():
    access_id = "AKIA" + "EXAMPLE1" * 2
    signature = "a1" * 32
    session = "SyntheticSession0123456789%2Ftoken"
    url = ("https://bucket.example.invalid/object?X-Amz-Algorithm=AWS4-HMAC-SHA256"
           f"&X-Amz-Credential={access_id}%2F20990930%2Fus-east-1%2Fs3%2Faws4_request"
           "&X-Amz-Date=20990930T153305Z&X-Amz-Expires=3600"
           f"&X-Amz-Signature={signature}&X-Amz-Security-Token={session}")
    return {"url": url, "access_id": access_id, "signature": signature, "session": session}


@pytest.fixture
def settings(tmp_path):
    return Settings(
        home=tmp_path / "data",
        proxy_enabled=True,
        otel_enabled=False,
        copilot_auto_discover=False,
        eva_enabled=False,
        lmstudio_enabled=False,
    )


@pytest_asyncio.fixture
async def client(settings):
    async def upstream(request):
        body = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-fixture",
                "model": body["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello."}}],
                "usage": {"prompt_tokens": 8, "completion_tokens": 2, "total_tokens": 10},
            },
        )

    app = create_app(settings, httpx.MockTransport(upstream))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as client:
            yield client, app


class Chunks(httpx.AsyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            yield chunk

    async def aclose(self):
        self.closed = True


def sse(data):
    return ("data: " + json.dumps(data) + "\n\n").encode()
