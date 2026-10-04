# Development

```sh
uv sync --locked
uv run sitrails start
```

The backend serves UI assets directly; reload the browser after editing them.
For backend reload during development:

```sh
uv run uvicorn sitrails.app:create_app --factory --host 127.0.0.1 --port 7400 --reload --no-access-log --no-proxy-headers
```

Tests use deterministic upstream fixtures, not provider keys or a real model.
They cover migrations, normalization, first-class cross-Trail relationships,
redaction, permissions, digest validation, searches, exports, proxy errors,
SSE fragmentation, caps, and cancellation.

```sh
uv run pytest
uv run ruff check .
uv run mypy
uv build
```

Browser test (optional; downloads Chromium once):

```sh
uv run playwright install chromium
uv run pytest tests/test_browser.py --browser-tests
```

The browser test starts its own ephemeral loopback servers and temporary data
directory; it does not write the user's recorder data. CLI `doctor` checks the
configured upstream without submitting a model prompt.

Migrations are ordered SQL scripts embedded in the wheel. Increase schema
versions monotonically and test both fresh initialization and upgrades.
Do not change an already-released migration; add another. Exports have an
independent schema version. Evidence is append-only; Trail summaries are
projections. Do not add telemetry, broad log dumps, or real secrets to fixtures.
Do not commit captured databases, object directories, or exports, even if
redacted. Real prompts and outputs can remain sensitive.

Passive capture tests use synthetic native mutation logs and SDK event logs.
They verify source files remain unchanged, incremental appends and compaction
deduplicate correctly, malformed/partial records have explicit health states,
secret canaries never reach storage, and schema-1 databases upgrade to schema 2.
The passive browser test exercises actual polling without manual rescan or an
upstream model server. Do not add real user transcripts to test fixtures.
Automatic discovery tests use isolated fake user stores. They check that
untouched archives are not parsed, multiple supported sources are found, new
sessions appear without restarting, source discovery errors are visible, and
default startup requires neither a source path nor a model endpoint.
