# Development

```sh
uv sync --locked
uv run sitrails start
```

The backend serves UI assets directly; reload the browser after editing them.
App artwork is generated from the road-to-skyline bitmap design with
`uv run --extra tray python tools/generate_icon.py`. This updates the packaged
PNG, multi-resolution Windows ICO, and macOS ICNS assets together. Reinstall the
app launcher to apply updated artwork to native shortcuts.

The whitepaper PDF is generated from `docs/assets/sitrails-whitepaper.html`.
After updating the print source, regenerate it with Chrome from the repository
root and inspect the resulting pages:

```sh
google-chrome --headless --disable-gpu --no-pdf-header-footer \
	--print-to-pdf="$PWD/docs/Sitrails-Whitepaper.pdf" \
	"file://$PWD/docs/assets/sitrails-whitepaper.html"
```

For backend reload during development:

```sh
uv run uvicorn sitrails.app:create_app --factory --host 127.0.0.1 --port 8000 --reload --no-access-log --no-proxy-headers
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

On Windows, the same `uv` commands use the repository's `.venv\Scripts`
environment. Use `uv sync --locked --all-extras` to exercise native tray, S3 and GGUF Radar
tests. Windows installer tests use temporary profiles and stub commands; they
never install or start the user's recorder. Native launcher tests use Windows
Script Host to verify harmless argument roundtrips. Symlink tests require
Developer Mode or symlink privilege and explicitly skip when that prerequisite
is unavailable. Unix shell-installer tests run only on Unix.

Browser test (optional; downloads Chromium once):

```sh
uv run playwright install chromium
uv run pytest tests/test_browser.py --browser-tests
```

The browser test starts its own ephemeral loopback servers and temporary data
directory; it does not write the user's recorder data. CLI `doctor` checks the
configured upstream without submitting a model prompt.

GGUF Radar is an exact-pinned optional dependency (`radar` extra). Real-scanner
tests build harmless synthetic GGUF files with Radar's own fixture builder and
skip when the extra is absent. Dependabot opens a weekly pull request for new
`gguf-radar` releases; never auto-merge it. To accept an upgrade, update
`SUPPORTED_RADAR_VERSION` in `model_inspection.py` together with the pin and
lockfile, review upstream changes to the JSON report, exit codes and CLI
flags, and run the full suite including browser tests.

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
Pi live tests use a synthetic extension harness and temporary loopback servers.
When the Pi CLI is installed, an isolated CLI test uses a fake local model
provider and fake user directories; it never loads the user's Pi configuration
or forwards to a real model.
