# Sitrails Technical Reference

[Project overview](README.md) · [Architecture](docs/ARCHITECTURE.md) · [Development](docs/DEVELOPMENT.md)

Installation, capture coverage, navigation, monitoring, configuration, privacy,
and developer guidance for Sitrails.

## Contents

- [Getting started](#quick-start-passive-copilot-capture)
- [Optional model proxy](#optional-model-proxy)
- [Trails and inspection](#trails-and-inspection)
- [Focused navigation](#focused-navigation-no-growing-page)
- [Time windows](#time-windows)
- [Settings](#settings)
- [Monitoring and pricing](#monitoring)
- [CLI and API reference](#command-line-and-api-reference)
- [Configuration and privacy](#configuration-and-privacy)
- [Development and architecture](#development-and-architecture)

**See the trails your AI systems leave behind.**

Sitrails is a local-first provenance recorder for AI systems, with read-only
VS Code/Copilot sessions, EVA conversations/memory lineage, LM Studio model
diagnostics, an optional OpenAI-compatible proxy, a
private SQLite event log, and a local interface for inspecting and exporting Trails.

A Trail is not a chat: it is a durable collection of evidence and relationships,
capable of connecting future model, memory, tool, file, and artifact adapters.
The proxy records model traffic and tool-call **declarations**. The passive
collector records **session-reported** messages and tool activity, not independent
proof of execution.

## Quick start: passive Copilot capture

For a single-command macOS/Linux install and start, use the
[command in the project README](README.md#get-started). It installs `uv`,
installs Sitrails from the current `main` branch, and starts the local
OpenTelemetry receiver.

Open **http://127.0.0.1:8000** and **keep using Copilot normally**. No client
base URL, API key, model configuration, routing changes, or session-path
selection are needed. The model proxy is disabled unless explicitly configured.
**Redacted payload capture is on by default**, including saved message content,
tool arguments/results, and supported model input/output. Earlier metadata-only
records can recover available source payloads without overwriting original evidence.

Sitrails automatically discovers native VS Code/Insiders workspace sessions
and Copilot SDK sessions under the standard local stores. It watches files
saved within five minutes before startup or changed afterward, including
new sessions and workspaces created while it runs. Untouched older archives
are not imported. When a session is picked up, its existing history is included.

Locations and saved changes are polled every two seconds. This is not real-time
network capture or process interception: evidence appears only when Copilot saves
it. The UI displays discovery locations, automatically watched sources, scan
health, and omitted event types. With no recent activity, it shows
**Discovering AI activity**, rather than requiring you to locate files.

For sensitive sessions, add `--metadata-only` to avoid persisting conversation
and tool body content. Raw source files are read, never modified or copied.
Their permissions are not changed. VS Code/SDK retention still controls the
original source; Sitrails retains already imported evidence.

### Coverage, not a universal-capture claim

| Source | Automatic capture | Important boundary |
|---|---|---|
| Copilot | Saved messages and tool arguments/results | Only what the harness saves; not complete model context |
| EVA | Ordinary SQLite conversations, memory snapshots, explicit origin links | No protected memory, raw model stream, or unrecorded retrieval influence |
| LM Studio | Formatted model inputs and completed outputs across its clients | Requires its running server and `lms`; no per-token output or prediction IDs |
| Other local endpoints | Model-list discovery and visible coverage gaps | **Detection does not capture traffic** |
| Optional proxy | Routed OpenAI-compatible JSON/SSE | Must be explicitly configured |
| Copilot Chat OpenTelemetry | Exported traces, content, and metric points | Local receiver enabled by default; VS Code exporter settings remain explicit |
| System interception | Investigated, not enabled | Privileged helper and HTTPS plaintext handling remain future work |

EVA's default source is `~/.eva/memory.db` (or `EVA_MEMORY_DB` /
`SITRAILS_EVA_DB`). Existing ordinary conversation/memory history is included.
Sitrails opens it query-only, never migrates it, and never reads the protected
vault. Explicit memory-origin links can be followed across Trails in the GUI.

For LM Studio, Sitrails subscribes to its existing `lms log stream --json`
diagnostics on an explicit loopback port. It does **not** start/install its
daemon, alter logging settings, or reroute clients. The source reports complete
formatted outputs, not token deltas. Model/UTC-day grouping does not claim
request pairing. The GUI shows payload policy, source health, omissions, and
**detected but NOT CAPTURED** endpoints. See [system capture](docs/SYSTEM_CAPTURE.md).

### Capture built-in Copilot Chat through OpenTelemetry

Sitrails can receive VS Code's supported Copilot Chat telemetry without
rerouting the model endpoint. Start the local receiver:

```sh
sitrails start
```

The local OTLP/HTTP receiver is enabled by default. Disable it with
`--no-otel` or `SITRAILS_OTEL_ENABLED=false`; `--otel` explicitly enables it
even when that environment variable is false. CLI switches take precedence.
For releases up to v0.3.2, explicitly use `sitrails start --otel`.

For assisted setup, paste the [suggested VS Code setup prompt](README.md#set-up-with-your-vs-code-assistant)
into your assistant. For manual setup, open the Command Palette and choose
**Preferences: Open User Settings (JSON)**, then merge these keys into the
existing settings object without replacing unrelated preferences:

```json
{
  "github.copilot.chat.otel.enabled": true,
  "github.copilot.chat.otel.exporterType": "otlp-http",
  "github.copilot.chat.otel.otlpEndpoint": "http://127.0.0.1:8000",
  "github.copilot.chat.otel.captureContent": true
}
```

Save the settings and run **Developer: Reload Window**. Configure and reload
**Stable VS Code and Insiders separately** if you use both. Once the window
reloads, complete a short Copilot Chat turn and open Sitrails at
**http://127.0.0.1:8000**. The installer does not edit VS Code settings or reload
editor windows.

To verify delivery, compare the `otel.traces.received_spans` and
`otel.metrics.received_points` counters at `/api/status` before and after the
test turn, allowing time for exporter flushes. Trace receipt verifies OTLP
delivery; saved-session activity alone does not. A received trace does not
guarantee that every content field is present. Keep the Sitrails process running
while capturing.

The receiver accepts local OTLP/HTTP JSON or protobuf at `/v1/traces` and
`/v1/metrics`. With content capture enabled in VS Code and payload capture
allowed in Sitrails, traces can include prompts, responses, system instructions,
tool schemas, arguments, and results. Content is redacted before storage, but
may still contain sensitive code or personal data. `--metadata-only` prevents
message and tool content from being persisted; metrics remain metadata.

This is span-level delivery, not token-by-token streaming. The exporter reports
reasoning-token counts when available but does not guarantee raw visible
thinking text. Sitrails separates explicitly typed reasoning parts only when
**Capture visible Copilot reasoning** is enabled; exported labels alone do not
prove editor visibility. See the [VS Code monitoring guide](https://code.visualstudio.com/docs/copilot/monitoring-agents).

For nonstandard installations or deliberate history backfill, the optional
`--copilot-sessions "/path/to/chatSessions"` override watches only that directory
(or one SDK session directory containing `events.jsonl`), including all its history.
`sitrails copilot-paths` is a diagnostic listing, not a required setup step.
`--no-discovery` disables automatic discovery; use it with an explicit source
or configured proxy.

## Optional model proxy

```sh
sitrails start --upstream http://127.0.0.1:1234/v1
```

Open **http://127.0.0.1:8000**. Point your application's OpenAI base URL at
**http://127.0.0.1:8000/v1**. Authentication is forwarded to the configured
upstream in memory, never stored. LM Studio needs its local server running.
Ollama can use `http://127.0.0.1:11434/v1`.

For Strata's default endpoint, start Sitrails with
`sitrails start --upstream http://127.0.0.1:8080/v1`, then change the agent or
chat application's base URL from Strata's port to
`http://127.0.0.1:8000/v1`. Sitrails forwards the request to Strata unchanged
while Agent Glass observes the sanitized response stream.

To override the listener, place the global option before the subcommand, for
example `sitrails --port 9000 start --upstream http://127.0.0.1:8080/v1`.

```sh
curl http://127.0.0.1:8000/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"your-loaded-model","messages":[{"role":"user","content":"Hello!"}],"stream":true}'
```

Supported: `POST /v1/chat/completions`, `/v1/completions`, `/v1/embeddings`,
and `GET /v1/models`. JSON and SSE response bytes are forwarded unchanged;
the stored copy is redacted. The Responses API, MCP proxying, independent
filesystem/shell observation, generic log import, and system interception are
**not implemented**.
Supplying `--upstream` enables the optional proxy alongside automatic discovery.
To isolate proxy capture, disable other surfaces with `--no-discovery`,
`--no-eva`, `--no-lmstudio`, and `--no-otel`; use `--copilot-sessions` to restrict
persisted Copilot collection to one source.
Proxy and passive Trails remain separate because no cross-source correlation is assumed.

### Agent Glass

The **Agent Glass** tab mirrors sanitized proxy traffic while requests are in
flight. Each concurrent request has an independent pane labeled with its
`X-Sitrails-Agent` value and model. OpenAI-compatible SSE fragments are
assembled into a readable live view with Context, Input, Tool descriptions,
provider-reported reasoning, and Output sections. Agent Glass also shows
in-progress VS Code Copilot session turns when their session files are updated.
Those are session-reported snapshots, not raw provider traffic; visibility
depends on when VS Code persists each update and may lag behind its UI. For
Copilot, enable **Capture visible Copilot reasoning** in Settings to retain
serialized native `thinking` parts and SDK `think` tool output in both the
Trail and Agent Glass. This is provider-reported output, not access to
unexposed model state.

The default presentation uses dark terminal-style panes and intentionally hides
transport metadata, model IDs, paths, status labels, timestamps, token totals,
and raw event envelopes. It shows only language-bearing context/instructions,
user input, tool descriptions, explicitly returned reasoning, and model output.
Sequential requests from the same agent/model/path continue as turns in one
pane for up to 15 minutes. Concurrent unidentified requests remain separate.
For deterministic grouping across model changes or concurrency, clients should
send a stable `X-Sitrails-Agent` or `X-Sitrails-Trail-ID` header.

Terminals stay in first-seen order rather than moving when another event
arrives or a request completes. New streams append at the end, and updates
do not change the current page. **Clear completed** explicitly removes
completed panes and closes those gaps.

Titles prefer an explicit client label such as `X-Sitrails-Agent`; otherwise,
they use the first nonblank line of the first captured user request, after
redaction, capped at 64 characters. That title stays fixed for the buffered
session, with its source shown beneath it. System instructions and assistant
output are not used to name terminals. Without captured input, the source
label or a stable short session identifier is shown instead of page-based
`agent-03` numbering. Titles appear in saved Agent Glass JSONL headers too.

The Agent Glass live buffer is bounded and exists only in memory. **Save JSONL**
downloads one buffered session through the browser; no extra server-side log
file is created automatically. Copilot session evidence is also imported into
its durable Trail, subject to redaction and the capture-content setting.
Durable Trail payloads omit reasoning by default. The separate Copilot
reasoning setting opts into serialized native `thinking` parts and SDK
`think`-tool text only; hidden internal reasoning is never inferred. External
Copilot sessions that persist metadata only cannot provide body content.
Agent Glass content is unavailable in metadata-only mode.

## Trails and inspection

For proxy traffic, each request starts a new Trail without context. Set `X-Sitrails-Trail-ID` to
a UUID to group multiple calls, including concurrent calls and later resumptions.
The response supplies this header when none was provided. It is not forwarded.
Optional `X-Sitrails-Agent` supplies a display label. A valid version-00 W3C
`traceparent` is preserved, but does not implicitly group Trails.

The UI provides a chronological Trail list, timeline, relationship graph,
event inspector, redaction counts, and JSON export. Search supports plain text
and exact `model:`, `agent:`, `tool:`, `status:`, `after:`, `before:` filters.
Dates are UTC ISO-8601 (a date alone means midnight). Unsupported or malformed
filters return a visible error rather than quietly matching everything.
Text search covers event metadata and the first 64 KiB of each sanitized
payload. It is not yet a full-content search index.

The **Common searches** dropdown offers 20 editable Trail searches: last
15 minutes, 24 hours, or 7 days; in-progress, completed, failed, or cancelled
Trails; failures in the last 24 hours; conversations/model calls, memory
snapshots, or capture issues; Copilot Chat telemetry, saved Copilot sessions,
EVA, LM Studio, or proxied traffic; recorded tool activity; and testing,
commit, or timeout mentions.

Selecting a preset runs it immediately, replaces the search text, clears the
Trail source/status/type/model/agent filters and time window, restores
recent-activity sorting, and returns to the first page. The query remains
visible and editable. Recent presets use `after:` and the Trail's **last
activity**, not individual event times; use the time-window controls for
event-level bounds. Workflow mentions search names and recorded evidence, not
independently observed execution. Presets do not alter saved preferences or
delete evidence.

### Finding and following Trails

Trail names use the first nonblank line of the earliest recorded user input,
after redaction, capped at 120 characters. Leading runtime datetime wrappers and
Markdown heading markers are removed; no AI naming call is made. Proxy names
use the first user message (including text parts), or legacy prompt/input text.
Memory snapshots use a clearly prefixed `Memory:` excerpt. If content is absent,
the name falls back to agent and short Trail ID; metadata-only mode does not
persist raw prompt text just to create names.

Existing stored Trails receive names during the schema-3 migration. Later
requests do not replace the first-input name. The detail view links to the
evidence used for naming, retains the model as secondary information, numbers
steps, and offers **Previous Trail** after following links or changing Trails.

Use the source, status, and type dropdowns; expand **More filters** for model and
agent. Filters combine with text/exact search and remain selected on refresh.
Sorting applies across the full result set before pagination: recently active,
newest/oldest started, name A-Z/Z-A, most evidence, and longest recorded activity
window. An activity window is not model-generation latency. **Reset** clears
filters and restores recent activity order.

Trail cards include colored activity icons: a database for memory snapshots,
a warning triangle for capture issues, and source-specific icons for Copilot,
EVA, LM Studio, and proxied calls. Other tool-bearing Trails use a wrench;
other recorded activity uses a conversation icon. The icons describe recorded
Trail types and sources, not independently verified tool execution. Text labels
and status badges remain available alongside the icons.

### Focused navigation: no growing page

The application is a fixed-height workspace. Trail list, activity, and inspector
scroll independently, while their controls stay visible. On narrow screens,
switch between **Trails**, **Activity**, and **Inspector** rather than scrolling
through all three.

On desktop, drag the divider beside the Trails list or Event inspector to
resize it. Focus a divider and use Left/Right arrows (Shift for larger steps),
Home/End for its width limits, or Enter to reset its default width. Double-click
also resets that divider. Widths are remembered in this browser, not in the
recorder's saved preferences; they are constrained to keep the center activity
panel usable when the window narrows. Mobile layouts hide the dividers and
continue using panel switching.

Timeline pages replace one another (25 events by default), never accumulate.
Use **First**, **Latest**, an event-number jump, or a time jump to move directly.
Search within a Trail, filter by activity/status, or select a turn. **Locate this
step** opens a linked event's context without paging through intervening records.
Its context may use all times while the Trail-list window stays unchanged.

Relationships are activity columns: **Inputs → Model/agent → Tools →
Memory/artifacts/other**. They share the selected turn and bounded event page.
Selecting a card highlights linked records on that page and exposes explicit
evidence links. Request/turn IDs are used when available; otherwise chronological
grouping is labeled as a display aid, **not proof of causation**.

Recording-detail events (payload recovery, coverage notices, session and
internal-turn lifecycle) are hidden by default in the focused view. Enable
**Recording details** to inspect them; raw events and exports remain unchanged.

### Time windows

Use an exact From/To interval or a rolling relative range:
`-15m`, `-24h`, `-5d`, `-36w`, `-1y` (also other positive amounts).
Minutes/hours/days/weeks are fixed elapsed durations; years are UTC calendar
years, with February 29 clamped to February 28 where needed. Intervals include
their start and exclude their end. Invalid or reversed ranges produce an error.

The visible time window matches **events inside Trails**, not only a Trail's
latest timestamp, so long sessions remain discoverable. Times are source-event
times, which may be reported rather than independently observed. Display defaults
to local time; Settings can select UTC. Date-time controls use that display zone.
Exact search `after:` / `before:` accepts relative ranges too and retains its
documented last-activity semantics.

### Settings

Open Settings from the sidebar or the top-bar button. Both open the same
preferences dialog; the top-bar button remains available on mobile.

**Check for updates** contacts GitHub only when clicked and compares the running
version with the latest stable release. It shows the release link, an update
command when needed, or a visible failure if the check cannot complete. It never
installs software or restarts the recorder automatically; no recorded activity
is sent. Run `sitrails update` to install a newer release, then restart Sitrails.

The Settings menu persists preferences in the local recorder database:
refresh paused/5/10/30 seconds, 25/50/100 events per page, local/UTC display,
default timeline/activity-columns view, default relative window, and recording
detail visibility. Payload recording and passive Copilot/EVA/LM Studio collectors
can also be enabled/disabled. Existing evidence is never deleted by these switches.

Startup privacy restrictions take precedence: a recorder started metadata-only
cannot enable payloads through the GUI, and CLI-disabled collectors stay disabled.
Capture-policy changes wait for idle proxy activity and close/drain subscriptions
before replacing collectors. Routing, paths, ports, size limits, and privileged
interception are not editable here; they require explicit startup configuration.

### Monitoring

Open **Monitoring** in the sidebar or the top-bar section selector. The dashboard
shares the current relative/absolute time window and provides:

- reported input/output/total tokens, usage coverage, and missing-data counts;
- recorded response/model/Trail activity;
- time-bucket trend graphs and model-share donut charts;
- per-model/provider usage and estimated USD cost, with pricing basis;
- source filtering and drill-through to recorded Trails.

**Missing token counts or prices are unavailable, not zero.** Recorded responses
are not guaranteed to equal inference calls. Known source request/API-call IDs
deduplicate revisions/metadata receipts; recovered payload events are excluded.
Independent capture sources may overlap, so source filters matter. EVA's ordinary
word-count `TokenEstimate` is deliberately not counted as billable model tokens.
Copilot subscription checkpoints are cumulative session units, not token counts
or per-window dollar spend.

For Copilot OTLP, responses and token receipts from the same chat span count
as one usage observation. This also corrects coverage for previously stored
OTLP records without rewriting evidence. Chat spans without message content
still count as recorded calls; missing counters remain unavailable. Agent
orchestration totals and cumulative metric snapshots are not added to chat
token totals. The model table shows input/output coverage, token reports, and
priced observations with explicit denominators.

**Pricing & overrides** contains an offline, dated snapshot of verified official
[OpenAI](https://developers.openai.com/api/docs/pricing) and
[Anthropic](https://platform.claude.com/docs/en/about-claude/pricing) standard text
rates, with source links. Direct-provider estimates require provider/model
identity. For Copilot, verified exact model names and explicitly verified
aliases (including `gpt-4o-mini-2024-07-18`) can use **API-equivalent** rates;
the rate basis names the provider/model and explicitly says this is **not
Copilot billing**. Unknown model names are not guessed from prefixes. Exact
locally configured model rates override the catalog; Copilot-specific overrides
take priority for Copilot access, and explicit zero is a free rate.

Estimates require a usable token breakdown. Supported cached-input/cache-write
counts use their matching rates; unknown pricing modes remain unpriced. Bundled
estimates conservatively support up to 200,000 reported input tokens—this is a
Sitrails support boundary, not a universal provider threshold. Batch/priority,
tools, audio/images, regional adjustments, subscriptions, and historical invoices
are outside these estimates. Rates are not automatically refreshed from the
internet, and monitoring sends no recorded data to pricing providers.

Cached-input and reasoning-token counts are displayed when reported and are
already included in input/output totals; reasoning tokens are never added a
second time. Cache-creation counts with no reported pricing duration remain
unpriced. Missing token reports, invalid counters, unsupported service tiers,
and unmatched rates are distinguished in coverage and rate-basis explanations.
Partial aggregate USD values cover only priced observations, not all activity.

Charts render locally with accessible SVG, with no external chart service.
Monitoring scans at most 50,000 candidate metadata records and exposes its limits
instead of silently truncating totals. `/api/monitoring` accepts `after`, `before`,
`source`, `model`, and `bucket`; `/api/pricing` reads/writes local rate overrides.
Model rows distinguish the reported or structured model provider from the access
channel (for example, a local LM Studio model reached through Copilot ACP).
Unreported underlying providers remain unknown rather than being inferred from
model names.

## Command-line and API reference

```sh
sitrails status
sitrails trails --query 'model:my-model status:ok'
sitrails trails --source eva_sqlite --type activity --sort name --order asc
sitrails trails --after=-15m --before=now
sitrails inspect TRAIL_UUID
sitrails inspect TRAIL_UUID --offset 100 --limit 100
sitrails export TRAIL_UUID > trail.json
sitrails open
sitrails doctor
sitrails version
sitrails update --check
sitrails update
```

The list API accepts `sort`, `order`, `source`, `status`, `trail_type`, `model`,
and `agent` alongside `q`, `limit`, and `offset`. `/api/trails/facets` supplies
recorded metadata choices (up to 200 per field, with a truncation flag).
Exact search also supports `source:` and `type:activity|memory|issues`.
Time-window API fields are `after` and `before`. Focused event retrieval supports
`q`, `lane`, `status`, `turn`, `after`, `before`, `at`, `locate`, `include_details`,
and `order=time`. `/api/trails/{id}/turns` returns bounded navigation groups.
`GET` / `PUT /api/settings` reads/applies validated local preferences.
Display settings include light, dark, and system-matched themes. The selected
theme is stored locally with the other workspace preferences.

Running `sitrails` with no subcommand is equivalent to `sitrails start`. It runs
in the foreground: Ctrl-C stops it. There is intentionally no daemon or ambiguous
`stop` command. `doctor` checks storage, database integrity, and upstream
reachability; a missing upstream is diagnosed, never simulated. In passive-only
mode, `doctor` does not require or contact a model server.

`update --check` explicitly contacts the GitHub Releases API and reports the
latest stable release without changing the installation. `update` installs that
release through `uv tool install`; it never updates silently in the background.
The updater accepts only stable `vMAJOR.MINOR.PATCH` release tags and installs
from GitHub source archives, avoiding Git object-format compatibility issues.

## Configuration and privacy

| Environment variable | Default | Meaning |
|---|---|---|
| `SITRAILS_UPSTREAM` | unset | Set a fixed upstream base URL to enable the optional proxy |
| `SITRAILS_PORT` | `8000` | Loopback listener |
| `SITRAILS_HOME` | `~/.sitrails` | Private database and objects |
| `SITRAILS_MAX_BODY_BYTES` | `2097152` | Request limit and response capture limit |
| `SITRAILS_TIMEOUT_SECONDS` | `120` | Upstream inactivity timeout |
| `SITRAILS_MAX_CONCURRENT` | `16` | Maximum simultaneous proxy calls |
| `SITRAILS_CAPTURE_CONTENT` | `true` | Set `false` for metadata-only capture |
| `SITRAILS_OTEL_ENABLED` | `true` | Loopback OTLP/HTTP traces and metrics; set `false` or use `--no-otel` to disable, `--otel` to explicitly enable |
| `SITRAILS_COPILOT_SESSIONS` | unset | Explicit read-only session directory |
| `SITRAILS_PROXY_ENABLED` | `false` unless upstream set | Explicit proxy override |
| `SITRAILS_COPILOT_AUTO_DISCOVER` | `true` | Discover supported recently active session stores |
| `SITRAILS_CAPTURE_EVA` | `true` | Read ordinary EVA conversation/memory evidence |
| `SITRAILS_EVA_DB` | `EVA_MEMORY_DB` or `~/.eva/memory.db` | Ordinary EVA SQLite source |
| `SITRAILS_CAPTURE_LMSTUDIO` | `true` | Subscribe to diagnostics and inspect known local endpoints |
| `SITRAILS_LMSTUDIO_PORT` | `1234` | Explicit local LM Studio port |

`--no-eva` and `--no-lmstudio` disable those collectors. `--no-discovery`
disables broad Copilot discovery; `--no-otel` disables the local OTLP receiver.
At least one capture surface must remain enabled.

HTTP upstreams must be loopback; remote upstreams require HTTPS and explicit
configuration. Remote URLs send the client's traffic to that endpoint; Sitrails
does not send telemetry. A base URL may include `/v1`, or omit it.
If the proxy is explicitly enabled without an upstream URL, its fallback is
`http://127.0.0.1:1234/v1`. Default passive operation never contacts it.

**Redaction is best-effort, not a guarantee that arbitrary text is secret-free.**
Prompts and outputs remain sensitive even after filtering. For sensitive work,
use metadata-only mode. Oversized response captures are omitted entirely while
forwarding continues. Hidden reasoning fields are excluded from persistence.
No request/response headers are persisted.
Passive input files are capped at 64 MiB each. Events exceeding the body capture
limit omit their payload. Unsupported schemas, malformed complete records, and
unreadable files degrade the collector visibly; unfinished JSONL tails wait for
the writer. See [the supported session formats and limits](docs/ADAPTERS.md).

There is no automatic retention deletion in v0.1. Storage grows with usage.
Back up or delete the private data directory only while the recorder is stopped.
Exports contain redacted but potentially sensitive evidence.

## Development and architecture

Sitrails follows [Semantic Versioning](https://semver.org/). Before 1.0, minor
versions may include breaking changes and patch versions remain backward
compatible. Releases use stable `vMAJOR.MINOR.PATCH` tags. To release, update
`__version__` in `src/sitrails/__init__.py`, commit the change, and push the
matching tag. The release workflow verifies the tag, runs validation, builds
the distributions, and publishes the GitHub release used by `sitrails update`.

```sh
uv sync --locked
uv run pytest
uv run ruff check .
uv run mypy
uv build
```

See [architecture](docs/ARCHITECTURE.md), [event model](docs/EVENT_MODEL.md),
[privacy](docs/PRIVACY.md), [security](docs/SECURITY.md),
[adapters](docs/ADAPTERS.md), [development](docs/DEVELOPMENT.md), and
[decisions](docs/adr/001-foundation.md). MIT licensed.
