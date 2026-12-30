# Adapter contract

An adapter normalizes provider-specific input into version-1 `Event` values,
payloads, and first-class `Relationship` values. It never writes SQLite or
objects directly. All writes go through the sanitizing `Store` gateway.
`CaptureAdapter` describes the Python protocol; `OpenAIAdapter` is the initial
implementation.

Adapters identify their source and actor, distinguish protocol observation from
provider assertions, supply confidence/rationale for derived claims, and mark
absent data. They must not assert a tool was executed merely because a model
declared a call. Input/output usage counts are reported by the upstream, not
independently measured.
Returned model identity is also labeled reported: a proxy sees the provider's
claim, not independent proof of which weights executed.

The proxy supports chat completions, legacy completions, embeddings, and model
listing. Stream normalization handles SSE framing, choices, deltas, fragmented
tool calls, usage, error frames, and completion markers. Unknown/malformed
stream forms are forwarded but their body capture is omitted.

## Read-only Pi collector

Automatic discovery checks `~/.pi/agent/sessions` for recently active JSONL
session files. Discovery polls every 60 seconds initially and backs off up to
five minutes during sustained idle periods; new activity resets the backoff. It
imports the complete eligible file, including older entries; untouched files older
than five minutes at startup are skipped. **Observe Pi sessions and live events** controls both
saved and live capture. Automatic discovery must also be enabled at startup.

Session versions 2 and 3 supply user and assistant text, system-context
sections, tool declarations and results, extension context messages, direct
shell command results, reported model, and supported usage counters. Tool call
identifiers may carry long provider signatures and are accepted up to 4096
characters. Non-text media and unsupported entry types are omitted;
unsupported entries are counted in status. Source parent links are recorded only when both
supported entries are present. Saved entries are not token-by-token streams and
do not independently prove execution.

Each changed file is reread as a bounded snapshot: 64 MiB per file, 100,000
JSONL records and 10,000 normalized events. Incomplete final lines wait for
completion, and malformed, oversized or unsupported files degrade collector
status. Saved source files are read-only.

Unchanged successful snapshots are not reread or normalized. Failed snapshots
retry no sooner than 5 seconds after failure, doubling the minimum delay after
each failure up to 5 minutes; the next poll can be later. Changes to file identity,
modification time or size bypass the delay on the next poll. Health remains
degraded during backoff; healthy and newly discovered files continue importing.
Successful imports reset the delay. Retry state is metadata-only and in memory;
it does not clear replay checkpoints or repair exhausted revision limits.
On an append, the collector still reads, parses, validates and imports the full
snapshot, but reuses previously calculated sanitized event identities and
payload-limit decisions when a keyed check confirms its entire earlier complete
prefix is unchanged. Rewrites fall back to full normalization. This in-memory
cache holds no raw payloads, is limited to 20,000 event identities across Pi
files, and is discarded on restart or cache eviction.

### Pi live extension

Run `sitrails install-pi-extension` once to install the extension in Pi's
global agent directory; Pi must reload or restart to activate it. The command
respects `PI_CODING_AGENT_DIR` or accepts `--agent-dir`, and refuses to overwrite
a different existing file. Pi's `--no-extensions` disables automatic loading.
If Sitrails uses a nondefault data directory, set `SITRAILS_HOME` in Pi's
environment to that same directory.

The extension sends Pi-reported live message snapshots and tool start, progress,
and completion reports to an authenticated loopback endpoint. It reads a
private `pi-live.json` connection file created while the recorder runs. The
file contains a per-run token; do not share it. The extension does not route
model requests or block tools. It warns in Pi if delivery fails, and the
recorder reports observed sequence gaps and missing heartbeats. Live and saved
tool reports can represent the same activity; their counts do not prove
distinct executions. The extension registers tool-event handlers once per
load; completing more messages does not multiply live tool reports.
Live-capture warnings distinguish a missing or unreadable connection file from
an unreachable endpoint or an HTTP rejection, without including the connection
token. Set `SITRAILS_PI_LIVE_WARNINGS=false` in Pi's environment to suppress
these extension warnings; this does not change capture or gap reporting.
In-memory sessions are supported by the extension even
though they have no discoverable session file.

Completed messages are correlated only using the exact saved entry returned by
Pi; extension context messages correlate with their persisted custom-message
entry by type and exact content. Sitrails does not match by timestamp. If that
entry cannot be identified, the extension reports a gap rather than guessing. Agent Glass uses sanitized
snapshots; an unfinished trailing token is held back until a boundary to reduce
fragmented-secret leakage. Redaction remains best-effort. The extension limits
each frame to 2 MiB and its pending queue to 6,000 frames and 256 MiB; whichever
queue limit is reached first applies. These limits are per Pi process and count
serialized frame bytes, not total process memory. The recorder also enforces its
configured body limit. Queue overflow, disconnection,
unsupported message types, and a Pi process crash can leave capture incomplete.
Heartbeats are sent every five seconds and a missing live stream is reported
after 30 seconds. Limits and errors do not establish complete capture.
After a reconnect with missed events, a purge, retention resumption, or enabling
content or Pi thinking capture, an in-progress message begun before the new
recording boundary is withheld; capture resumes with a new eligible message.
This avoids restoring earlier partial content.

Provider-reported Pi thinking is excluded by default. **Settings > Recording >
Capture Pi provider-reported thinking** is a separate opt-in requiring payload
capture. It may include text hidden in Pi's UI and is not proof of complete or
visible model reasoning. Pi's non-text media and unreported internal reasoning
remain excluded. Supported usage counters are reported separately; Pi cache
read/write counts are included in normalized input totals, and invalid reports
remain invalid rather than being guessed. Provider-reported costs and usage
from unsupported entry types are not captured.

## Read-only CLI session collectors

Three bounded collectors import the transcript stores written by common
 coding CLIs. Each follows the Pi collector pattern: automatic discovery of
recently active files, a 60-second idle poll, complete eligible-file import,
bounded snapshots, signature-cache reuse for unchanged prefixes, and retry
backoff (5 seconds doubling to 5 minutes) for failed snapshots. Files older
than five minutes and untouched at startup are skipped. **Settings >
Recording** toggles each collector independently; automatic discovery must
also be enabled at startup. Saved files are read-only and never modified.

All three normalize into version-1 `Event` values with `Evidence(type="
reported")`: everything is what the CLI wrote about its own session, not
independent observation of model calls or tool execution. Saved entries are
not token-by-token streams. Discovery is bounded to 10,000 directory entries,
depth 5, and 1,000 files per store; symlinked roots and entries are skipped.
Oversized or malformed files degrade collector status without stopping the
collector.

### Claude Code

Discovers `~/.claude/projects/**/*.jsonl` session transcripts, including
per-session `subagents/*.jsonl` files. A Trail is keyed by the first
`sessionId` reported in its records, falling back to the file path when none
is reported: subagent files carrying their own session id import as separate
Trails, and files sharing one session id merge into a single Trail. Supported
records: `user` text blocks become `user.message`; `assistant` text blocks
become `assistant.message` (provider `anthropic`); `tool_use`,
`server_tool_use` and `mcp_tool_use` blocks become `tool.declared`; matching
`tool_result` blocks become `tool.completed` linked by `tool_use_id`. Reported
`usage` counters (raw Anthropic names, including cache read/write counts)
become a `usage.reported` event; per-message reported model identity is
labeled reported. `thinking` blocks are excluded by default and counted as
omissions; `queue-operation`, `system`, and other unsupported record types are
omitted and counted. Sidechain records are imported like primary records.
Verified on this host against Claude Code session stores; line shapes observed
in the wild (`uuid`, `parentUuid`, `sessionId`, `cwd`, `gitBranch`,
`isSidechain`) are treated as optional.

### Codex

Discovers `~/.codex/sessions/**/*.jsonl` and `*.jsonl.zst` rollout files.
Compressed rollouts require the `zstandard` reader and are decompressed with a
64 MiB output cap. `session_meta` supplies the Trail identity, working
directory and CLI version (reported). `response_item` messages become
`user.message`/`assistant.message` from `input_text`/`output_text` blocks;
`function_call`/`function_call_output` items become `tool.declared`/
`tool.completed` linked by `call_id`. `thread_settings_applied` supplies the
reported model and provider. `token_count` `total_token_usage` snapshots become
`usage.session` events labeled `cumulative_session_model`:
sitrails reports the CLI's cumulative counters as-is. Codex totals include
reasoning output while `output_tokens` excludes it, so normalized totals stay
consistent with input+output and the reported total is kept separately as a
labeled receipt. `world_state` and other records are omitted and counted.

### Gemini CLI

Discovers `~/.gemini/tmp/<project-hash>/logs.json` and
`chats/session-*.json` chat-recording documents. `logs.json` user entries
become `user.message` events. Chat-recording documents import their message
array: `user` messages become `user.message`, `gemini` messages become
`assistant.message` (provider `google`) with reported `tokens` as a
`usage.reported` event and `toolCalls` as `tool.declared`. A `logs.json`
entry already covered by a chats file for the same session is omitted and
counted, so the two files do not double-count requests.

**Verification gap:** the host checked during development had an empty
`chats` directory, so the chat-recording shape was verified against the
installed gemini-cli source (`chatRecordingService.js`, `logger.js`) and
synthetic fixtures rather than live files. Re-verify against a real
installation before relying on Gemini coverage.

### Configuration-only MCP server inventory

A separate bounded scan records configured MCP server identities from common
configuration locations: `~/.claude.json` (including per-project
`mcpServers`), `~/.gemini/settings.json`, Claude Desktop configuration, VS
Code / VS Code Insiders `mcp.json`, and up to 20 workspace `.mcp.json`
files. Codex `[mcp_servers]` entries are read from `~/.codex/config.toml`.
Each configuration file is read-only, capped at 8 MiB, and at most 100 server
identities are retained overall. Only sanitized identities are kept: server
name, source, transport (`stdio`, `http`, `sse`, or unknown), command string
(for stdio, truncated to 200 characters) or URL host and port only, and
argument, environment and header counts. No argument values, environment
values, URL paths or query strings are stored, and no server is started or
contacted. The inventory is configuration-reported: it
does not prove a server ran, and definition-to-call linking for alerts is not
implemented. It is exposed through `/api/status` (`mcp_inventory`) and the
Settings page, and can be disabled independently.

## Read-only VS Code / Copilot collector

Verified on 2026-10-04 against local structural metadata and public sources:

- Native session documents, versions **2 and 3**, in UUID-named `.json` files
  or `.jsonl` mutation logs. The mutation format uses initial document (0),
  property set (1), array append/truncate (2), and property delete (3).
  [Public mutation format](https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/chat/common/model/objectMutationLog.ts)
  and [session serialization](https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/chat/common/model/chatSessionOperationLog.ts).
  Requests must have IDs, timestamps, message text, and recognizable response
  states. Missing state remains pending rather than inventing a successful response.
- Copilot SDK `events.jsonl`, session.start format **version 1**.
  [Public SDK session event types](https://github.com/github/copilot-sdk/blob/main/python/copilot/generated/session_events.py).

By default, discover standard VS Code/Insiders `User/workspaceStorage` and
`~/.copilot/session-state` stores using filesystem metadata. Recheck for new
sessions/workspaces every 60 seconds initially, backing off up to five minutes
during sustained idle periods; new activity resets the backoff. Known collection
and threat-scan backlogs use the two-second housekeeping cadence. Only files saved within five minutes
before startup or changed later are collected; older untouched archives remain
unread. First capture of an eligible session includes its saved history.
The modification-time rule identifies recently saved evidence, not proof a
particular agent process is currently running.

An optional `--copilot-sessions` override selects one `chatSessions` directory
or SDK session directory and disables broad discovery in favor of that source.
Only direct UUID-named JSON/JSONL native files or the SDK
`events.jsonl` are read by the transcript collector. It does not access source
SQLite or attachments, or change VS Code/Copilot configuration. When native JSON and JSONL
coexist, JSONL takes precedence, matching VS Code.

Native capture includes user text, in-progress and terminal assistant markdown,
reported model and usage, and serialized tool reports/results. Changed
in-progress snapshots are retained as immutable session evidence revisions and
can appear in Agent Glass after the next collector scan. Serialized Copilot
`thinking` parts are excluded by default. The separate **Capture visible
Copilot reasoning** opt-in preserves only those provider-reported parts in
session files, as a labeled part of the assistant event; this is not a claim of
complete hidden model reasoning. Unsent drafts, queued requests, and
unsupported response parts are excluded. In-progress tool timestamps identify
the persisted session snapshot; completed tool timestamps use the
turn-completion timestamp. No per-tool latency is fabricated, and file updates
are not guaranteed to arrive token-by-token.

SDK capture includes start/resume/idle/shutdown/error/model-change events,
user/assistant messages, turn starts/ends, tool starts/completions, and explicit
tool-call-ID links. System messages, hooks, usage checkpoints, and other
unsupported types are omitted and counted in `capture.coverage`. With **Capture
visible Copilot reasoning** enabled, persisted `think` tool parts and SDK
`reasoningText` values are separated into provider-reported reasoning events.
VS Code maps the `think` tool part to a thinking progress part and SDK
`reasoningText` to a reasoning response part. This does not guarantee that every
captured value was rendered to the user. No hidden reasoning is inferred.
Message payloads and tool argument/result fields use an allowlist. Source
parent links are included only when both endpoints are supported/imported. No
complete model prompt or hidden chain-of-thought capture is claimed.
Agent Glass reflects in-progress SDK events when their `events.jsonl` file
changes; this is session-reported activity, not direct observation of the
Copilot Chat renderer.

VS Code may list external chat sessions using metadata-only index entries.
Those entries do not contain message content, and Sitrails does not read the
source SQLite index for transcripts. Capture requires a corresponding local
session log or SDK event file.
SDK usage is unavailable when the source does not persist usage events; it is
never guessed from checkpoints. The monitoring extension accepts verified
`assistant.usage` events when present and preserves reported input/output/cache
counters and API-call identity. `assistant.message` identities can be represented
by separate `usage.response` metadata receipts for deduplication without changing
original evidence.

`session.usage_checkpoint` becomes `usage.checkpoint`, with only allowlisted finite
numeric cumulative subscription counters. Fractional premium units are valid.
Cache/prompt state, account/quota payloads, and reasoning are not copied. These
counters are not model token counts or USD spend.

SDK `session.shutdown.modelMetrics` is normalized separately as `usage.session`
metadata evidence, with per-model input/output/cache/reasoning counts and
`requests.count`. Raw `tokenDetails`, prompt/cache state, and unverified
`requests.cost` values are not imported. Invalid numeric counters are explicit
schema errors. Snapshot evidence remains immutable; Monitoring selects the
latest reported snapshot per session/model within the chosen window and
displays whole-session totals separately from call/window totals and USD.
No per-call usage is fabricated from those aggregates.

Monitoring labels per-call reports, cumulative snapshots, and activity without
token counters separately. Partial input/output reports remain partial; records
without usable counters are attributed to their capture sources, not silently
turned into estimates or additional calls.

## Opt-in VS Code numeric usage collector

Verified against the installed Stable VS Code 1.141.0 source and shipped SDK,
plus local numeric-only schema/receipt inspection. The SDK's `assistant.usage`
event is ephemeral; native Agent Host preserves usage separately in
`agentSessionData/<UUID>/session.db`.

Enable **Observe VS Code numeric usage metadata** in Settings. It is off by
default and independent of body capture. Startup `--no-discovery` restricts its
availability. Standard Stable/Insiders data roots are supported on the same
platform layouts as transcript discovery.

The reader opens existing databases `mode=ro`, uses `query_only`, validates the
`turn_usage`/`turns` schema, and authorizes reads only from numeric-usage and
correlation-ID columns. SQL projects allowlisted fields; raw usage JSON,
context attribution, quota snapshots, transcript/draft/file/terminal and
credential tables are not read into the collector. JSON receipt size, query
time, discovery, turn, and event budgets are bounded. One bad database degrades
its source without preventing other numeric sources from being read.

`usage.turn` captures `_meta.turnTokenTotals` per model, not the root
`inputTokens`/`outputTokens` context snapshot, which describes only the latest
call. Root UUID databases are collected; prefixed child/subagent scopes are
excluded to avoid counting both inclusive parent and child usage. A receipt is
linked to a recorded SDK user event only through an exact reported event-ID
match. Receipt time is observation time, with a correlated turn-start time
when known; it is not a fabricated provider call timestamp.

`usage.credit` captures `_meta.copilotUsage.totalNanoAiu` once per turn. Verified
VS Code accounting uses **1,000,000,000 nano-AIU per Copilot credit**. Credits
are whole-turn, inclusive reported units across models/agents, not USD or
per-model prices. Ambiguous legacy `cost` and quota fields are not interpreted
as monetary charges.
Credit receipts require the inclusive `_meta.turnTokenTotals` parent-scope
marker; child/direct-only or legacy credit-only rows are not assumed to be
independent parent turns. This avoids adding both parent and child billing.

Changed numeric rows produce immutable revisions, including decreases/rewinds.
Unchanged rows and restarted scans deduplicate. Monitoring selects the latest
receipt per turn/model and a separate latest credit receipt per turn. These
ledgers do not inflate per-call or cumulative-session totals.
SQLite `data_version` is checked on persistent read-only connections in addition
to file identity/WAL metadata, so rapid changes with identical file signatures
are not missed. At most 16 connections are kept open; evicted sources are
reloaded when next scanned because SQLite change counters are connection-specific.
When more sources are active, this can increase scan work. Connections also close
when capture is disabled, sources disappear, or the recorder stops.

Primary references: [session database contract](https://github.com/microsoft/vscode/blob/2a59476c9bfcb90b3ddc372c36762471b7dfad1c/src/vs/platform/agentHost/common/sessionDataService.ts),
[usage handling](https://github.com/microsoft/vscode/blob/2a59476c9bfcb90b3ddc372c36762471b7dfad1c/src/vs/platform/agentHost/node/copilot/copilotAgentSession.ts),
and [credit scaling](https://github.com/microsoft/vscode/blob/2a59476c9bfcb90b3ddc372c36762471b7dfad1c/src/vs/platform/agentHost/node/copilot/copilotAgent.ts).

### Resumable SDK JSONL ingestion

The live SDK collector tails `events.jsonl` without a whole-file size limit.
Each scan reads at most 8 MiB of record data, processes at most 256 complete
records, and persists at most 1000 normalized events. It checks a one-second
work budget between records. Small, bounded source-integrity probes are
additional to the record-data budget. Catch-up continues on subsequent polls,
with `catching_up` and `backlog_files` exposed in recording disclosure.

Individual records are capped at 2 MiB, including the newline. Oversized
records produce metadata-only `capture.gap` evidence, then drain in bounded
chunks, including across restarts. Their bodies and unparseable metadata are
not imported; later valid records remain eligible. Capture gaps keep source
diagnostics visibly degraded. A first `session.start` too large to establish
session identity fails explicitly instead of inventing a session.

Source identity, committed offset, capture policy, and small session/model/
open-turn state are persisted in Sitrails SQLite. Evidence, ID mappings, and
cursor movement commit in the **same transaction**. Failed commits leave the
old cursor intact; a restart after a successful commit resumes without
duplicating evidence. Incomplete ordinary records remain uncommitted until
their newline arrives. Malformed complete records reject the current batch
without advancing the cursor and expose a payload-free diagnosis.

Device/inode, size, modification time, and bounded prefix/resume-boundary
fingerprints detect replacement, truncation, and typical in-place compaction.
Changed sources replay from the beginning using immutable SDK event-ID
deduplication. When rotation leaves the old inode in the same source directory,
the collector drains its unread tail first, searching at most 1000 metadata
entries. If a replaced source's known unread tail is unavailable, explicit
capture-gap evidence is recorded rather than claiming complete coverage.
Rotation can continue a known session without repeating its start record.
SDK logs are otherwise treated as append-only; arbitrary interior edits that
preserve size, modification time, and both fingerprint boundaries cannot be
detected without rereading history.

Parent and tool-start resolution uses indexed recorded-ID lookup, not
full-history in-memory reconstruction. Up to 128 concurrent turns are retained.
Agent Glass rebuilds a bounded recent preview from normalized evidence plus
active-turn/request context; its payload budget is the configured body limit.
Long live previews are marked truncated, while durable Trail evidence remains
available. Restart hydration and failed live callbacks do not require replaying
the transcript. With audit retention off, Trail evidence is memory-only and the
SDK preview separately keeps up to 256 sanitized events within the body-size limit.
Content-free source cursors and up to 20,000 sanitized revision fingerprints per
snapshot Trail prevent prior temporary history from being silently restored after
restart. Exceeding that revision bound reports degraded capture. OTLP metrics use
a separate rolling target of 20,000 recent fingerprints per service Trail, plus
a persistent timestamp cutoff; in-flight batches, timestamp ties, and bounded
catch-up can temporarily exceed that target without rejecting fresh metrics.
Existing pre-upgrade fingerprints remain in place. A one-million-entry budget
across indexed metric fingerprints rotates old timestamped entries and advances
the corresponding service cutoffs.
Untimestamped legacy fingerprints and in-flight batches are not discarded;
the budget can temporarily overflow while rotation catches up or protection
requires it, which is shown in recording status. Other source checkpoints are
not included in this budget. Retries within the window are deduplicated.
Unknown points at or before the cutoff and timestamps more than
five minutes ahead of the recorder clock are explicitly rejected, so very late
or future-dated points can still create coverage gaps. Older versions do not
understand the rolling checkpoint and can replay temporary metrics after downgrade.
An older version's purge can leave the newer metric index without its checkpoint;
the upgraded recorder rejects that inconsistent state rather than silently replaying.
Changing body/reasoning capture policy or its size limit triggers bounded replay so available
bodies can be recovered as separate evidence.

The core store schema remains **version 4**. Resume cursors, ID mappings, native
projections, and digest-only purge baselines use optional auxiliary tables and
indexes. Their initialization does not bump the core schema or make an existing
schema-4 store unreadable by v0.3.4. Older releases do not implement the new
readers or fresh-start filtering, even though they can open the store.

### Native snapshot and mutation checkpoint/replay

Native VS Code JSON snapshots and JSONL mutation logs use a separate streaming
reader, not SDK event semantics. Neither has a whole-file size cap. Input is
fed in 32 KiB chunks, with an 8 MiB per-poll input budget, a cooperative
one-second work budget, and at most 256 logical operations per scan.
Supported metadata and requests are projected into private SQLite rows; a large
initial snapshot need not be materialized in memory.

Projection retains only fields needed to normalize supported evidence. Drafts,
queued input, unsupported response bodies, credentials, and non-opted-in
reasoning are excluded before checkpoint storage. Metadata-only checkpoints
retain structural/model/status/token fields without message or tool bodies.
Scalar strings over 2 MiB and projected bodies over 4 MiB are bounded; affected
requests retain supported metadata and explicit capture-gap evidence instead
of a truncated body being presented as complete. Native state still limits
sessions to 2000 requests, response arrays to 1024 parts, and nesting to 64
levels. These are state/shape limits, not total archive size limits.

Complete snapshot/request projections are staged before normalization. Durable
pending-normalization checkpoints let restarts replay idempotent evidence after
a persistence failure. Mutable requests are normalized individually; parent
links, aggregate request/token/status counts, and active live previews are
preserved without rereading the raw history on every poll. Incomplete logical
records wait for completion. A malformed operation is rejected without
advancing past it; earlier complete operations remain durable rather than being
discarded with the entire file.

File identity and bounded prefix/resume checks detect truncation, replacement,
and typical compaction, including during a partial streamed snapshot. Reset
sources replay with immutable evidence deduplication. A restart during an
unfinished snapshot replays that unfinished logical record in bounded polls;
raw partial fragments are never saved. Native archives are not assumed to be
immutable append-only SDK events.

Numeric SQLite usage and OTLP remain independent of both transcript readers.

## VS Code Copilot Chat OpenTelemetry receiver

Local OTLP/HTTP ingestion is enabled by default at `/v1/traces` and `/v1/metrics`.
Use `--no-otel` or `SITRAILS_OTEL_ENABLED=false` to disable it; `--otel`
explicitly enables it and overrides an environment opt-out. The receiver accepts
OTLP JSON and
protobuf, applies the request-size limit, and imports trace spans as a Trail
with span-parent relationships. Tool spans remain reported tool activity, not
independently verified execution. Metric points are recorded as metadata-only
events. Duplicate exported spans and metric points are idempotent.

Monitoring pairs completed chat spans and usage receipts by trace/span identity,
including older OTLP records without a normalized API-call ID. This is a
read-time projection; stored evidence is not rewritten. Agent orchestration
totals and exported cumulative metric snapshots are excluded from call totals
to avoid double-counting. A chat span with no content still contributes a
recorded call, with missing usage explicitly reported.

The adapter preserves reported input/output counts, cached-input counts,
cache-creation counts, and reasoning-token counts in metadata-only mode too.
Cached and reasoning tokens are subsets of input and output respectively,
not extra totals. Non-integer, negative, or excessive token counters reject
the OTLP request explicitly. Cache-write usage without a reported pricing
duration is unpriced, not guessed. Copilot cost estimates use verified exact
model/API-rate matches and are labeled API-equivalent, not subscription billing.

Configure VS Code's supported exporter explicitly; Sitrails does not edit
editor settings:

```json
{
  "github.copilot.chat.otel.enabled": true,
  "github.copilot.chat.otel.exporterType": "otlp-http",
  "github.copilot.chat.otel.otlpEndpoint": "http://127.0.0.1:8000",
  "github.copilot.chat.otel.captureContent": true
}
```

VS Code content capture is off by default. When enabled, exported spans can
include prompts, responses, system instructions, tool schemas, arguments, and
results. Sitrails stores content only when its own payload-capture policy allows
it; recognized secrets are redacted before persistence. Content may still
include sensitive code or personal data. The listener is restricted to the
configured loopback host.

Spans arrive when the exporter flushes them, not token-by-token. Agent Glass
groups received spans by VS Code's per-window `session.id` resource and shows
sanitized snapshots in a compact terminal pane. Terminals retain their
first-seen positions and pages during updates; new streams append at the end.
At most six panes are shown per page. Titles use a short, sanitized excerpt
of the first captured user request, not system instructions or output.
The VS Code exporter documents
reasoning-token counts, but does not guarantee raw visible-thinking text.
Explicitly typed reasoning parts in exported output messages are separated and
stored only when **Capture visible Copilot reasoning** is enabled; their
presence does not prove that the editor rendered them to the user. No hidden
reasoning is inferred.

The OTel source is independent from the persisted-file collector and may overlap
with it. Compare source filters and trace/session identifiers when reviewing
activity. See the [Copilot monitoring guide](https://github.com/microsoft/vscode/blob/main/extensions/copilot/docs/monitoring/agent_monitoring.md)
for exporter settings and content-capture details.

Extension-host `github.copilot.chat.otel.*` settings do not configure native
Agent Host sessions. Those use `chat.agentHost.otel.*` settings and process-start
configuration; restarting the Agent Host may be required even after a window
reload. See the [native Agent Host pipeline](https://github.com/microsoft/vscode/blob/main/src/vs/platform/agentHost/OTEL.md).
Receiving auxiliary-model telemetry does not prove selected-model coverage.
Receiver disclosure includes accepted/rejected batch counts and the last
payload-free reason for format, size-limit, or storage rejection. Counters are
in-memory diagnostics, not a measurement of all provider requests or billing.

## EVA ordinary-store adapter

The verified local schema uses `Conversations`, `MemoryAtoms`, and
`MemoryEvidenceLinks`. Import user/assistant conversation text and reported
provider/model; ordinary memory entity/relation/value, trust/status/confidence,
and source locator. Never read protected memory, configuration credentials,
backup databases, or source system/hook material.

Origin links require an explicit conversation row ID or unique session/turn/role
match. Inconsistent/missing locators are counted, not guessed from timestamps.
Links are reported lineage, not independently measured influence. A source
without retrieval receipts cannot show which memory influenced a model call.

Default: `~/.eva/memory.db`, with `EVA_MEMORY_DB` / `SITRAILS_EVA_DB` override.
Query-only SQLite, 10,000 rows per supported table, a 5-second progress deadline,
body-size bounds, and consistent snapshots. Existing ordinary history is
imported; changes produce immutable revisions.

## LM Studio model diagnostics

Verified against [CLI documentation](https://lmstudio.ai/docs/cli/serve/log-stream)
and the [public schema](https://github.com/lmstudio-ai/lmstudio-js/blob/main/packages/lms-shared-types/src/diagnostics/DiagnosticsLogEvent.ts).
`lms log stream --source model --json --port <port>` emits JSONL: millisecond
timestamp, `llm.prediction.input` / `llm.prediction.output`, model identifier,
formatted input/output string, optional reported stats.

An explicit port prevents daemon auto-start/install. Subscribe only after the
loopback greeting confirms an available LM Studio server. The CLI handles its
own authentication; Sitrails never reads credential files or executes recorded
content.

No prediction IDs or per-token output are exposed. Do not pair concurrent calls
by model/time; model/UTC-day grouping is explicitly labeled. Capture applies
across clients of the observed LM Studio instance, not arbitrary servers. JSON
records above six times the payload cap plus 64 KiB overhead are omitted with
visible dropped-record counts.

Model-list probes on the configured port, 8080, and 11434 are bounded loopback
metadata checks, not required services. Uncaptured endpoints and failed optional
probes appear as **Not monitoring** in the recording dropdown, not a global
warning or degraded recording state. A failed probe does not establish that a
server is absent. The LM Studio setting enables discovery and subscription when
a server is found; disabling it stops these probes. Once an LM Studio server has
been identified or a diagnostics subscription has been active, source failures
remain degraded. A failing explicitly configured model-proxy upstream also
retains its own degraded health. Only an active diagnostics reader is listed as
observing LM Studio; dropped-record counts and errors remain disclosed.

All events/edges are **reported** evidence. A stored tool result is the
harness's report, not independent OS observation. These formats are internal
and can change; unrecognized versions/operations/states fail explicitly.

Native limits: 1000 candidate files per directory, 2000 native turns, 1024
response parts per turn, bounded scalar/body/state processing, and 10,000
normalized events per import. Neither SDK nor native collector has a whole-file
archive cap; their input/batch limits are described above. Discovery is
limited to 10,000 metadata entries per known root and 1000 candidate directories overall;
errors in one discovery root do not block healthy roots. Individual
payload capture uses `SITRAILS_MAX_BODY_BYTES`. A trailing line without its
newline is deferred until completed. Malformed complete lines reject the current
native operation or SDK batch; errors are exposed in recording transparency.

MCP is deferred deliberately: stdio and Streamable HTTP have different process
ownership, sessions, discovery, notifications, and cancellation semantics.
Before adding MCP, implement transport-level fixtures for disconnects,
notifications and concurrent JSON-RPC IDs, then route normalized evidence
through the same store. Do not shell-execute recorded payloads.

Potential future adapters: EVA memory/history, agent JSONL, Git, filesystem,
shell wrappers, OpenTelemetry. EVA remains an integration, not a dependency.
The core envelope and UI must not depend on any provider's private schema.
