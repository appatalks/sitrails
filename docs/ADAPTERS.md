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
sessions/workspaces every two seconds. Only files saved within five minutes
before startup or changed later are collected; older untouched archives remain
unread. First capture of an eligible session includes its saved history.
The modification-time rule identifies recently saved evidence, not proof a
particular agent process is currently running.

An optional `--copilot-sessions` override selects one `chatSessions` directory
or SDK session directory and disables broad discovery in favor of that source.
Only direct UUID-named JSON/JSONL native files or the SDK
`events.jsonl` are read. No recursive collection, source SQLite access, attachment
reads, or changes to VS Code/Copilot configuration. When native JSON and JSONL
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
activity. See the [VS Code monitoring guide](https://code.visualstudio.com/docs/copilot/monitoring-agents)
for exporter settings and content-capture details.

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
metadata checks. Other recognized endpoints are shown as **not captured**.

All events/edges are **reported** evidence. A stored tool result is the
harness's report, not independent OS observation. These formats are internal
and can change; unrecognized versions/operations/states fail explicitly.

Limits: 64 MiB per source file, 1000 candidate files per directory, 100,000 JSONL
operations, 2000 native turns, 10,000 normalized events per import. Discovery is
limited to 10,000 metadata entries per known root and 1000 candidate directories overall;
errors in one discovery root do not block healthy roots. Individual
payload capture uses `SITRAILS_MAX_BODY_BYTES`. A trailing line without its
newline is deferred until completed. Malformed complete lines reject that file's
scan atomically; errors are exposed in recording transparency.

MCP is deferred deliberately: stdio and Streamable HTTP have different process
ownership, sessions, discovery, notifications, and cancellation semantics.
Before adding MCP, implement transport-level fixtures for disconnects,
notifications and concurrent JSON-RPC IDs, then route normalized evidence
through the same store. Do not shell-execute recorded payloads.

Potential future adapters: EVA memory/history, agent JSONL, Git, filesystem,
shell wrappers, OpenTelemetry. EVA remains an integration, not a dependency.
The core envelope and UI must not depend on any provider's private schema.
