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

Native capture includes user text, terminal assistant markdown, reported model
and usage, and serialized tool reports/results. Thinking response parts, unsent
drafts, queued requests, and unsupported response parts are excluded. Tool
timestamps use the turn-completion timestamp, explicitly labeled as that
precision; no per-tool latency is fabricated.

SDK capture includes start/resume/idle/shutdown/error/model-change events,
user/assistant messages, turn starts/ends, tool starts/completions, and explicit
tool-call-ID links. System messages, hooks, reasoning fields, usage checkpoints,
and other unsupported types are omitted and counted in `capture.coverage`.
Message payloads and tool argument/result fields use an allowlist. Source
parent links are included only when both endpoints are supported/imported.
No complete model prompt or hidden chain-of-thought capture is claimed.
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

Limits: 32 MiB per source file, 1000 candidate files per directory, 100,000 JSONL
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
