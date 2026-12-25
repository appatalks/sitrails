# Architecture

## Scope

Sitrails is one loopback ASGI service, a CLI, and a same-origin static web UI.
FastAPI supplies validated boundaries; HTTPX streams to a fixed upstream.
Python's SQLite driver provides transactions and WAL. There is no telemetry,
broker, cloud account, frontend bundler, or external database.
Passive-only mode runs the UI and read-only session collectors without putting
Sitrails in the model request path. The proxy remains an optional capture surface.
Default startup is passive, with automatic supported-store discovery. A
configured upstream or explicit proxy flag enables the model proxy.

```text
Client -> fixed upstream proxy -> upstream
                    |
              bounded capture
                    |
       normalization + recording policy
                    |
       SQLite events + SHA-256 JSON objects
                    |
          query API -> web UI / CLI / export
```

Wire traffic and stored evidence are separate: forwarding does not mutate
model payloads. Capture is bounded. Response content is assembled before
the recording policy is applied; never persist raw SSE frames or individual
partial strings. Exceeding the capture cap discards the entire response copy,
not just its suffix.

## Boundaries

- `config`: validated environment/CLI settings and upstream constraints.
- `models`: versioned, provider-neutral envelope and relationship types.
- `redaction`: recursive sanitization, credential patterns, reasoning omission.
- `http_observations`: bounded, non-executing HTTP request observations and exact origin normalization.
- `storage`: migration, private object store, transactional evidence and queries.
- `adapters`: provider-specific conversion; no storage access.
- `copilot`: native session reconstruction and SDK event normalization.
- `capture`: shared normalization, bounded payloads, and sanitized identities.
- `collector`: explicit source scope, polling, read-only I/O, health and import coordination.
- `pi`: bounded read-only Pi saved-session discovery and normalization.
- `pi_stream`: authenticated Pi live-event receiver and bounded preview handling.
- `eva`: query-only ordinary SQLite evidence and explicit cross-Trail memory origins.
- `lmstudio`: bounded model diagnostic subscription and uncaptured endpoint discovery.
- `model_inspection`: optional, user-started GGUF Radar subprocess scans of a
  local `.gguf` file or recursively discovered folder contents, report contract
  validation, and per-file inspection evidence.
- `monitoring`: metadata-only usage aggregation, identity deduplication, dated pricing,
  scoped overrides, trend buckets, and coverage disclosure.
- `proxy`: bounded HTTP transport and recording lifecycle.
- `app`: local APIs, origin/host policy, UI assets, service lifetime.
- `cli`: foreground service and administrative workflows.

Only the storage gateway writes evidence. With local redaction enabled by
default, it sanitizes the **entire** event envelope and payload before
serialization or hashing, including imported metadata. An explicit local
redaction opt-out retains original content subject to the recording policy;
threat inspection still uses a sanitized view. Objects may become orphaned if a
transaction fails after object creation and can contain sensitive content,
especially with local redaction off. Automatic orphan object GC is deferred.
With durable audit retention off, a bounded in-memory SQLite store and object
cache hold new Trails and alerts. Read-only combined views expose saved and
temporary history; forwarding reads only the durable store. Temporary alerts,
review state and relationships are discarded on shutdown or Trail eviction.
Source cursors and bounded sanitized revision fingerprints remain durable to
limit temporary replay. Resuming retention does not directly persist the temporary
store, but subsequent source reads can create durable evidence from content
previously observed while retention was off. Native Copilot sources can replay
eligible history; other adapters follow their own checkpoints and do not
necessarily backfill. After retention resumes, native parser state is ephemeral
and may be rebuilt from the source on restart. The budget counts retained SQLite
pages, payloads and reveal values, not all process memory or source working state;
OS swap remains possible.
Payloads are enabled by default. SDK metadata records remain immutable; recovered
bodies are separate `capture.payload` events with correlated `derived_from` links.
The inspector resolves richer evidence through the payload descriptor API.
Native source revisions can likewise provide richer bodies. Exports retain
original and enrichment evidence rather than rewriting history.

## Trail lifecycle and correlation

No timestamp-only correlation is claimed. Each request gets a new Trail unless
an explicit UUID header joins a durable existing Trail. Joining is reported
context, not proof of causal influence. Concurrent requests increment an active
count. The Trail remains active until all finish; any error/cancellation is
retained in its aggregate status even when resumed. Start/last activity and
request count are durable. Interrupted requests are marked after restart.

Request/response and tool-declaration links use directly observed protocol
structure. Cross-Trail edges are supported by storage; timelines retain the
original evidence. Future heuristic links must be separate records with
confidence and rationale. A graph does not imply every edge is causation.

Passive Trails use deterministic, directory-scoped session identities. A
persisted session is a pragmatic grouping, not a restriction on the core Trail
model. Its events and relationships are reported evidence. Original timestamps
are preserved with `timestamp_source=session_log`, not represented as locally
measured execution time. Native in-progress response and reported tool snapshots
can be imported before a turn becomes terminal, with later changes retained as
revisions. SDK event records are individually append-only; unsupported types
are counted, not captured.

Native session snapshots can change. Revision IDs hash only the sanitized
normalized envelope/body, never raw secrets. Older evidence is retained rather
than overwritten; multiple revisions may be visible. SDK original IDs are
mapped deterministically; reimports do not replace earlier records. A Trail's
session summary reflects the newest source snapshot, not a count of revisions.
Tool count includes reported completions/revisions and is not an independently
verified execution count. Proxy and passive Trails are not automatically merged.

## Storage and consistency

SQLite `user_version` migrations execute transactionally, reject newer schemas,
and preserve old evidence. WAL, foreign keys, busy timeout, short transactions,
and per-operation connections support concurrent local requests. One recorder
process per data directory is enforced through an advisory lock.
Schema 2 adds `capture_mode` to distinguish proxy and session projections.
Schema 3 adds an input-derived title and its evidence/time/category. Naming and
existing-data backfill are part of the migration transaction; canonical events
and payloads are not rewritten. Titles use persisted payloads, which can contain
original content when local redaction is off. An earlier user event can correct
the title; later input cannot rename a Trail. Missing objects produce a logged
naming omission and an honest metadata fallback, not failure to browse all other
evidence.
Schema 4 adds persisted user preferences and a Trail/time event index. Display
preferences and passive-recording switches are validated and stored locally.
CLI restrictions clamp persisted settings at startup. Policy changes are
serialized with collectors, rejected during active proxy calls, and protected
against new proxy admission while being applied. Existing evidence is retained.
Startup configuration is separately validated and atomically persisted in a
private `startup.json` anchored to the launch data directory. The Settings API
reports active versus pending values and explicit launch restrictions. Managed
CLI launches use a graceful Uvicorn loop: confirmed restart blocks new proxy
admission, drains the app lifespan, then recreates the app with pending settings.
Purge admission journals a client operation ID before signaling shutdown; the
database deletion and its cleanup phase are committed together. After a process
replacement, pending cleanup runs under the recorder lock before capture starts.
If cleanup remains incomplete, a read-only recovery mode exposes its status and
permits restart. Operation records contain only IDs, phases, timestamps, and
aggregate counts. Initial storage recovery precedes API availability, while the
initial collector scan runs afterward with a visible `catching_up` stage.
Embedded launches expose saving but not automatic restart. Storage-location
changes require an empty target and never migrate the original evidence.
Envelope/export versions remain 1. Import batches and their relationships
commit atomically. Stable event/edge IDs provide restart-safe deduplication;
in-memory file signatures merely avoid re-reading unchanged files.

Automatic discovery lists metadata in known local store roots, then delegates
recently saved session files to the existing collectors. A fixed startup cutoff
of five minutes excludes untouched archives and still catches later changes.
Discovery repeats during polling, so new workspaces/sessions are picked up
without restarting. The explicit-directory override preserves deliberate
history import and nonstandard installations. Nothing discovers arbitrary
network traffic, processes, unsupported agents, or provider credentials.
Pi discovery uses the same five-minute startup cutoff on
`~/.pi/agent/sessions` and includes the complete eligible session file, including
earlier entries. It polls saved files rather than intercepting streaming output,
and does not independently verify tool execution. Pi session versions 2 and 3
are supported. Files are read as bounded snapshots (64 MiB and 10,000 normalized
events); unsupported entries are counted, partial writes wait, and errors are
shown in status. Non-text media are not captured. The optional Pi extension
delivers reported live events to a loopback endpoint authenticated with a
per-run token in a private local file. It uses exact saved-entry identities for
deduplication and reports observed gaps. Provider-reported Pi thinking requires
an explicit opt-in and may not have been visible in Pi.
Root enumeration reuses directory-entry type metadata while retaining entry
limits and symlink checks. Archive eligibility shares one scan-scoped SQLite
connection rather than reopening the database per file; checkpoint decisions
remain fresh on every scan, including checkpoints added for unchanged archives.
Empty discovery scans do not open a checkpoint connection. Idle scans run every
60 seconds, plus scan time. Known Copilot, threat-scan and retention backlogs,
use the two-second housekeeping cadence. Active Pi live streams use a separate
two-second timeout check without triggering full source scans; reported events
arrive independently of saved-session polling. The five-minute startup cutoff
is unchanged.

Polling runs in a worker thread, serialized with manual rescans. Per-file errors
do not discard healthy files; health is visibly degraded until repaired.
Directory removal, malformed records, unsupported versions, and caps are
reported without content-bearing exception messages. Deleted sources do not
delete imported evidence. Shutdown stops polling and waits for in-flight
storage work; imported active sessions are not falsely marked interrupted
by proxy recovery.

Unchanged native-file scans share one checkpoint/coverage read while retaining
file identity and content-anchor checks. Disappearing files release transient
parsers and preview bookkeeping, plus reusable rows in memory-only native working
state; durable checkpoints and recorded evidence are preserved.

EVA uses a read-only connection with query-only mode, snapshot reads, row/body
bounds, a progress deadline, and `data_version` for commits with unchanged file
timestamps. It never applies EVA migrations or scans protected memory/backups.
Conversation sessions and memory identities are separate Trail groups; explicit
stored origin locators supply cross-Trail links. Snapshots do not prove retrieval
or influence.

LM Studio subscription uses fixed executable arguments, without a shell, and an
explicit loopback port so the CLI cannot auto-start/install a daemon. JSONL is
buffered only to a byte cap. Malformed/partial/oversized records are disclosed;
stderr is not persisted. Child exit state is reported and only the recorder's
own subscription process is stopped at shutdown. Diagnostics lack prediction IDs,
so model/day grouping does not imply input/output causality or per-request latency.

Objects contain canonical UTF-8 JSON addressed by SHA-256 of the stored bytes,
redacted by default but potentially unredacted after an explicit local opt-out.
Readback verifies the digest. This detects accidental corruption, not
malicious database rewriting; no signed ledger or tamper-proof claim is made.
Existing verified objects are reused without another temporary write or disk
sync. New objects retain the atomic write-and-sync path. Missing payloads do not
erase event metadata.

Failure to persist a request blocks forwarding with 503. A terminal persistence
failure cannot change already-sent HTTP bytes: it latches a degraded recording
indicator, emits a payload-free error, and rejects subsequent proxy calls.
On shutdown, cancellation is persisted where possible; startup recovery labels
unfinished Trails as interrupted rather than pretending success.

## Query and UI

Parameterized SQL combines a bounded text search with typed exact filters.
Text search covers metadata and the first 64 KiB of each stored payload;
it is not a claim of full-body indexed search.
Names are also searched. Validated sort options use a fixed SQL allowlist and
stable Trail-ID tie-breaking, before pagination. Source/status/type/model/agent
filters are parameterized and combine with deterministic search. Model/agent
matches inspect every event, not just the current summary's last model. Facet
choices contain recorded metadata, never an unredacted prompt extraction.
Focused event navigation uses bounded replacement pages, text/activity/status
filters, event-ID/time rank jumps, and derived turn projections. Reported native
request IDs, EVA turn IDs, and proxy protocol links are preferred; other groups
are chronology-only navigation aids. Canonical evidence is not merged or rewritten.
Window functions operate on source timestamps; all filtering/paging remains
server-side. Relations can be scoped to current page IDs rather than loading
every edge of a long Trail.

Relative windows resolve once per request against UTC now. Typed time-window
fields match an event in the interval, with a shared lower/upper bound on that
event. Legacy exact-search dates retain last-activity semantics. Calendar years
are not approximated as 365 days.

The web workspace is viewport-bounded with independent panel scrolling and a
mobile panel switcher. Activity columns share a selected navigation group/page;
they do not invent causal arrows between neighboring cards.

Monitoring reads normalized response/usage metadata, never re-tokenizes prompts
or treats word estimates as billable tokens. Native source revisions and SDK
API-call identities are collapsed where explicit identifiers exist. Metadata
receipts preserve original events and allow old source records to join usage
observations without rewriting canonical history. Cross-source observations are
not heuristically merged into invoices.

The URLs tab reads a capture-time index of retained event envelopes and payloads,
including temporary evidence. Existing events are not backfilled. Indexed rows
are deleted with their events; incomplete per-event indexing is reported.
The view groups hierarchical URL candidates and selected opaque URL forms by
event and source, excluding local file references and embedded `data:` URLs,
without fetching them. Distinct URLs are paginated.

Costs use Decimal arithmetic, an offline verified pricing snapshot, or validated
local overrides persisted separately from recording preferences. Missing rates,
incomplete breakdowns, invalid counters, and unsupported modes remain unpriced.
Charts are local SVG projections; their values and coverage come from the same
bounded aggregation response used by the usage table. No SaaS is required.
No vector search or AI interpretation. Trails are paginated; events and export
have explicit bounded retrieval so large Trails never silently truncate.
The GUI renders text through DOM `textContent`, never payload HTML. Exports
are limited to 10,000 events and 32 MiB of payloads. Relationship retrieval
has a 10,000-edge limit and fails explicitly above it.

## Threat detection

Schema 5 adds derived threat alerts, Trail-scoped rule suppressions, and an
incremental scan cursor. Canonical events and payloads remain unchanged. The
storage gateway evaluates at most 200 recorded events per scan, during startup,
collector polling, and Alerts refresh. Existing evidence is scanned too; a
backlog is disclosed rather than silently truncated. Findings and the cursor
commit together, with deterministic event/rule/version identities. A new rule
version of a built-in requires an explicit rescan/migration strategy; changing
the version constant alone does not replay already checked evidence.
Caught-up scans use a read-only event/version check, avoiding write transactions
and rule loading until new events or a supported version replay require work.

The first rule set inspects bounded structured tool arguments from proxy,
SDK, native-session, and OTLP evidence. It does not classify ordinary prompts,
assistant prose, or tool output as commands. Supported late payload enrichments
are evaluated against the original event identity. Missing or corrupt objects,
missing arguments, and unsupported or oversized argument shapes contribute to
unavailable coverage. Coverage counts are observations, not unique executions.

The bounded sequence layer also associates an explicit sensitive-file copy with
HTTP upload of the same staging path. It shares saved-download constraints:
same Trail/source type/source instance, strictly earlier timestamps within ten
minutes, and at most 64 preceding retained tool observations. Latest supported
copy and conflicting-snapshot checks keep this an inferred argument association,
not verified file lineage or execution. Supported payload enrichment can recheck
bounded future candidates; arbitrary out-of-order arrival is not guaranteed to
recheck an already-scanned target. A behavior scan revision atomically queues a
bounded upgrade replay while preserving findings and review state. Historical
threat-only recordings and temporary Trail eviction can discard prerequisites.

The foothold-oriented `downloaded-persistence-placement` rule correlates explicit
HTTP download arguments with a copy of the same artifact into recognized Linux
service, cron, init or shell-startup paths. Only literal copy forms and bounded
`sudo` wrappers are supported. Latest supported writer and ambiguity checks are
separate from the download-to-shell rule. The destination-specific cron path
exception does not relax the shared absolute-path grammar. Behavior scan revision
2 introduced bounded historical replay, continued by the current revision below.
This is a possible startup-placement signal,
not rootkit detection, verified manipulation, authorization or host compromise.

Alerts expose separate severity and heuristic confidence, a fixed explanation,
rule version, source, timestamp, and supporting Trail/event IDs. Review status
is separate from evidence. Suppression applies only to a rule within a Trail,
including future findings there, and is reversible without deleting findings.
Purge removes derived findings and suppressions and resets scan progress.

The `cloud-metadata-access` rule recognizes exact literal instance-metadata
destinations in bounded curl/wget command arguments. It separates option values
from request destinations, rejects unsupported syntax and performs no network
access. It is a medium-confidence request signal, not verified execution,
credential retrieval or unauthorized access. Explicit owner-selected HTTP tools
can use the same observations through a fixed top-level url/method/body schema.
There is no arbitrary URL-object discovery. Behavioral scan revision 4 queues
bounded historical replay while preserving findings and review state.

The opt-in outbound policy compares inline-body request origins with an explicit
owner allowlist (scheme, normalized hostname/IP and effective port). It spans
supported recorded sources, not host network traffic; no DNS or redirects are
resolved. A separate default-disabled namespace rule recognizes bounded
root-mapping/mount-namespace plus executable-tmpfs arguments. Neither rule proves
execution, data delivery, privilege escalation or authorization. Policy and
HTTP-tool mappings are local preferences outside rule-library bundles. Changes
reset scan progress transactionally, including temporary-store synchronization,
without deleting historical findings, review state or canonical evidence.
Outbound findings retain a policy fingerprint, not a request-body excerpt.

Custom rule definitions are stored in local preferences, not canonical evidence.
Their IDs use a reserved `custom-` prefix; built-in identities and specialized
detectors remain fixed while owner-configured metadata, conditions and enabled
state can be overridden. A bundle supports fourteen built-ins and 100 custom rules,
with a 1 MiB import cap. `PUT` replaces the library atomically; `POST` adds
definitions and rejects existing IDs. Duplicate IDs are rejected. Create,
import, edit, and enable/disable reset scan progress in the same transaction so
existing evidence is re-evaluated. Findings carry a deterministic revision derived
from the rule definition, excluding its enabled switch. Prior findings and review
decisions remain intact when rules change, are disabled, or are deleted. Purge
preserves rule definitions like other preferences.

Conditions are case-insensitive substring matches on supported command, path,
and tool-name fields. Every condition must match; within a condition, `contains_any`
or `contains_all` combines up to 20 literal values of at most 200 characters.
There are at most 10 conditions per rule. No regex, scripts, templates, dynamic
imports, remote rule fetching, or arbitrary object paths are evaluated. Custom
text rules may match quoted text inside a command; built-in shell-specific
heuristics do not automatically apply to custom conditions.

This is evidence-based detection, not prevention or a model safety assessment.
See [security limitations](SECURITY.md#threat-alerts).
See [agent threat research and evaluation](AGENT_THREAT_RESEARCH.md) for the
implemented slice, research evidence and explicitly unimplemented provenance,
authorization, anomaly and optional semantic layers.

## Deferred

MCP introduces transport-specific session lifetimes, notifications, JSON-RPC
IDs, stdio process ownership, and cancellation semantics. It deserves a tested
adapter/transport rather than piggybacking on model HTTP capture. Tauri
packaging, orphan object GC, richer imports, FTS, remote collectors, memory nodes,
and OTel export are future work. There is no deterministic replay.
System interception has an [explicit investigation](SYSTEM_CAPTURE.md); it is not
enabled. Endpoint metadata discovery is not payload capture.
