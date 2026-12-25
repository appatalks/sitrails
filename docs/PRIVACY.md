# Privacy and recording disclosure

Optional S3 forwarding sanitizes a separate copy of committed event envelopes
and payloads immediately before upload to your configured AWS bucket, even when
local redaction is off or historical local records are unredacted. Local evidence
is not rewritten by forwarding. It is off unless a bucket
is configured through `SITRAILS_S3_BUCKET` or saved startup settings. Saved
settings take precedence over environment defaults; unsetting the variable does
not disable a saved destination. Clear the bucket in Settings and save/restart
to disable forwarding. Enabling it includes all retained history.
This is user-directed export, not telemetry. Redaction is best-effort: remote
copies can still contain sensitive content, including previously recorded
bodies when current capture is metadata-only. AWS credentials can use the SDK's
standard credential chain (including the selected AWS profile), or explicit
system-keyring mode. In keyring mode, entered credentials are stored in the
native OS keyring, not startup settings, and missing keys never fall back to
the SDK chain. Credential changes require a recorder restart. Local
purge never deletes remote objects; bucket access, retention, and deletion are
your responsibility. See [S3 forwarding](TECHNICAL_GUIDE.md#optional-s3-forwarding).

Optional model file inspection reads a local `.gguf` file you select, or
recursively discovers and reads `.gguf` files in a folder you select, when
you start a scan. Symbolic links inside selected folders are skipped. It runs
the separately installed GGUF Radar extra
offline, without Hugging Face credentials, and records its report (including
template snippets and the file path) through the same redaction, retention,
metadata-only and forwarding policies as other evidence. Template snippets can
contain sensitive text embedded in the model file.

Persisted by default: sanitized model input/output, tool definitions and declared
tool calls, model identity, timing, HTTP status, supplied usage, evidence links.
Not collected: filesystem, shell, MCP execution, hidden internal reasoning,
other applications' traffic, or credentials in HTTP headers. No telemetry.
With Copilot collection, persisted messages and
session-reported tool arguments/results are also eligible for capture. Shell/MCP
tools may appear in those reports, but are not independently observed.
Automatic Pi discovery also reads recently active saved session files under
`~/.pi/agent/sessions`, including earlier messages in those files. Disable
**Settings > Recording > Observe Pi sessions and live events** to stop it.
Captured Pi system-context sections can include instructions and tool
definitions. The separately installed Pi extension sends reported live
messages and tool activity over loopback using a per-run token stored in the
private recorder directory. Its bounded queue can hold up to 256 MiB of
serialized frames in each Pi process's memory, not a separate durable transcript;
actual memory use can be higher. Live and saved tool reports are not independent
execution observations. Discovery and the live receiver are unavailable when
automatic session discovery is disabled at startup.

Automatic CLI discovery also reads recently active transcript files written by
Claude Code (`~/.claude/projects`), Codex (`~/.codex/sessions`, including
zstd-compressed rollouts) and Gemini CLI (`~/.gemini/tmp`), including earlier
messages in those files. Disable **Settings > Recording > Observe Claude Code
sessions**, **Observe Codex sessions** or **Observe Gemini CLI sessions** to
stop each one. These files can contain full prompts, tool arguments and
results, file paths and repository details the CLIs chose to persist.
The configuration-only MCP server inventory reads common MCP configuration
files (Claude, Claude Desktop, VS Code, Gemini CLI, Codex and workspace
`.mcp.json` locations). It reads argument, environment and header entries to
count them, but does not retain their values. Only sanitized server identities
(names, transports, commands or URL hosts) and those counts are recorded; no
server is started or contacted. Disable **Settings >
Recording > Record configured MCP server inventory** to stop it.

Pi provider-reported thinking is excluded by default. Its separate opt-in may
capture sensitive thinking text that Pi itself hides; it does not infer hidden
internal model reasoning. Non-text Pi media remain excluded. The extension
warns on delivery failures, and status or capture-gap evidence reports gaps
observed by the recorder. Neither proves complete capture.

The wire copy is unchanged. With local redaction enabled (the default), the
persisted evidence copy is sanitized **before** JSON serialization, SHA-256
hashing, object writing, or SQLite insertion.

**Settings > Recording > Redact local audit trails** is on by default. Turning
it off retains captured payloads and event metadata without credential masking.
Plaintext credentials can then appear in local objects, SQLite/search indexes,
native capture working state, Trails, and local exports. Protect the whole data
directory, backups, and exports accordingly. Threat detection and ignore matching
still use a sanitized view; live Agent Glass remains separately sanitized.
Alerts automatically displays available original candidate values and contexts
while local redaction is off, without a reveal click or timer. Raw captures retain
candidate originals up to 4 KiB and raw context excerpts up to 240 characters in
local event metadata; these fields are independently masked for S3 forwarding.
Larger values remain available in the retained payload, subject to capture limits.
Switching redaction on restores masked candidate display but does not erase raw
historical content. Older raw records can supply originals when they can be matched
unambiguously; erased values and ambiguous attribution are shown as unavailable,
not guessed. Source-supplied redaction markers cannot be reversed. The original
capture-time explanation remains available separately and may contain redactions.
Hidden-reasoning exclusions, visible-reasoning
opt-in, body/source restrictions, and capture limits are not disabled by this switch.

S3 forwarding always performs redaction independently; there is no S3 redaction-off
setting. Redaction remains best-effort and cannot recognize every credential or
sensitive value. Saving local redaction preferences affects new captures and
the display of originals that remain available, not existing evidence or
exported/forwarded copies. Re-enabling redaction does not
rewrite raw history, and disabling it cannot recover originals already erased.
API responses use `Cache-Control: no-store`, but plaintext local storage has no
automatic reveal expiry and is not encrypted by this setting.

**Experimental generic secret detection** is a separate, default-off opt-in for
generic heuristic assignment, field, and authorization signals. Recognized
credential formats remain eligible for alerts when it is off. Disabling it hides
historical experimental-only alerts without deleting evidence or review status;
missing history cannot be reconstructed. The setting does not change local
redaction or the separate outbound S3 sanitization. Detection is local and
heuristic, not credential validation or complete coverage.

**Outbound-origin policy and explicit HTTP-tool mappings** are optional local
detection preferences. They do not send probes, resolve DNS, fetch URLs, execute
commands, change forwarding destinations or authorize tool activity. Approved
origins and source/tool identities are stored with settings and may reveal
internal service names; review them before sharing settings. They are not part
of rule-library exports. Outbound-policy finding explanations contain a SHA-256
policy fingerprint rather than request bodies or URL paths. Recorded request
content remains subject to ordinary capture/retention/redaction limits.
Policy/mapping edits queue bounded rescans without rewriting evidence or review
decisions. Local redaction opt-out never disables threat inspection, and S3
still sanitizes a separate outbound copy independently. The new-destination
rule's finding explanations embed the destination origin's host and port and
consult the retained local URL index; no URL is fetched and bodies are not
included.

**Workspace roots** is an optional local detection preference of up to 20
absolute directory paths. It does not read the filesystem, resolve symlinks, or
watch directories; it only compares parseable recorded `cp`/`mv` destinations
and shell redirect targets literally against the configured roots. Root paths
are stored with settings and may reveal internal directory names; review them
before sharing settings. They are not part of rule-library exports. Edits queue
bounded rescans without rewriting evidence or review decisions, and the
dependent rule stays silent while no root is configured.

**Settings > Recording > Retain audit trails** controls routine event retention.
When off, new Trails, payloads, relationships, alerts, and alert review decisions
are held in an in-memory SQLite database and object cache. They are reviewable
with saved history, contribute to Monitoring, and disappear when the recorder
stops. New temporary evidence is not forwarded to S3; a configured forwarder can
still send previously saved history. Existing saved evidence and review decisions
are unchanged. Explicit local exports can write temporary evidence to disk.

The **Temporary Trail budget** defaults to 256 MiB and accepts 1–4096 MiB. It
accounts for SQLite pages, retained payload bytes, and cached reveal values.
When over budget, oldest completed Trails and their temporary alerts are evicted
first, followed by oldest active Trails if needed; status reports the eviction
count. It is not a process-wide RAM limit: Python/SQLite overhead, source working
state, live Agent Glass buffers, and transient parsing or request allocations use
additional memory and may cause short-lived peaks. Native Copilot working state
has a separate 64 MiB per-tailer bound. Eviction removes items from Trail review,
but independent source working state and live previews can outlive an eviction.
The Pi collector also keeps up to 20,000 sanitized event identities and
payload-limit decisions in memory, together with keyed fingerprints of complete
source prefixes. The per-collector key and these fingerprints are not persisted;
raw source payloads are not retained in this cache.

The in-memory backend creates no named temporary evidence files, but the OS may
swap memory or write crash dumps; stopping the recorder is not secure erasure.
When local redaction is off, temporary memory and exports can contain plaintext
credentials. Source cursor metadata, sanitized revision fingerprints, and native
file signatures remain on disk to limit replay of expired temporary history
while retention is off. Other source formats that exceed revision bounds report
degraded capture. OTLP metrics retain a rolling set of fingerprints and a
timestamp cutoff; unknown points at or before that cutoff are rejected rather than
restoring expired temporary history. Points more than five minutes ahead of the
recorder clock are also rejected to protect the cutoff. Across services, indexed
metric fingerprints have a one-million-entry budget; old timestamped entries are
rotated with per-service cutoffs. The 20,000-entry per-service target can be
exceeded temporarily by protected batches or ties and while rotation catches up.
Untimestamped legacy fingerprints are retained. The budget can temporarily
overflow for protected fingerprints, in-flight batches, or while bounded
rotation catches up; recording status reports the overflow. This is not a byte
quota and does not cover other source metadata.

Saved evidence whose alert scan was pending is paused while durable retention is
off and resumes when it is re-enabled. Temporary activity continues to be scanned.
Existing rules and ignores remain saved; edits to them are persistent. Re-enabling
durable retention does not directly copy the temporary store to disk. However,
content subsequently read from a source may be saved, even if it originated or was
previously observed while retention was off. In particular, eligible native
Copilot sessions may be reread and saved after retention resumes. Other adapters
use their own checkpoints and do not necessarily backfill. Saved events can be
forwarded to S3 using the separate outbound sanitization policy. Temporary and
mixed Trails remain labeled until eviction or recorder shutdown. Payload-capture,
retention-window and source restrictions still apply; metadata-only capture limits
detection coverage. This setting applies after saving and requires idle proxy calls.

**Settings > Recording > Log retention** defaults to **Unlimited**. Select 1, 3,
7, 14, 30, or 90 days to automatically delete whole inactive Trails whose last
activity is older than the selected period. Active Trails are preserved, but
individual durable OTLP metric events older than the period expire even if their
service Trail is still being updated. Expiry also deletes the affected alerts,
relationships, and payload objects not shared with retained events. This applies
to existing evidence even with audit retention off. Cleanup runs at startup,
every minute, and immediately after saving settings. Full cleanup batches
trigger additional bounded passes on the two-second housekeeping cadence;
a sustained ingestion rate above cleanup throughput can still create a backlog.
Deletion is permanent; increasing the period later cannot restore expired evidence.
Original source files, exports, S3 copies, and live Agent Glass memory are not
purged by this policy. Source checkpoints and correlation state may remain for
ingestion; this is logical deletion, not a secure disk erasure guarantee.

The filter removes sensitive structured fields (passwords, keys, credentials,
tokens, authorization, cookies), PEM private keys, known API/token formats,
JWTs, authorization text, and common secret assignments including `.env`
style text. Contextual Azure account/shared-access key assignments, explicit
Azure service-key fields, and SAS-style query signatures are also sanitized.
Unlabelled opaque access keys can still be missed. Nested JSON inside
tool-argument strings is parsed and sanitized.
Hidden or unexposed reasoning is not captured. Copilot's serialized native
`thinking` parts and SDK `think` tool outputs are omitted by default; the
separate **Capture visible Copilot reasoning** setting opts into preserving
only those provider-reported values. They are labeled as reported output, not
a complete or independently verified internal trace. The same opt-in separates
persisted SDK `reasoningText` and explicitly typed OpenTelemetry reasoning parts
from ordinary response content; neither proves editor visibility. Explicit
`<think>`, `<thinking>`, and `<analysis>` blocks in ordinary text remain
filtered unless included as an explicitly opted-in provider-reported part.
This is best-effort and may remove legitimate literal-tag content. Category
counts are retained without original secrets or paths.

Context and output secret alerts additionally retain bounded reviewer-identification metadata
for newly captured evidence: a format-based or contextual provider/type hint, the first four and
last four characters of recognized API-key formats of at least 16 characters,
and a SHA-256 comparison fingerprint of sufficiently long recognized values.
With local redaction enabled, payload bodies remain fully redacted. JWT contents, private-key material,
Basic-auth values, and short values have no visible-character previews;
Basic-auth and short values have no fingerprint. Secret assignments and observed
structured credential values can also receive identification metadata; contextual
Azure keys and SAS signatures have no visible-character previews. Signature
fingerprints use the exact captured spelling, including percent encoding.
Newly captured identifiers include a sanitized
field path and a sanitized context excerpt of at most 240 characters, including
when routine audit retention is off. Up to 16 distinct identifiers are retained
per captured event. Identifiers collected recursively under a sensitive field
use that field's masked context and location instead of excerpts or nested paths
from its value.
These identifiers are sensitive, secret-derived metadata, exposed through linked
alert/event evidence and included in event exports or configured S3 forwarding.
They do not establish the provider, account/project owner, or credential validity.
Existing fully redacted data cannot reconstruct missing identifiers.

Adding a secret alert to the ignore list prefills its original matched value as
a literal pattern. Saving the entry stores that value in the local rule library,
displays it in the ignore list, and includes it in rule exports, even when it is
a credential. Protect the library and exports as sensitive data. This does not
change redaction of recorded evidence.

For newly captured context and output, the recorder additionally keeps up to 256 original
secret matches of at most 4 KiB each in process memory for explicit click-to-reveal
in Alert details. Older entries are evicted; stopping the recorder clears this
cache. With local redaction enabled, only opaque reveal identifiers, never these original
values, are written to evidence or included in event exports. S3 copies are always
independently sanitized. Raw local retention deliberately bypasses this at-rest protection.
Reveal uses a local-origin POST
endpoint with `Cache-Control: no-store`. Values are sent to the browser only on
request, including when creating an ignore entry, and are not saved in browser
storage. Revealed evidence values remask after 30 seconds, when details close,
when the tab hides, or when navigating to another view. Hiding does
not guarantee erasure from browser or process memory. OS swap, crash dumps,
screenshots, browser extensions, and local privileged processes are outside this
protection; use metadata-only capture for sensitive workloads. Restarted,
evicted, oversized, and previously redacted values cannot be revealed. Upstream
sources may already have sanitized a value before Sitrails receives it.

Agent Glass is a separate bounded, in-memory live view. Proxy traffic appears
while it is forwarded. When the view is open, it checks for updates every two
seconds while no stream is active and every 300 milliseconds during an active
stream; it pauses while the browser tab is hidden and resynchronizes when
visible. VS Code Copilot Chat appears only as the sanitized
in-progress snapshots found in its persisted session file; these are
session-reported updates, not raw provider requests, and may lag behind the
editor. Those Copilot events are also imported into durable Trails under the
normal redaction and capture-content policy. When **Capture visible Copilot
reasoning** is enabled, serialized native `thinking` parts and SDK `think` tool
text are included in both the Trail and Agent Glass; they may be sensitive.
The VS Code OpenTelemetry receiver is enabled by default and accepts loopback
OTLP/HTTP traces and metrics. Use `--no-otel` or `SITRAILS_OTEL_ENABLED=false`
to disable it; `--otel` explicitly overrides an environment opt-out.
This enables only the local receiver, not VS Code export. VS Code's separate
`captureContent` option must
also be enabled to export message/tool content. Exported content may include
system prompts, code, tool schemas, arguments, and results; it remains subject
to Sitrails' payload-capture policy and redaction. Metric points are stored as
metadata even when body capture is off. OTel spans are delivered after exporter
flushes and are not token-by-token. A reasoning-token count is not reasoning
text, and exported reasoning-labeled content is not proof of editor visibility.
Agent Glass terminal titles can contain short excerpts of already-redacted
captured user input. They are fixed for the buffered session and included in
its JSONL export header. No prompt excerpts are generated in metadata-only
mode; existing buffered content and titles are not deleted when capture is
disabled. Treat terminal titles as potentially sensitive.
The Linux/macOS/Windows installers do not start the recorder or receiver. Explicit app
and manual recorder launches enable the receiver by default unless configured
otherwise. The installer does not change VS Code settings.
Agent Glass can also display
reasoning fields explicitly returned by a proxy upstream, but does not infer or
access hidden model state. Live values use credential and sensitive-field
filtering. Proxy-only live values are not added to durable Trail storage.
Choosing **Save JSONL** creates a browser download containing the sanitized
in-memory session, including explicitly returned reasoning. Treat that
download as sensitive.

Streaming is captured only up to a byte cap. Complete SSE data is normalized
into final messages/tool arguments before filtering. Text and arguments split
across deltas are joined first; raw frames are never stored. Incomplete,
malformed, and oversized captures explicitly omit the payload.

Regexes cannot recognize all secrets, personal information, or proprietary
content. Set `SITRAILS_CAPTURE_CONTENT=false` to omit body content entirely.
Metadata is still filtered. Redaction markers themselves remain fixed strings,
not hashes. The separately retained reviewer fingerprints are intentionally
comparable and can reveal matches for guessable token-like values; protect
event metadata and exports accordingly. Disabling body capture prevents new
payload-derived identifiers but does not delete existing metadata.
Native session revision fingerprints use only sanitized normalized data.
SDK resume cursors separately retain local source-integrity fingerprints of
small raw byte windows, plus hashed path identity, offsets, file identity,
capture flags, and bounded session/turn metadata. Those private integrity hashes
are not evidence hashes and are not exposed by APIs or Trail/Agent Glass exports.
No raw record body or unfinished fragment is retained in a cursor.

Starting Sitrails enables automatic discovery of supported local Copilot stores.
Discovery first lists filesystem metadata, then reads sessions saved within five
minutes before startup or changed afterward. Untouched older archives remain
unread, but an eligible session's existing history is included. Previously
checkpointed SDK sources continue bounded catch-up after restart even when
their latest write falls outside the discovery recency window. The startup
message and GUI disclose recording mode and automatic sources. Use
`--no-discovery` to opt out (with another capture source enabled), or
`--copilot-sessions` to narrow collection to one explicit directory.

Polling does not change the source, routing, credentials, or original file
permissions. Use `--metadata-only` for metadata-only collection. Original source
files may still contain secrets; Sitrails neither sanitizes nor takes ownership
of them. Disabling collection does not delete previously imported evidence.

Managed Windows storage uses protected ACLs for the owner, SYSTEM, and
administrators rather than Unix mode bits. Symlinked paths and Windows reparse
points, including directory junctions, are rejected before managed storage ACLs
or writes. ACL setup errors fail closed and are not reported as recorder
contention. This
does not protect against administrators or other processes running as the owner.
Source stores retain their original permissions. See [Windows setup](WINDOWS.md).

SDK files are opened read-only and tailed in bounded batches; rotation searches
only sibling file metadata to locate the exact previously observed inode.
Oversized records retain a payload-free gap notice rather than raw content.
Capture-policy changes replay eligible SDK history in bounded batches, never
rewrite original evidence, and do not remove previously captured bodies.
Native snapshots/mutations are also streamed read-only. Their durable resume rows
contain supported request projections (redacted unless local redaction is
explicitly disabled) and bounded structural metadata, not raw drafts, queued
input, unsupported bodies, or hidden reasoning. After retention has resumed,
native parser state is held in memory and eligible source history may be reread
after a collector restart; already saved events are not rewritten.
Metadata-only native projections omit message/tool bodies entirely. Incomplete
raw fragments are never persisted; oversized values produce capture gaps.
Source system/hook events, reasoning parts, unsent drafts, and queued requests
are excluded. Unsupported types have count-only coverage notices.

Payload recording is on by default. Changing from metadata-only mode can recover
available bodies as separate evidence without rewriting original records.
Disabling payloads does not remove already persisted content.
Trail names are short excerpts of already-redacted stored input or ordinary
memory content. They may still contain sensitive personal information, just like
the payload itself. Names are not generated from raw source text in metadata-only
mode and do not require an AI service. Existing names remain when payload capture
is later disabled.
GUI settings can disable payload capture and passive collectors without deleting
prior evidence. Startup-disabled surfaces cannot be re-enabled through this UI.
Preference persistence contains recording/display flags and relative defaults,
not prompt bodies, search phrases, upstream credentials, or arbitrary source paths.
Monitoring aggregates normalized metadata and never sends recorded activity or
account information to external chart/pricing services. Provider rates are
bundled dated facts. Local overrides contain only sanitized provider/model/rate
configuration. Numeric usage receipts can include cache and reasoning-token
counts, but exclude reasoning text, cache contents, credentials, and quota
payloads. OTLP responses and receipts are paired by reported trace/span
identity without rewriting old evidence. Copilot API-equivalent cost estimates
use bundled model rates, not account charges or subscription usage, and do not
send recorded content to pricing providers.
The Monitoring URLs tab indexes URL candidates from newly recorded event metadata
and payloads locally, including temporary evidence, using the selected time
window and source. Existing events are not backfilled. The index stores copies
of retained values, follows the event's retention and deletion, and consumes
temporary retention budget when recording is temporary. Custom schemes require `://`; supported opaque forms
are `mailto:`, `tel:`, `sms:`, `sip:`, `sips:`, `geo:`, and `magnet:`.
Local file references, embedded `data:` URLs, and other opaque values are
excluded. It displays recorded values as retained, so paths and query
parameters may be sensitive, especially when local redaction is off. URLs are
not fetched or checked for validity, access, or execution, and text matching can
produce ambiguous candidates. Uncaptured, truncated, deleted,
or redacted content cannot be reconstructed. An event exceeding 10,000 URL
candidates, the 8,192-character URL limit, or the nesting limit is marked
incomplete and omitted from the index; the URL view reports these omissions.
Saved SDK shutdown `modelMetrics` can supply separate cumulative session/model
token and request counters in metadata-only mode. Only allowlisted numeric
usage is imported; raw `tokenDetails`, cache contents, and ambiguous
`requests.cost` fields are excluded. Repeated snapshots are not summed and
their session-wide totals are not added to window/call metrics or USD.
Receiver diagnostics retain rejection counts and generic local failure reasons,
not rejected payloads, prompts, headers, or credentials. They reset on restart.
The opt-in numeric VS Code reader projects only turn totals, reported Copilot
credit units, and IDs from the host's usage schema. A database authorizer denies
transcript, draft, file, terminal and credential reads. Raw context attribution
and quota contents are excluded. Numeric evidence remains available when body
capture is off. Credits, USD estimates, latest-call context, whole-turn totals
and cumulative-session totals are different accounting scopes.
Missing-usage explanations describe reported coverage and do not estimate
tokens from message length or assume that arbitrary SDK cost fields are USD.
The Settings **Check for updates** button makes an explicit request to GitHub's
latest-release API, sending the Sitrails version as a user-agent but no recorded
activity or account credentials. It does not install anything, run on a timer,
or check automatically when Settings opens. Network failures are shown visibly.

EVA collection includes existing ordinary conversation/memory history, never
protected vaults or backups. LM Studio collection includes formatted model I/O
from diagnostics, without changing client routing or starting its daemon.
Endpoint probes retrieve model metadata only; they do not intercept traffic or
obtain API keys. "Payloads on" is a storage policy, not universal capture coverage.
System interception is not enabled. A future helper requires visible scope and
separate privilege authorization.

The UI displays recording state, active capture surfaces, unavailable surfaces,
content mode, errors, and per-event redaction category counts. Absence of a
redaction count is not proof the data is safe. Treat the database, objects,
backups, and exports as sensitive. There is no automatic retention policy.

With the recorder stopped, `sitrails reset-alerts --confirm` permanently deletes
local alerts, review decisions, and Trail-scoped suppressions, while preserving
recorded evidence, patterns, ignores, and the scan cursor. New captures and
explicit rescans or rule changes may recreate findings; the reset does not
guarantee a permanently clean state. It has no effect on S3.

`sitrails purge --confirm` permanently deletes recorded Trails, events,
relationships, captured object files, and resume projections while preserving
settings and pricing preferences. It requires the recorder to be stopped and
holds the recorder's exclusive data-directory lock. Source applications' files
are never purged, and no backup is created. SQLite vacuuming reclaims local
space when possible; it is not a guarantee of secure erasure on SSDs or external
backups. If checkpointing or vacuuming fails after evidence and payload removal,
the result reports successful deletion with a space-reclamation warning.

The managed in-app purge records a random operation ID and sanitized phase,
timestamps, and aggregate counts locally. Repeating the same ID does not run
another purge. An interrupted purge resumes before recording restarts. If payload
cleanup cannot complete, the recorder exposes status in a read-only recovery
mode and a managed restart retries cleanup. Admission can proceed during a
collector scan; a concurrent settings change or a busy SQLite writer may instead
return busy. Confirmation bodies have a two-second read deadline, and the
journal waits at most 250 ms for a SQLite write lock, although filesystem I/O
itself is not bounded. The browser retains the random operation ID locally for
safe retries. The API is unavailable during the actual purge, so live progress
is not available until the recorder starts again. Shutdown checks for
cancellation between collector phases and S3 uploads, but an individual
filesystem, database, or network operation may take longer and has no hard
overall shutdown deadline.

A purge establishes a fresh recording epoch. Current readers exclude
pre-purge evidence instead of refilling the store with active archives' old
history. Numeric usage keeps digest-only technical baselines so unchanged old
receipts are not backfilled; new or changed reports remain subject to their
documented whole-turn/session scopes, not a claim of post-purge spend.
Exact new SDK parent evidence can release a pending numeric receipt even if
its source database did not change. The epoch and baselines are recording
state, not retained captured bodies. Older releases can open the core schema
but do not honor these fresh-start protections.
