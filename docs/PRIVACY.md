# Privacy and recording disclosure

Persisted by default: sanitized model input/output, tool definitions and declared
tool calls, model identity, timing, HTTP status, supplied usage, evidence links.
Not collected: filesystem, shell, MCP execution, hidden internal reasoning,
other applications' traffic, or credentials in HTTP headers. No telemetry.
With Copilot collection, persisted messages and
session-reported tool arguments/results are also eligible for capture. Shell/MCP
tools may appear in those reports, but are not independently observed.

The wire copy is unchanged. The persisted copy is sanitized **before** JSON
serialization, SHA-256 hashing, object writing, or SQLite insertion.

The filter removes sensitive structured fields (passwords, keys, credentials,
tokens, authorization, cookies), PEM private keys, known API/token formats,
JWTs, authorization text, and common secret assignments including `.env`
style text. Nested JSON inside tool-argument strings is parsed and sanitized.
Reasoning/thinking fields are omitted, not presented as private chain-of-thought.
Explicit `<think>`, `<thinking>`, and `<analysis>` blocks are filtered too;
this remains best-effort and may remove legitimate literal-tag content.
Category counts are retained without original secrets or paths.

Agent Glass is a separate bounded, in-memory live view. It can display
reasoning fields only when an upstream engine explicitly returns them on the
wire; it does not infer or access hidden model state. Live values use the same
credential and sensitive-field filtering, while preserving those explicitly
returned reasoning fields. They are not added to durable Trail storage.
Choosing **Save JSONL** creates a browser download containing the sanitized
in-memory session, including any engine-returned reasoning. Treat that explicit
download as sensitive.

Streaming is captured only up to a byte cap. Complete SSE data is normalized
into final messages/tool arguments before filtering. Text and arguments split
across deltas are joined first; raw frames are never stored. Incomplete,
malformed, and oversized captures explicitly omit the payload.

Regexes cannot recognize all secrets, personal information, or proprietary
content. Set `SITRAILS_CAPTURE_CONTENT=false` to omit body content entirely.
Metadata is still filtered. Redaction markers are not hashed secret
fingerprints: avoid creating an offline dictionary oracle.
Native session revision fingerprints use only sanitized normalized data.

Starting Sitrails enables automatic discovery of supported local Copilot stores.
Discovery first lists filesystem metadata, then reads sessions saved within five
minutes before startup or changed afterward. Untouched older archives remain
unread, but an eligible session's existing history is included. The startup
message and GUI disclose recording mode and automatic sources. Use
`--no-discovery` to opt out (with another capture source enabled), or
`--copilot-sessions` to narrow collection to one explicit directory.

Polling does not change the source, routing, credentials, or original file
permissions. Use `--metadata-only` for metadata-only collection. Original source
files may still contain secrets; Sitrails neither sanitizes nor takes ownership
of them. Disabling collection does not delete previously imported evidence.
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
configuration. Numeric usage receipts exclude reasoning, cache contents,
credentials, and quota payloads.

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
