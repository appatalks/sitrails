# ADR 002: Passive Copilot capture is opt-in and source-reported

Status: accepted; source-selection default superseded by [ADR 003](003-automatic-discovery.md).
The polling cadence is superseded by the current [architecture](../ARCHITECTURE.md).
Date: 2026-10-04.

## Context

An explicit proxy is protocol-transparent but not seamless: users change client
routing and depend on the recorder for model availability. Reading existing
evidence removes that dependency, at the cost of missing data and save latency.
Native VS Code and the Copilot SDK have different persisted formats.

## Decision

Support read-only collection of one explicitly selected native `chatSessions`
directory or SDK session directory. Discovery lists candidates without reading
conversation content. `--passive-only` disables model proxy routes; no upstream
server is needed. Poll saved files every two seconds with bounded reads.

Normalize native version-2/3 documents and their mutation logs, plus version-1
SDK event logs. Fail visibly on unsupported schemas and malformed complete
records; defer unfinished trailing records. Count unsupported content types.
Do not mine opaque VS Code session SQLite files or enable debug settings.

Use session/directory-scoped stable Trail IDs and deterministic event/edge IDs.
Preserve native content revisions as sanitized immutable evidence; do not
fingerprint raw credentials. SDK original event IDs remain immutable.
Use transactional, deduplicated imports through the existing storage gateway.

All adapter facts and links are **reported**, including tool execution reports.
Use source timestamps, mark coarse native tool timestamp precision, and never
invent complete model inputs, causal intent, token counts, or independent file
evidence. Do not merge passive Trails into proxy Trails without explicit evidence.

## Consequences

Users continue using Copilot unchanged. Sitrails is outside its request path.
Existing scoped history is imported once and deduplicated after restarts.
Collection follows the source's save behavior and schema changes; not every
VS Code extension or contributed session necessarily exposes supported evidence.
Metadata-only mode avoids copying real conversation/tool bodies.
There is still explicit consent/setup; this is not hidden zero-configuration
surveillance. More transports and providers can reuse the same store and UI.
