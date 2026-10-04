# ADR 001: Local service, evidence envelope, and bounded capture

Status: accepted. Date: 2026-10-04.

## Decision

Use Python 3.11+, FastAPI/HTTPX, stdlib SQLite, and a dependency-free static
browser UI. Choose this over Rust/Tauri or a Node/native-SQLite stack to minimize
packaging/toolchain complexity and ship a usable cross-platform web-local
vertical slice. A desktop shell can later wrap the same local API.

Keep Trails independent of chats and W3C traces. Store typed Events and
first-class Relationships, with explicit evidence categories. Avoid speculative
memory/source/actor tables until integrations need indexed entity lifecycles.
Preserve longitudinal lineage with cross-Trail event edges.

Use explicit UUID context, not probabilistic time-window grouping. One request
per Trail is the honest default in a proxy that cannot see an agent's session.
Returned IDs permit applications to group activity without adopting an SDK.

Normalize complete bounded SSE captures before redaction; omit the entire
content if oversized or incomplete. Never persist raw frames. This trades
partial oversized evidence for stronger secret handling at fragment boundaries.
Redaction follows provider normalization for streams because secrets may be
split across transport chunks; persistence still never precedes redaction.

Capture model traffic first. Defer MCP, Tauri, retention, imports, and replay.
Do not ship placeholder controls implying nonexistent collectors.

## Consequences

No frontend build chain. SQLite and content-addressed JSON are sufficient for
local operation. Stdlib SQLite needs brief worker-thread operations to avoid
blocking async transport. Request bodies are bounded; streamed responses remain
backpressured while in-memory capture is bounded. Redaction remains best-effort,
so metadata-only mode and clear disclosure are essential.

CloudEvents and OTel mappings are documented, not implemented exporters. OTel
GenAI is still Development; adopting it as the canonical envelope would make
longitudinal provenance hostage to span-centric and evolving conventions.
