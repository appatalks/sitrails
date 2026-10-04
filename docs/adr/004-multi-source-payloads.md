# ADR 004: Payload recovery, EVA lineage, and LM Studio diagnostics

Status: accepted. Date: 2026-10-04.

## Context

Metadata-only smoke tests do not deliver payload inspection. Automatic Copilot
discovery alone also cannot observe every provider or harness. The user requested
payloads, EVA/LM Studio coverage, and investigation of system-level interception.

## Decision

Keep redacted payload capture enabled by default. Recover available SDK payloads
as separate immutable `capture.payload` evidence, linked to original metadata
records. The inspector resolves that evidence; raw original records and exports
remain honest about their initial capture mode. Native richer revisions are
resolved through their explicit source request identity.

Extract provider-neutral bounded payload/identity helpers and Trail import
values. Permit transactional cross-Trail relationships against existing evidence.
Preserve relationships added later even when no event body changes.

Discover EVA's ordinary memory database at its verified default path or existing
environment override. Read in query-only mode, with bounded rows/content and a
SQLite snapshot. Use a persistent read-only connection's `data_version` as well
as file/WAL metadata to detect rapid commits. Do not migrate or modify EVA.
Capture user/assistant conversations, memory snapshots, and explicit
conversation-origin links. Never read protected memory or claim retrieval
influence absent a source receipt.

Subscribe to LM Studio's existing `lms log stream --source model --json` interface
only when the server is available. Always supply the explicit loopback port to
prevent the CLI from auto-starting/installing a daemon. The CLI owns its local
authentication; Sitrails never reads credential files.

Diagnostics expose formatted inputs and completed outputs, but no prediction
IDs or per-token stream. Group by model/UTC day, with no invented request
pairing or latency. Probe known local endpoints and show uncaptured gaps.

## Consequences

Payload capture and provenance are useful beyond one harness. Evidence remains
sanitized before persistence and distinct from interpretation. Provider source
coverage, omissions, protected-data exclusions, and disabled system interception
are visible.

The user's interception request expands the earlier non-goal into an
[explicit investigation](../SYSTEM_CAPTURE.md), not an automatic privileged
deployment. Universal interception is not claimed. A scoped, separately
authorized helper is the next engineering milestone.
