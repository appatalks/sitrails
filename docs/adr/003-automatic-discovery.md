# ADR 003: Automatic supported-store discovery is the default

Status: accepted. Date: 2026-10-04.
The polling cadence is superseded by the current [architecture](../ARCHITECTURE.md).

## Context

Requiring users to find and select log directories fails the intended experience.
The user explicitly identified automatic discovery, without path selection,
as the missing behavior. Passive collection should work when Sitrails starts,
while avoiding unannounced backfill of every archived conversation.

## Decision

`sitrails start` defaults to passive operation and automatic discovery of the
known native VS Code/Insiders workspace stores and Copilot SDK session-state
store. Recheck roots and session files every two seconds. Pick up files saved
within five minutes before startup or changed afterward, including newly
created workspaces/sessions. First capture includes the eligible session's
existing saved history. Untouched archives are not read.

Expose discovery roots, found directory count, watched sources, errors, content
mode, and searching/watching states in the UI. Source discovery uses filesystem
metadata only; normalization and redaction still precede all persistence.
Discovery is bounded and does not scan arbitrary filesystem roots or processes.

Retain explicit directory selection for nonstandard installations, limited
scope, and deliberate history backfill. Add an opt-out for automatic discovery.
The model proxy is disabled by default; configuring an upstream enables it.
This intentional default change supersedes ADR 002's manual-selection requirement,
not its evidence, redaction, or read-only semantics.

## Consequences

No session-path knowledge, client rerouting, API keys, or model server is needed
for default use. Recently saved evidence is a heuristic for activity, not an OS
execution observation. Unsupported clients and unsaved actions remain invisible.
Automatic discovery is disclosed, not hidden surveillance. Full body recording
remains best-effort redacted; metadata-only mode is available for sensitive work.
