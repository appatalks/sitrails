# Event model (schema version 1)

An Event is immutable evidence, not a synthesized explanation. Fields:

| Field | Meaning |
|---|---|
| `schema_version` | Envelope schema, currently 1 |
| `event_id`, `trail_id` | UUID identities |
| `timestamp` | UTC event time; imported times are explicitly session-reported |
| `source` | Adapter type, name, instance |
| `actor` | Actor type and display identity |
| `kind` | Namespaced kind, e.g. `model.request` |
| `subject` | Human-readable summary |
| `evidence` | observed / reported / correlated / inferred / interpreted, confidence, rationale |
| `trace_id`, `span_id`, `parent_span_id` | Optional W3C-compatible identifiers |
| `attributes` | JSON metadata, no provider-specific core columns |
| `payload_ref` | Optional SHA-256 of sanitized JSON |
| `redactions` | Category counts, no original values or sensitive field paths |
| `duration_ms`, `status` | Measured duration and ok / error / cancelled / active |

Payload omission is represented in attributes (`capture`: `metadata_only`,
`oversized`, `invalid_json`, or `incomplete`). A missing/corrupt object is
reported as unavailable, not as an empty successful payload.

Relationships have UUID identity, source/target event UUIDs, kind, and evidence.
Kinds include `caused_by`, `derived_from`, `retrieved_from`, `created_by`,
`modified_by`, `observed_by`, `influenced_by`, `parent_of`, `branch_of`,
`references`, `followed_by`. Source/target may cross Trails. Referential
integrity is enforced. Relationships require a rationale for inferred,
correlated, or interpreted evidence. Tool declarations are not executions.

Passive Copilot evidence has source type `copilot_session`, evidence `reported`,
and `timestamp_source: session_log`. Kinds include `user.message`,
`assistant.message`, `tool.reported` (native), `tool.started` / `tool.completed`
(SDK), and `capture.coverage`. A reported completion is not independent proof
of execution. Trail projections expose `capture_mode` and `source_types`.
Imported source time and the collector's `last_scan` time are separate concepts.

Future memory/file/artifact adapters use events and edges first, introducing
indexed entity projections only when real workflows require them. This avoids
empty speculative tables while preserving longitudinal lineage.

## Portable export

`GET /api/trails/{uuid}/export` returns `format: "sitrails.trail"`,
`schema_version: 1`, Trail summary, events, relationships, and a digest-keyed
payload map. Unavailable objects are explicitly listed. Crossing relationships
include external event IDs; export does not silently claim the external
evidence is included. JSON is stable in shape, not guaranteed byte-identical
across versions. No import/replay compatibility claim is made yet.

## Standards mapping

Verified against upstream documentation on 2026-10-04:

- [W3C Trace Context](https://www.w3.org/TR/trace-context/): accept valid
  version-00 nonzero IDs, forward unchanged, record IDs. No injected tracing
  headers are required; a Trail is not limited to one trace.
- [CloudEvents 1.0](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md):
  event UUID -> `id`, source identity -> `source`, kind -> `type`, timestamp ->
  `time`, subject -> `subject`, sanitized envelope/payload -> `data`.
  A future exporter can supply `specversion: "1.0"`; v0.1 exports are NOT
  advertised as CloudEvents.
- [OTel GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-spans.md)
  are **Development**, and moved to a separate repository. Request and response
  form a future CLIENT span. `model` -> `gen_ai.request.model`, reported
  response model -> `gen_ai.response.model`, operation -> `gen_ai.operation.name`,
  usage prompt/completion tokens -> `gen_ai.usage.input_tokens` /
  `gen_ai.usage.output_tokens`, first chunk milliseconds / 1000 ->
  `gen_ai.response.time_to_first_chunk`, HTTP status -> `http.response.status_code`.
  Provider name is not guessed from a model string. Cross-Trail relationships
  map to span links where possible, not necessarily parent spans.

Content recording must remain opt-in to any future OTel exporter. Current
Sitrails operation requires no OTel SDK or collector.
