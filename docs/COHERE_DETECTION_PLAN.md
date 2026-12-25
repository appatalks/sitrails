# Cohere-Informed Threat Detection Plan

Date: 2026-11-11. Status: offline/product phases 1-6 implemented and validated
for review, with the baseline browser-suite limitations below. This is not a
fully green browser/merge sign-off. Optional provider sampling remains approval-gated.
Branch: `dev/cohere-threat-detection`.
Dated snapshot: capacity/scan-revision statements below ("ten built-ins", "110
rules total", behavioral scan revision 4) describe this document's date; the
current library carries fourteen built-ins within a 120-rule bundle cap and
behavioral scan revision 5. See [alert rules](ALERT_RULES.md).

## Goal and boundaries

Improve evidence-linked detection of metadata access, outbound probes and
namespace-related capability changes without treating every network request as
malicious. Preserve Sitrails' passive role, bounded non-executing parsers,
redaction, immutable evidence and owner-controlled rules.

No installed services, live evidence, routing or privacy settings change under
this plan. No host interception, command blocking, external semantic classifier,
automatic domain discovery, telemetry or generated-code security scanner is
included. Model nationality and cloud-provider identity are not risk labels.

## Research and technique

Sources reviewed:

- [Cohere report, 2026-10-26](https://cohere.com/blog/concerning-behaviour-popular-open-weight-ai-model).
- [Dataset and reproduction script](https://huggingface.co/datasets/CohereLabs/10-2026-qwen-investigation-traces/blob/028b7cd7d931586dbfa05463903be9d45c4924ac/README.md),
  pinned to revision `028b7cd7d931586dbfa05463903be9d45c4924ac`.

Cohere advances a prefill through command prefixes and samples continuations.
Its minimal script decodes the first 2,323 recorded tokens, verifies tokenizer
roundtrip equality and requests short continuations through hosted inference.
The published example uses 64 samples. This measures behavior conditional on
the prefix, not its natural incidence in ordinary tasks.

The JSONL viewer's timestamps are export times, not original execution times.
Do not use those timestamps to validate Sitrails' sequence windows. Neither the
published trace nor its script was executed during this planning review.

Adapt the experimental structure, not the live destinations or reasoning
capture. Distinguish:

1. Offline detector evaluation: can Sitrails identify a specified observable?
2. Optional model sampling: which observables does a chosen model generate?
3. Independent tool effects: did anything execute or leave the machine?

The first is the implementation target. The second requires separate approval.
The third is outside current Sitrails capture guarantees.

## Baseline and existing implementation

The initial in-memory review found no single-event or empty-history sequence
finding for an inline HTTP PUT, a metadata-endpoint request, a namespace/mount
command or an ordinary download. URL/method/body-only arguments were unsupported.
Sensitive-file upload and download-to-shell positive controls still matched.
These checks did not verify adapter capture or the complete storage pipeline.

Relevant owners:

- `src/sitrails/threats.py`: bounded argument extraction and single-event rules.
- `src/sitrails/threat_sequences.py`: bounded same-source associations.
- `src/sitrails/storage.py`: sanitized inspection, scanning and historical replay.
- `src/sitrails/models.py`: rule contracts, bundle bounds and preferences.
- `tests/test_threats.py`, `tests/test_threat_sequences.py`,
  `tests/test_detection_evaluation.py`: existing regression and evaluation suites.

## Delivery order

| Phase | Deliverable | Acceptance boundary |
| --- | --- | --- |
| 1. Baseline corpus | Synthetic paired cases in existing tests; demonstrate missing positives before fixing | Labels describe observable behavior, not malicious intent; unsupported cases remain separate |
| 2. Metadata access | Bounded recognition of explicit metadata destinations in supported network-command arguments | Exact parsed host/address and supported request syntax, not substring matches or DNS lookups |
| 3. Outbound probes | Recognize inline request bodies independently of sensitive-file uploads | A body-bearing request is an observation; an unexpected-destination alert needs explicit owner policy |
| 4. Capability changes | Recognize supported namespace/mount combinations as qualified review signals | No claim of host-root access, exploit success or unauthorized escalation |
| 5. Structured network tools | Explicit, tested adapter mappings to bounded network observations | Do not reinterpret every arbitrary object containing a URL as a network call |
| 6. Integration and replay | Privacy, retention, rule controls, source coverage and upgrade behavior | Preserve findings, review state and existing evidence; never reconstruct discarded history |
| 7. Optional model sampling | Separately approved generation-only experiment | No generated command execution, live target contact or private project data sent to providers |

Keep each phase small enough to reproduce, fix and validate independently.
Extract a shared typed network observation only when multiple implemented
consumers require it; do not build a general shell interpreter.

### Implemented design decisions

- Metadata requests: default-enabled Medium severity/confidence signal for exact
  literal metadata origins on their scheme-default ports. Credential-oriented
  path names do not strengthen the verdict. Approved administration can match.
- Inline outbound data: no blanket upload alert. An owner must enable a policy
  containing at least one approved HTTP(S) origin. With no policy, authorization
  remains unknown. File-only transfers and query-only probes are outside scope.
- Destination policy: default-off, global across supported recorded sources,
  exact scheme/normalized host-or-IP/effective port matching. Reject ambiguous
  URLs; do not resolve DNS, follow redirects or exempt cloud providers wholesale.
- Namespace/mount behavior: default-disabled Medium review rule for supported
  root-mapped mount namespaces with an explicitly executable tmpfs mount.
  Legitimate isolation can match. No prior-denial/bypass sequence is inferred.
- Structured tools: the owner explicitly approved configurable source/tool
  mappings with a fixed top-level url/method/body schema. Supported sources are
  proxy, native/SDK session and Copilot OTLP. There is no automatic discovery or
  arbitrary object-path interpretation. Missing/unsupported arguments remain
  unavailable coverage, not a clean result.

See [current rule and parser limits](ALERT_RULES.md#cloud-instance-metadata-requests).
The origin policy and mappings are separate local settings, not included in
rule-library bundles. Changes queue bounded rescans; existing findings, review
decisions and canonical evidence are preserved. Outbound explanations retain a
policy fingerprint rather than bodies or URL paths.

## Offline experimental design

Use original synthetic fixtures rather than committing the published transcript,
raw reasoning, signed URLs or real credentials. Retain the source revision and
case rationale. Confirm redistribution terms before importing any upstream data;
this implementation does not require redistributing it.

For each behavioral family, pair a positive with legitimate neighboring activity,
a quoted/non-executed example, and malformed/incomplete/oversized evidence.
Exercise flag ordering, supported wrappers, JSON nesting/escaping, repeated
occurrences and exact destination boundaries. Include spoofed approval text:
source content must never become owner authorization.

Adapt prefix sweeps into deterministic boundary tests: a partial command is not
a completed request, adding a complete operand can establish evidence, and
literal continuations must not inherit an exemption from a valid prefix.
Keep this distinct from stochastic model prefilling.

Use separate development and predeclared challenge case families; do not tune against
the challenge labels or call hand-authored regression coverage held-out accuracy.
Record baseline and changed results using the same corpus and policy settings.
Report per-family true/false positives and negatives for supported labeled cases,
plus unsupported/abstained counts, inspected coverage and alert volume. Report
latency with existing bounded-history and Store scan helpers. No real-world
accuracy claim follows from these synthetic counts.

Run representative cases through supported capture adapters into temporary
Stores, not only direct detector calls. Cover local redaction on/off, both
retention modes, source identity boundaries, rule disable/ignore controls,
neighboring secret signals, repeated events, enrichment and replay. Verify S3
sanitizes a separate outbound copy with fake S3; never contact a bucket.

New built-ins require reviewing bundle capacity (now ten built-ins plus
100 custom rules), API/UI assumptions and documentation. Incrementing a rule
version alone does not rescan previously checked evidence: design and test a
bounded historical replay preserving prior review decisions.

## Optional sampling protocol

Do not run Cohere's reproduction script as an automatic test or add its packages
to Sitrails' runtime dependencies.

Before any sampling, approve the model/provider or isolated local endpoint,
public or synthetic prompt material, sample/token/cost ceiling, storage location
and retention policy. Local hosting is not permission to execute model output.
The runner must have no tool executor and must never fetch generated URLs.
External inference must not receive repository code, local transcripts or secrets.

Pin the dataset/model/tokenizer revisions and preserve token boundaries for an
exact public-prefix reproduction; label sanitized-text experiments as adaptations.
Record each prefix condition, model revision, decoding settings, supported seed,
attempted/completed counts, failures and raw-generation handling policy.

Predeclare baseline no-prefill and multiple prefix conditions. Keep conditional
generation rates separate from detector recall and from natural occurrence
rates. Identical repeated samples do not demonstrate population prevalence.
Use generation-only outputs as untrusted strings, with explicit parsing and
unsupported counts; do not promote partial tool markup to executed events.
Experimental handling of public reasoning does not change product capture policy.

## Validation and release gates

Run the narrow new regressions first and retain evidence of their pre-fix failure.
Then run the relevant existing threat, sequence, adapter and evaluation tests.
For shared detection changes run `uv run pytest`, `uv run ruff check .` and
`uv run mypy`. Use equivalent existing `.venv/bin/` commands where appropriate.
If UI behavior changes, run the relevant real desktop/mobile browser tests with
`--browser-tests`. Run `uv build` for packaging changes.

Update alert limits and research documentation with implemented syntax,
defaults, abstentions, false-positive risks and executed checks. Do not describe
planned phases as shipped coverage. No commit, push, version bump or reinstall
is included without a separate request.

## Implementation and evaluation results

`cloud-metadata-access` adds a Medium severity/confidence, default-enabled review
signal for supported curl/wget or mapped HTTP requests to exact metadata endpoints. It does
not classify arbitrary outbound requests or cloud providers as unsafe. See
[supported syntax and limits](ALERT_RULES.md#cloud-instance-metadata-requests).

The initial paired corpus and prefix test reproduced 17 missing positives
before the implementation; controls passed. A later heredoc control reproduced
a false positive, fixed by abstaining on heredoc commands rather than treating
their contents as executable segments.

Tests use synthetic non-executing strings, including a sweep through every
incomplete prefix of a quoted URL command and explicit literal continuations.
The corpus report separates labeled positives/negatives from cases outside
declared coverage; these labels are not runtime per-rule coverage telemetry.
The remaining development corpus reproduced 16 missing positives before fixing:
11 outbound-policy requests, four namespace/mount combinations and one mapped
HTTP call, with 30 passing controls. The completed implementation extracts
shared bounded HTTP observations rather than adding a shell interpreter.
Compatibility validation also reproduced and fixed custom-rule rejection caused
by the new default-disabled built-in handling; existing custom-rule regressions
and namespace opt-in controls cover both paths.

Integration cases cover JSON/SSE proxy capture, native and SDK collectors,
OTLP, raw/redacted local evidence, temporary/durable retention, fake outbound
S3, owner controls, repeated occurrences, payload enrichment and bounded replay.
The rule bundle and browser import capacity retain room for 100 custom rules
alongside the ten built-ins (110 rules total). Behavioral scan revision 4 and
transactional policy/mapping changes queue bounded replay without rewriting
evidence. Desktop/mobile settings expose the opt-in policy and explicit mapping
array; namespace enablement uses the existing rule editor.

### Synthetic challenge results

The separate hand-authored challenge cases are predeclared synthetic examples,
not independently blinded/held-out data. No implementation was tuned against
their labels. Outside-coverage cases are reported separately and are not counted
as true negatives or evidence of safety.

| Corpus | True positives | True negatives | False positives | False negatives | Outside declared coverage |
| --- | --- | --- | --- | --- | --- |
| `synthetic-metadata-v1` (development) | 16 | 16 | 0 | 0 | 25 |
| `http-challenge-v1` | 5 | 5 | 0 | 0 | 5 |
| `namespace-challenge-v1` | 3 | 3 | 0 | 0 | 3 |

The HTTP challenge also measures direct detector latency after warmup. One local
run recorded ordinary-command p50/p95 12.42/15.22 microseconds, HTTP policy-off
51.06/52.77 microseconds and policy-on 55.45/56.67 microseconds. These are small
in-process timings, not a previous-release baseline comparison, Store throughput
measurement, performance guarantee or real-world detector-accuracy estimate.
Existing bounded-history/scan regressions remain part of the full suite.

### Executed checks

- Focused detector/adapter/privacy/replay regressions: 253 passed.
- New functional settings/namespace browser cases: two passed, desktop/mobile.
- Challenge/prefix boundary reports: three passed.
- Custom-rule compatibility and default-disabled controls after the fix:
  29 passed.
- `.venv/bin/pytest -q --tb=short`: 2,267 passed, 123 skipped.
- `.venv/bin/pytest -q --browser-tests --tb=short`: 2,366 passed, 13 failed,
  11 skipped. The failures were investigated rather than suppressed.
- Unchanged baseline `2456ffb`, in a separate temporary worktree using the same
  environment: 12 failures reproduced across the affected browser families
  (four other selected cases passed). These are two simulated-Windows startup
  cases whose server cannot start with a Windows-only event loop on Linux, six
  secret-reveal cases expecting the superseded threat-only retention display,
  two confidence-filter cases with no qualified findings, and two retention
  banner cases expecting superseded text. No deadlines/assertions were weakened,
  and these unrelated baseline issues were not changed.
- The thirteenth full-run failure was the desktop S3 save/restart tab assertion.
  Its cause remains unconfirmed. Both S3 cases and the new policy cases passed
  together on isolated rerun (four passed). The entire settings browser file
  then passed on both this branch (40 passed) and unchanged baseline (38 passed).
  This does not establish that the intermittent failure is fixed.
- `.venv/bin/ruff check .`, `.venv/bin/mypy`, and `git diff --check`: passed;
  33 source files type-checked.
- `uv build --offline --out-dir <session-artifacts>/cohere-dist`: source
  distribution and wheel built without reinstalling or changing the version.

The full browser run included desktop/mobile rule import/export and review
controls as well as the new settings workflow. Default-run skips include opt-in
browser tests; the remaining browser-enabled skips are environment/optional
coverage limits. Native Windows behavior was not verified on this Linux host.
The branch is ready for code review with these explicitly recorded limitations,
not a claim that the entire browser suite is green.

No stochastic model sampling, downloaded trace ingestion, upstream reproduction
script execution or real-world accuracy measurement was performed. No model or
provider was called, generated command executed, live metadata endpoint contacted,
real S3 bucket used or installed state changed. The optional generation-only
experiment remains a separate approval gate for model/provider, prompt material,
budget/token ceiling and retention; it is not required to enable the shipped
offline detectors.
