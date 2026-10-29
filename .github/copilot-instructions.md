# Sitrails Development Instructions

## Project Context

Sitrails is a local-first AI audit recorder with heuristic threat detection, not a
command blocker or proof of execution, credential validity, or malicious intent.
It uses Python/FastAPI, SQLite, and backend-served vanilla JavaScript assets.

Read the relevant documentation instead of duplicating it:
- [Development and test commands](../docs/DEVELOPMENT.md)
- [Architecture](../docs/ARCHITECTURE.md)
- [Alert rules and detection limits](../docs/ALERT_RULES.md)
- [Privacy and retention](../docs/PRIVACY.md)

## Keep Changes Lean

- Prefer a focused engine fix and an existing test file over new product features.
- Do not add diagnostic dashboards, background analysis, dependencies, telemetry,
  automatic ignore generation, or broad refactors just to investigate alert noise.
  Propose and obtain agreement before adding that scope.
- Treat repeated ignore requests as evidence to investigate a detector class;
  reserve ignore entries for narrow, intentional user-specific exceptions.
- Follow existing APIs, bounded parsers, test helpers, and UI conventions. Update
  nearby documentation when behavior or privacy guarantees change.

## Detection Improvement Loop

1. Establish the exact finding, source, event kind, and capture-time evidence.
   Distinguish new occurrences from historical open alerts and repeated content
   in later model requests. Read installed evidence only when authorized; prefer
   aggregate counts and masked excerpts, never broad raw transcript dumps.
2. Reduce the suspected issue to a harmless synthetic regression in existing
   tests, normally `tests/test_core.py` or `tests/test_threats.py`. Never commit
   real credentials, signed URLs, transcripts, local databases, or evidence exports.
   Tests must remain harmless if a validation guard fails.
3. Demonstrate the failure before fixing it. Pair each benign case with a
   neighboring or embedded credential that must still alert, plus a malformed,
   incomplete, or boundary case that must remain conservative.
4. Fix the owning parser/classifier, not the alert display or a stock ignore list.
   Reducing masking and qualifying an alert are separate decisions. Never exempt
   whole test files, documentation, conversations, providers, or short values.
   Synthetic credential-shaped examples can legitimately match.
5. Rerun the focused test immediately. For shared detection changes, cover relevant
   input/output sources, both retention modes, scopes, repeated occurrences,
   nested/escaped values, and exact versus partial ignore coverage as applicable.
6. Report the reproduced cause, behavioral change, executed checks, and remaining
   coverage limits. Never claim missing or redacted history proves a false positive.

Keep parsers bounded and non-executing. Valid expression prefixes must not exempt
literal continuations. Value ignores must cover the complete captured value;
neighboring signals and uncovered repetitions must remain detectable. Grouping
repeated findings, if requested, must preserve evidence, counts, sources, and
review state; matching receipt counts alone do not prove duplicate credentials.

## Privacy and Installed State

- Local redaction defaults on. An explicit local opt-out must not disable threat
  inspection, source/body limits, or reasoning exclusions. S3 always sanitizes a
  separate outbound copy, including historical raw records; test this with fake S3.
- Never rewrite historical evidence or review decisions to make findings disappear.
  A new ignore cannot reconstruct coverage that was not recorded at capture time.
- The installed app may differ from this checkout. Keep tests and previews in
  temporary stores on separate ports, without real forwarding or automatic discovery.
  Do not alter live rules, privacy settings, evidence, services, or installed code
  unless requested. Avoid printing fixtures that create unnecessary capture noise.
- Commit, push, bump versions, or reinstall only when requested. After reinstalling,
  verify the installed code, runtime health, and preserved rules/settings/data.

## Validation

Use the repository environment and documented commands: `uv run pytest`,
`uv run ruff check .`, `uv run mypy`, and `uv build` when packaging changes.
Equivalent `.venv/bin/` commands are appropriate for the existing environment.
Run the narrow check first, then the full suite for shared behavior. UI changes
need relevant real browser tests with `--browser-tests`, including desktop/mobile
states. Use existing temporary-server helpers; never the user's live data store.

Syntax checks, a clean diff, or skipped browser tests do not establish behavior.
For timing failures, compare the unchanged baseline and verify fixture readiness
before changing deadlines. Do not weaken assertions merely to obtain a pass.