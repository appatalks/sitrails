# Security model

The workstation owner and local processes are trusted. Sitrails is not a
multi-user server, network service, or hardened isolation boundary.

- Listener is fixed to `127.0.0.1`; no configurable public bind.
- Host and browser Origin/Fetch-Site checks reject remote and cross-site API use.
  Cross-site top-level GET navigation to the dashboard is allowed; cross-site
  requests to APIs, assets, and embedded frames remain blocked.
  CORS is disabled. UI and API are same-origin. No external scripts or fonts.
  Cross-origin browser applications cannot call this proxy directly; use a
  backend client. This is intentional protection, not configurable permissive CORS.
- Upstream is fixed at startup, with no per-request routing. URLs cannot contain
  credentials, query strings, fragments, traversal, or non-HTTP schemes.
  Plain HTTP is loopback-only. HTTPS certificate validation remains enabled.
  Redirects and HTTPX environment proxy discovery are disabled.
- Settings can save a validated pending startup configuration, including routing,
  local paths, ports, source permissions, and limits. Changes take effect only
  after a confirmed restart. Explicit CLI/environment privacy disable options
  remain enforced. Configuration is private, atomically replaced, bounded to
  16 KiB, and cannot use a symlinked configuration file. Restart rejects active
  proxy calls, unavailable new ports, and nonempty new data directories. It does
  not move evidence or configure clients, exporters, public binding, or CORS.
- Only required authentication/content/trace headers are forwarded; cookies
  and arbitrary client headers are not. Response cookies and hop-by-hop headers
  are not forwarded. Headers are never persisted.
- Request bytes, response capture bytes, concurrency, SQL pages, and timeouts
  are bounded. Requests exceeding limits fail explicitly. Response forwarding
  uses backpressure and is not capped merely to bound capture.
- Data directory is 0700, database/objects 0600. Symlinked storage files are
  rejected. Digest-only object references prevent path traversal, and digest
  checks expose corruption.
- SQLite foreign keys, WAL, busy timeout, migration transactions, and a process
  lock protect local consistency. Do not run another writer against the files.
- Payloads are text-rendered; CSP disallows inline scripts and external assets.
  Recorded commands/code are never executed.
- Passive collection discovers supported standard local stores, or reads one
  explicitly chosen directory, never source databases or referenced attachments.
  Untouched archives are excluded in automatic mode. Discovery roots and session
  files must be non-symlinked; session files must be regular.
  Source schemas and sizes are bounded. JSONL operations mutate only an in-memory
  document, never the source filesystem. Error messages exclude recorded content.

S3 credentials entered through Settings are stored only in an approved native
system keyring, never in startup JSON, evidence, or browser storage. Keyring
selection is explicit and fails closed if the backend is missing, locked, or
not native. The credential API is same-origin, loopback-only, bounded to 16 KiB,
returns only availability/presence flags, uses no-store responses, and excludes
submitted values and backend exceptions from validation errors. Credential changes
require restarting the S3 client; removal is not AWS key revocation. Keyring
protection does not protect against a compromised browser, unlocked desktop, or
trusted local process. Python/browser memory is not guaranteed to be zeroized.

No API authentication is claimed against another local process. Evidence encryption
at rest is not provided: use workstation full-disk encryption. Redaction is
best-effort, so use metadata-only mode for sensitive workloads. Secrets may
exist transiently in memory because they must be forwarded.

Report vulnerabilities privately to repository maintainers through GitHub
security advisories where available. Do not attach real credentials or traces
to public issues.

## Threat alerts

Sitrails provides a local, rules-based threat detection foundation over recorded,
sanitized evidence. It is not antivirus, a model-weight scanner, a sandbox, or
an execution firewall. It never executes recorded commands, fetches suspicious
destinations, inspects additional project files, or submits evidence to an LLM.

Initial rules flag credential-bearing path references (including `.env`, SSH
keys, AWS credentials, and gcloud application credentials), curl commands with
sensitive-file upload syntax, wget `--post-file` / `--body-file` uploads with an
HTTP destination, and direct downloader-to-shell
pipelines where the shell reads its program from stdin. A bounded saved-file
sequence also correlates an explicit absolute download path with later shell
use of that path in the same Trail and source within ten minutes. It requires
retained evidence and inspects at most 64 preceding tool observations; recovery
of a download payload rechecks at most 64 following observations. Threat-only
retention can discard prerequisites and does not provide general sequence coverage.
Matching paths do not prove unchanged file contents, successful execution, or
causal influence. `.env.example`, `.env.sample`, `.env.template`, and `.env.dist` are
excluded. Legitimate administration and installation can trigger these rules.
Severity describes potential impact; confidence describes a heuristic finding,
not a measured probability or a verdict about intent. Neither a declaration nor
a reported tool completion proves file contents were read or a transfer arrived.

Rules inspect supported argument fields of at most 64 KiB. They are conservative
shell-pattern checks, not a shell interpreter or data-flow engine. Obfuscation,
aliases, nested scripts, encoded commands, alternate networking tools, indirect
file reads, and multi-step exfiltration can evade them. Prompts, assistant prose,
and tool output are not scanned as executable commands. Redaction can remove
signals, and metadata-only capture usually cannot provide arguments.

Recognized secret-format redaction receipts also produce findings for supported
model input/context and model/tool output events. Tool completions can include
echoed inputs; findings do not establish the origin of a secret or disclosure
beyond the recording source. Secret values are not stored in findings. Ordinary
sensitive field names alone and arbitrary unrecognized passwords do not trigger
these rules. Missing receipts and metadata-only capture can prevent detection.
New recognizers include selected AWS temporary access IDs, GitLab, Stripe, and
npm token formats; values are not verified with providers. Immutable historical
objects are not resanitized on upgrade and can still contain previously
unrecognized values. Rescans cannot reconstruct receipts that were never recorded.

An OTLP source may supply tool definitions as sanitized `tool.declared` evidence.
This does not establish complete MCP coverage, server identity, definition-to-call
relationships, a trusted baseline, or protection against definition changes and
prompt injection. No MCP servers or scanned skill packages are launched.

The Alerts view exposes global scan progress, unavailable argument observations,
source evidence, and review state. Counts do not imply every tool invocation was
observed; inspect recording health and source coverage too. An empty alert list
does not establish safety. Suppressions cover one rule within one Trail, including
future matching findings there, and can be undone through the Suppressed filter.
Review state does not change or erase the underlying evidence. Local processes
can alter the database; findings and review state are not a signed security ledger.

### Custom rules

For walkthroughs and worked examples, see
[Alert filters and custom rules](ALERT_RULES.md).

The Alerts rule library supports creating, editing, enabling, deleting, importing,
and exporting custom rules. Built-ins are read-only. Imports require explicit
confirmation and are validated server-side, capped at 128 KiB, and applied
atomically. Recognized secrets are rejected in rule definitions and regular
expressions, but literal ignore patterns can contain credentials and are saved
locally and included in rule exports as plaintext. Protect those files. Rule
bundles are declarative JSON, not executable code.

All conditions must match. Each condition performs case-insensitive literal
substring matching on a supported `command`, `path`, or `tool` field; values
combine using `contains_any` or `contains_all`. A custom rule can match a quoted
example in command arguments, and a matching rule is not an execution verdict.
Definitions survive restarts and evidence purge. Changes queue historical
evidence for bounded rescanning; old findings and decisions are retained, so
multiple revisions of a rule can have findings for the same event. Disabling
or deleting a rule stops future evaluation but does not resolve old alerts.

Example import bundle (export uses the same format):

```json
{
  "schema_version": 1,
  "rules": [
    {
      "id": "custom-network-download",
      "name": "Review network downloads",
      "description": "A recorded command references a downloader.",
      "category": "execution",
      "severity": "medium",
      "enabled": true,
      "conditions": [
        {
          "field": "command",
          "operator": "contains_any",
          "values": ["curl", "wget"]
        }
      ]
    }
  ]
}
```
