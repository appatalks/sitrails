# Security model

The workstation owner and local processes are trusted. Sitrails is not a
multi-user server, network service, or hardened isolation boundary.

- Listener is fixed to `127.0.0.1`; no configurable public bind.
- Host and browser Origin/Fetch-Site checks reject remote and cross-site use.
  CORS is disabled. UI and API are same-origin. No external scripts or fonts.
  Cross-origin browser applications cannot call this proxy directly; use a
  backend client. This is intentional protection, not configurable permissive CORS.
- Upstream is fixed at startup, with no per-request routing. URLs cannot contain
  credentials, query strings, fragments, traversal, or non-HTTP schemes.
  Plain HTTP is loopback-only. HTTPS certificate validation remains enabled.
  Redirects and HTTPX environment proxy discovery are disabled.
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

No API authentication is claimed against another local process. No encryption
at rest is provided: use workstation full-disk encryption. Redaction is
best-effort, so use metadata-only mode for sensitive workloads. Secrets may
exist transiently in memory because they must be forwarded.

Report vulnerabilities privately to repository maintainers through GitHub
security advisories where available. Do not attach real credentials or traces
to public issues.
