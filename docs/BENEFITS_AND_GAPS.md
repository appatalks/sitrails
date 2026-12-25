# Benefits and Coverage Gaps

[Documentation](README.md) | [VS Code setup](VSCODE_SETUP.md)

Sitrails provides a local, searchable record of supported AI activity, with
evidence-linked alerts and usage visibility. It helps you inspect what agents
were given and what they reported doing. It does not observe every AI app,
independently verify tool execution, or block threats.

## Who It Helps

- **Individual developers:** inspect recorded conversations, reported tool
  activity, and available usage without a hosted audit service.
- **Small teams evaluating AI workflows:** pilot collection on representative
  workstations and establish which sources actually produce useful evidence.
- **Security and compliance evaluators:** investigate supported evidence and
  export findings, without treating the recorder as comprehensive audit
  coverage, a signed ledger, or an enforcement control.

## Benefits

| Benefit | What you can do | Qualification |
| --- | --- | --- |
| Searchable audit trails | Follow messages, model activity, and reported tools in Trails | Evidence depends on the source and selected capture policy |
| Evidence-linked alerts | Inspect recognized secret, sensitive-path, upload, and execution patterns | Findings are investigation signals, not proof of intent or execution |
| Usage visibility | Compare reported tokens, models, and available cost estimates | Missing counters stay missing; estimates are not provider invoices |
| Local control | Keep evidence on your workstation and choose retention and payload policies | Optional S3 forwarding and exports create additional copies |
| Inspectable relationships | Follow explicit request, tool, and memory-origin links | Relationships do not establish unobserved causality |

## Current Capture Surfaces

| Surface | How it is enabled | What it provides | Main boundary |
| --- | --- | --- | --- |
| Saved Copilot sessions | Default local discovery, unless restricted | Supported native and SDK messages and reported tool activity | Only persisted evidence; not the complete effective model input |
| Saved Pi sessions | Default local discovery, unless restricted | Supported saved messages, context, usage, and reported tool activity | Saved snapshots are not token-by-token or independent execution observation |
| Claude Code sessions | Default local discovery, unless restricted | Saved transcripts, reported tool calls/results, and reported usage | The CLI's own account of its session; not independent observation |
| Codex sessions | Default local discovery, unless restricted | Saved rollout transcripts, reported tools, and cumulative reported usage | Cumulative counters are reported snapshots, not per-call measurements |
| Gemini CLI sessions | Default local discovery, unless restricted | Saved chat logs and chat-recording messages, reported tools and usage | Chat-recording shape verified against installed source and fixtures |
| MCP server inventory | Default configuration scan, unless restricted | Configured server identities, transport, and command/URL host | Configuration-reported only; no execution or definition-to-call linking |
| Pi live extension | One-time extension installation and Pi reload | Live text, reported tool activity, and opt-in provider-reported thinking | Bounded, best-effort delivery; not independent execution observation |
| Copilot Chat OTLP | Receiver on by default; configure the editor exporter separately | Exported traces, usage, and optionally content | Extension-host and native Agent Host exporters are separate |
| VS Code numeric usage | Explicit Settings opt-in | Allowlisted turn/model token totals and reported credits | Metadata only; not a transcript or per-call invoice |
| EVA | Default ordinary-store discovery, unless disabled | Ordinary conversations, memory snapshots, explicit origin links | No protected vault or proof of retrieval influence |
| LM Studio | Running server and available `lms` diagnostics | Formatted model inputs and completed outputs | No prediction IDs or guaranteed request pairing |
| OpenAI-compatible proxy | Explicit upstream and client routing | Routed chat completions, legacy completions, and embeddings | Requests that bypass the proxy are not observed |
| Other local endpoints | Limited model-list probing | Detected endpoints and coverage disclosures | Detection is not traffic capture or an exhaustive inventory |

Automatic Copilot discovery selects files saved within five minutes before
startup or changed later. An eligible session can include its saved history;
untouched older archives are not automatically imported. See the
[adapter contracts](ADAPTERS.md) for schemas, limits, and source-specific details.

## Important Gaps

- **Other apps and browser chats:** there are no dedicated built-in collectors
  for Claude Desktop, Cursor, or browser-based assistants. Claude Code, Codex,
  and Gemini CLI session stores are covered by the CLI collectors above.
  A particular client may work through explicitly configured compatible routing
  or telemetry; verify it rather than assuming coverage.
- **Remote execution:** local discovery does not inventory SSH hosts,
  containers, Codespaces, CI runners, or cloud/background workers. A local parent
  session does not establish visibility into its delegated work.
- **Tool effects and MCP:** reported tool calls/results are not independent
  filesystem, shell, or network observations. The MCP inventory is
  configuration-reported only: transport capture, trusted server attestation,
  definition-drift detection, and definition-to-call linking are not
  implemented.
- **Other protocols:** the proxy does not implement the Responses API, native
  Anthropic/Gemini APIs, or realtime/WebSocket model sessions.
- **Generic telemetry:** the OTLP adapter is Copilot-oriented, not a promise of
  compatibility with every GenAI exporter. Trace content is read from supported
  attributes; span-event content is not normalized. OTLP logs are not a supported
  ingestion surface.
- **Full context and multimodal meaning:** saved messages do not guarantee
  complete system context, attachments, retrieval inputs, or memory selection.
  Retaining a reference or encoded object is not image, audio, or video analysis.
- **Detection:** rules recognize bounded patterns, not arbitrary intent or
  data flow. Alternate transfer clients, encoded commands, and indirect
  sequences can evade them. Exact metadata requests, opt-in inline-body
  origin-policy mismatches, explicitly mapped HTTP tools and an opt-in
  namespace/tmpfs signal do not establish execution or actual authorization.
  File-only uploads, redirects and unsupported request syntax are outside the
  inline-body policy rule. See [alert-rule limits](ALERT_RULES.md).
- **Delivery and retention:** source write delays, exporter flushes, rejected
  batches, unsupported records, and capture caps can leave gaps. Metadata-only
  capture omits content inspection; disabling audit retention makes new usage and
  Trails temporary. Eviction, restart, and retention expiry remove evidence.

System interception is [investigated, not implemented](SYSTEM_CAPTURE.md).
Sitrails does not automatically change trust stores, attach to processes, or
intercept all workstation traffic. Hidden internal model reasoning is not an
observable capture target.

## Evaluate Before Recommending

1. List the actual apps, models, execution locations, and agent pipelines in use.
2. Choose an approved privacy policy. Evidence can remain sensitive after redaction.
3. Perform a nonsensitive test in each expected source, including the selected
   agent model, and verify its evidence rather than only its configuration.
4. Distinguish content capture, numeric usage, reported tool activity, and
   independently verified effects. Do not label one as another.
5. Check source health, omissions, and retention. A healthy recorder or an empty
   alert list is not proof that all AI activity is covered or safe.

Start with [VS Code setup and verification](VSCODE_SETUP.md), then use the
[technical reference](TECHNICAL_GUIDE.md) for other sources and configuration.