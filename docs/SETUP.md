# Set Up Sitrails for Your AI Tools

[Documentation](README.md) | [Privacy](PRIVACY.md) | [Supported adapters](ADAPTERS.md)

Start here whether you use one AI harness or several: an IDE assistant, CLI
agent, local model app, or another orchestration tool. Setup depends on your
operating system, where each tool runs, and its supported capture interfaces,
not just its model provider. VS Code is one option, not a prerequisite.

## 1. Choose Your Environment

- Identify Windows, macOS, or Linux and any remote, WSL, container, or VM hosts.
  Recorder loopback addresses and source files are local to each environment.
  Do not expose the recorder publicly to connect separate hosts.
- List the harnesses you want to observe, including their versions, profiles,
  and whether you use several together. Select integrations individually;
  installing Sitrails does not establish coverage for every AI program.
- Check [benefits and coverage gaps](BENEFITS_AND_GAPS.md) and the
  [adapter contracts](ADAPTERS.md) before promising an integration.

## 2. Install or Reuse Sitrails

Check the installed version, existing recorder, data directory, and chosen
loopback port first. Reuse an appropriate installation rather than starting
two recorders against the same store or replacing another service.

- **Windows:** follow the [native Windows setup guide](WINDOWS.md).
- **macOS or Linux:** follow the [installation and launcher guidance](TECHNICAL_GUIDE.md#quick-start-passive-copilot-capture).
- **Source checkout:** use the [development environment](DEVELOPMENT.md).

Read the relevant installer before executing it. Installation does not start
recording. Confirm the capture policy before launching; login startup and
external forwarding remain separate, optional choices.

## 3. Choose Privacy Before Capture

Read [privacy and recording disclosure](PRIVACY.md). Choose metadata-only or
conversation/tool-content capture, and approve which sources may be inspected.
Keep local redaction enabled unless explicitly opting out; redaction is
best-effort and does not make recorded content nonsensitive.

An exporter's metadata-only setting does not disable independent saved-session
capture. Apply the intended policy in Sitrails as well, using the
[source and privacy controls](TECHNICAL_GUIDE.md#configuration-and-privacy).
Eligible saved sessions can include earlier history, not only new test turns.

Ask before changing harness settings, routing model traffic, enabling discovery
or content/reasoning capture, starting or restarting services, or enabling S3
forwarding. Preserve existing evidence, rules, privacy choices, and unrelated
settings. Never request credentials or raw transcripts in an agent chat.

## 4. Connect Each Selected Harness

| Tool or interface | Guidance | Boundary |
| --- | --- | --- |
| VS Code / Copilot, Stable or Insiders | [VS Code setup and verification](VSCODE_SETUP.md) | Saved sessions, extension-host OTEL, and native Agent Host OTEL are separate sources. |
| Copilot CLI / SDK session files | [Read-only session collector](ADAPTERS.md#read-only-vs-code--copilot-collector) | Verify the persisted format is supported; not every CLI or SDK version is guaranteed. |
| Pi coding agent | Automatic saved-session discovery; run `sitrails install-pi-extension` and reload Pi for live events | Recently active saved files include earlier history. Live events are best-effort and reported, not independent execution observations. See [Pi adapter](ADAPTERS.md#pi-live-extension). |
| EVA conversations and memory lineage | [Supported adapters](ADAPTERS.md) | Capture depends on supported local EVA evidence and source access. |
| LM Studio model diagnostics | [Supported adapters](ADAPTERS.md) | Diagnostics do not guarantee complete conversation or tool capture. |
| Another harness with compatible OpenTelemetry export | [OTLP receiver contract](ADAPTERS.md) | Check export protocol and schema compatibility, then verify receipt; exporter availability alone is insufficient. |
| Another harness making supported OpenAI-compatible requests | [Optional model proxy](TECHNICAL_GUIDE.md#optional-model-proxy) | Explicit routing approval is required. Only traffic routed through the proxy is observed; tool calls are declarations, not proof of execution. |

For other IDEs, CLI agents, or frameworks, first establish a supported source
format or protocol. Sharing a model provider with a supported tool does not
make a harness supported. Report missing integrations instead of silently
changing global routing, trust settings, or installing new collectors.

## 5. Verify and Hand Off

Test one selected harness and capture path at a time with a harmless,
nonsensitive turn. Check new source-specific receipts in Sitrails, the reported
model, and any approved content or usage fields without dumping private bodies.
For OTEL, compare trace and metric receipts separately; metrics alone do not
verify conversation traces. For saved files, file changes alone do not prove
successful ingestion. One working integration does not verify the others.

Report the installed version, tested harnesses and paths, approved privacy
policy, receipt observations, missing fields, and unsupported or unverified
coverage. Explain how to stop the recorder and undo only the setup changes;
disabling one exporter does not stop independent capture sources or delete
existing evidence. Use the [technical reference](TECHNICAL_GUIDE.md) for the
selected integration's lifecycle and configuration details.