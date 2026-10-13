# Sitrails

**See the trails your AI systems leave behind.**

![Sitrails — local-first provenance for AI systems](docs/assets/sitrails-splash.png)

*Product vision illustration.*

Sitrails brings recorded AI activity into one clear, local workspace. Explore
what your agents did, follow the evidence behind their work, and understand
which models and resources were involved.

**Local-first · Open source · No accounts · No telemetry**

[Get started](#get-started) · [Technical guide](readme-2.md) · [Architecture](docs/ARCHITECTURE.md) · [Report an issue](https://github.com/appatalks/sitrails/issues)

## Follow the evidence

AI activity is scattered across conversations, tools, model calls, and memory.
Sitrails organizes that evidence into **Trails**: activity you can explore,
inspect, and connect over time.

- **Understand what happened.** Readable Trail names, focused timelines, and
  activity columns help you find the steps that matter. Use 20 common-search
  presets in Trails for recent activity, failures, capture sources, and workflow
  mentions, then edit the query to narrow your results.
- **Follow information to its source.** Inspect recorded relationships,
  conversation evidence, and memory origins across Trails.
- **Monitor model usage.** Explore activity trends, reported tokens, and
  estimated costs with clear coverage and pricing information.
- **Stay in control.** See what is being observed, adjust recording settings,
  and keep your data on your workstation.

## Start with the tools you use

The current release supports saved **VS Code / Copilot** sessions, ordinary
**EVA** conversation and memory evidence, **LM Studio** model diagnostics, and
an optional **OpenAI-compatible proxy** or **VS Code Copilot Chat OpenTelemetry**
receiver.

Supported passive collectors work without rerouting your client. Capture
coverage varies by source, and Sitrails makes missing evidence visible.

## Get started

Install and start Sitrails on macOS or Linux with one command:

```sh
curl -fsSL https://raw.githubusercontent.com/appatalks/sitrails/main/install.sh | bash
```

The installer supports macOS and Linux, installs Astral's `uv` if needed,
installs Sitrails from the current `main` branch, and starts the local
OTLP/HTTP receiver. It does not change VS Code settings; follow the
[Copilot Chat exporter setup](readme-2.md#capture-built-in-copilot-chat-through-opentelemetry)
to enable VS Code content export.

Open **http://127.0.0.1:8000** and continue using your AI tools normally.

For setup options, supported capture paths, configuration, and troubleshooting,
see the [technical guide](readme-2.md).

### Set up with your VS Code assistant

Paste this prompt into Copilot Chat in **Agent mode**, or another VS Code
assistant with terminal and settings-file access:

```text
Help me install Sitrails and connect VS Code Copilot Chat to its local
OpenTelemetry receiver on macOS or Linux.

1. Check the OS and whether the terminal runs locally or on a remote host.
   If the editor and collector are on different machines, ask before proceeding.
   Explain the capture scope and ask whether I want content capture or
   metadata-only capture before starting anything.
2. Inspect the official installer before running it:
   https://raw.githubusercontent.com/appatalks/sitrails/main/install.sh
   Reuse an existing installation where possible and check port 8000 first.
   The installer starts Sitrails with --otel and default body capture.
   If I choose metadata-only, install uv if needed, then install without
   auto-starting using uv tool install --force
   https://github.com/appatalks/sitrails/archive/refs/heads/main.tar.gz
   and launch sitrails start --otel --metadata-only.
   Ordinary launches need sitrails start --otel. Do not stop existing services
   or delete recorded data without asking.
3. Ask whether to configure VS Code Stable, Insiders, or both. Back up each
   selected user settings file, then merge only these settings, preserving
   unrelated preferences and JSONC comments:
   "github.copilot.chat.otel.enabled": true
   "github.copilot.chat.otel.exporterType": "otlp-http"
   "github.copilot.chat.otel.otlpEndpoint": "http://127.0.0.1:8000"
   "github.copilot.chat.otel.captureContent": true only if I approve content
   export; otherwise false.
   Content can include prompts, code, system instructions, and tool results.
   Redaction is best-effort. Do not change my model/provider endpoint.
4. Check that Sitrails responds at http://127.0.0.1:8000/api/status and that
   otel.enabled is true. If port 8000 is occupied, ask before changing anything.
5. Guide me through Developer: Reload Window separately in each configured
   editor. Do not reload a window during active work without confirmation.
6. Ask me to complete a short, nonsensitive Copilot Chat turn in each editor.
   Compare OTLP receive counters before and after, and confirm new evidence
   in Trails or Agent Glass without printing private transcript content.
   Do not claim success from settings alone or confuse saved-file collection
   with OTLP receipt. Explain any missing signals and how to stop Sitrails.
```

The assistant should ask for permission before changing settings or enabling
content export. The manual [Copilot Chat setup instructions](readme-2.md#capture-built-in-copilot-chat-through-opentelemetry)
are available if it cannot safely make those changes.

## Route Strata through Agent Glass

Start Strata first and confirm its OpenAI-compatible endpoint is available at
`http://127.0.0.1:8080/v1`. Then start Sitrails with Strata as its fixed
upstream:

```sh
sitrails start --upstream http://127.0.0.1:8080/v1
```

Open the Sitrails interface at **http://127.0.0.1:8000**, then configure your
agent or chat application to use this OpenAI-compatible base URL:

```text
http://127.0.0.1:8000/v1
```

For clients that require the full chat-completions URL, use:

```text
http://127.0.0.1:8000/v1/chat/completions
```

Traffic then follows this local path:

```text
AI client -> Sitrails :8000 -> Strata :8080
```

Open the **Agent Glass** tab to watch sanitized language-bearing context,
inputs, tool descriptions, engine-reported thoughts, and output as Strata
streams them. Keep the Sitrails terminal running while the client is active;
press `Ctrl+C` to stop it.

For stable names and conversation grouping, clients may send
`X-Sitrails-Agent` or `X-Sitrails-Trail-ID`. See the
[proxy and Agent Glass reference](readme-2.md#optional-model-proxy) for request
examples, privacy boundaries, and other local engines.

## Your data. Your workstation.

Sitrails runs locally and redacts recognized secrets before storing evidence.
Recording status and controls stay visible. Redaction is best-effort; recorded
content can still be sensitive.

Read the [privacy guide](docs/PRIVACY.md) and
[security model](docs/SECURITY.md) for details.

## Built in the open

Sitrails is an **early v0.3 release**. Contributions, bug reports, and feedback
are welcome.

[Developer guide](docs/DEVELOPMENT.md) · [Design decisions](docs/adr/) · [Issues](https://github.com/appatalks/sitrails/issues)

Licensed under the [MIT License](LICENSE).
