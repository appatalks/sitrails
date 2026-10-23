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
  activity icons help you find the steps that matter. Resize the Trails list
  and Event inspector to suit your workspace. Use 20 common-search
  presets in Trails for recent activity, failures, capture sources, and workflow
  mentions, then edit the query to narrow your results.
- **Follow information to its source.** Inspect recorded relationships,
  conversation evidence, and memory origins across Trails.
- **Monitor model usage.** Explore activity trends, reported tokens, and
  estimated costs with clear coverage and pricing information. Copilot OTLP
  usage is paired per model call; verified models can show API-equivalent
  estimates, explicitly distinguished from Copilot subscription charges.
  Saved cumulative session totals are shown separately when per-call usage is
  absent. Activity without token reports is clearly separated from reported
  usage and unknown pricing. An opt-in numeric VS Code collector adds retained
  turn totals and reported Copilot credits without reading transcript or
  credential tables.
- **Stay in control.** See what is being observed, adjust recording settings,
  and keep your data on your workstation. Open Settings from the sidebar or
  top bar, including a manual check for newer releases.
- **Review potential threats.** The Alerts view flags recognized secret patterns
  redacted from recorded input/context, sensitive-file references,
  potential credential-file uploads, and download-to-shell commands in recorded
  tool arguments. Findings link to their supporting evidence and can be reviewed
  or suppressed for one rule in one Trail. Local rules do not block actions or
  prove malicious intent; missing evidence and scan coverage remain visible.
  A right-side rule library lists built-ins and custom rules. Create text-match
  rules, preview and import JSON bundles, export your custom rules, or edit and
  disable them. On mobile, open the Rules tab.
  See the [alert filters and custom rules guide](docs/ALERT_RULES.md) for a
  step-by-step walkthrough, examples, and an importable rule bundle.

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

On Linux, the installer also adds **Sitrails** to your application menu. The
launcher starts the recorder in a terminal; closing it stops recording. Use the
launcher's **Open Dashboard** action to open the running app in your browser.
The launcher is stored in `${XDG_DATA_HOME:-~/.local/share}/applications`.

Open **http://127.0.0.1:8000** and continue using your AI tools normally.

The local OTLP receiver is enabled by default for ordinary Sitrails launches
too. Use `sitrails start --no-otel` or `SITRAILS_OTEL_ENABLED=false` to disable
it. VS Code export still needs explicit configuration; Sitrails never enables
editor content export automatically.

For setup options, supported capture paths, configuration, and troubleshooting,
see the [technical guide](readme-2.md).

### Set up with your VS Code assistant

Paste this short prompt into Copilot Chat in **Agent mode**, or another VS Code
assistant with terminal and settings-file access:

```text
Read and follow https://raw.githubusercontent.com/appatalks/sitrails/main/.github/skills/sitrails-setup/SKILL.md to install Sitrails and configure local Copilot OpenTelemetry.
```

The [setup skill](.github/skills/sitrails-setup/SKILL.md) contains the consent,
installation, settings-preservation, reload, and live-verification workflow.
When this repository is open in a skills-enabled VS Code workspace, you can
also invoke `/sitrails-setup`. The URL prompt works outside this repository
without installing the skill locally, provided the assistant can read URLs.
The manual [Copilot Chat setup instructions](readme-2.md#capture-built-in-copilot-chat-through-opentelemetry)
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
Optional [S3 forwarding](readme-2.md#optional-s3-forwarding) exports captured
evidence to your own bucket only when explicitly configured; it is off by default.
Recording status and controls stay visible. Redaction is best-effort; recorded
content can still be sensitive.

Read the [privacy guide](docs/PRIVACY.md) and
[security model](docs/SECURITY.md) for details.

## Built in the open

Sitrails is an **early v0.4 release**. Contributions, bug reports, and feedback
are welcome.

[Developer guide](docs/DEVELOPMENT.md) · [Design decisions](docs/adr/) · [Issues](https://github.com/appatalks/sitrails/issues)

Licensed under the [MIT License](LICENSE).
