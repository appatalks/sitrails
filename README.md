# Sitrails

**AI audit logging and threat detection, on your workstation.**

Sitrails turns recorded AI activity into searchable audit trails. See what your
agents were given, what they returned, and what tool activity was reported,
with evidence you can inspect.

**Local-first · Open source · No accounts · No telemetry**

[Get started](#get-started) · [Documentation](docs/README.md) · [Latest release](https://github.com/appatalks/sitrails/releases/latest)

![Sitrails product vision](docs/assets/sitrails-splash-at.png)

*Product vision illustration.*

## What it does

- Search conversations, model requests, and reported tool activity in **Trails**.
- Review alerts for recognized secrets, sensitive files, risky command patterns,
  and secret-to-egress sequences.
- Explore reported tokens, activity trends, and estimated costs where available.

Sitrails works with **VS Code / Copilot**, **Pi**, **EVA**, **LM Studio**, and an optional
**OpenAI-compatible proxy**. [Capture coverage varies](docs/BENEFITS_AND_GAPS.md).
Alerts are investigative signals, not proof of malicious activity or execution;
Sitrails does not block actions.

## Get started

Install Sitrails on macOS or Linux with one command:

```sh
curl -fsSL https://raw.githubusercontent.com/appatalks/sitrails/main/install.sh | bash
```

For Windows, use the [PowerShell installation guide](docs/WINDOWS.md).
Windows supports foreground recording, a Start menu launcher, the native tray,
and optional per-user login startup.

Installation does not start Sitrails. Open it from your application menu on
Linux or Applications/Spotlight on macOS, or run `~/.local/bin/sitrails launch`.
The launcher starts the recorder and, when available, the tray, then opens the
dashboard (by default at **http://127.0.0.1:8000**) in a native window when a
desktop extra is installed — `sitrails[desktop]` if your system already provides
PyGObject or a Qt binding, otherwise the self-contained `sitrails[desktop-qt]` —
and falls back to your system browser otherwise. `sitrails launch --browser`
forces the browser. Closing the window leaves the recorder and tray running;
**Quit Sitrails** in the tray stops them.

Start with the [setup guide for your AI tools](docs/SETUP.md) to choose one or
multiple integrations on Windows, macOS, or Linux. The
[VS Code guide](docs/VSCODE_SETUP.md) covers Copilot-specific setup; the
[technical guide](docs/TECHNICAL_GUIDE.md) covers advanced configuration.

For live Pi activity, run `sitrails install-pi-extension` once, then reload or
restart Pi. The extension sends reported events to the local recorder; saved
session discovery still works without it. See the [Pi adapter](docs/ADAPTERS.md#read-only-pi-collector)
for privacy, limits, and coverage.

### Let your agent set it up

Prefer guided setup? Paste this into your AI coding agent with terminal access:

```text
Read https://raw.githubusercontent.com/appatalks/sitrails/main/docs/SETUP.md
and follow the relevant installation, integration, and privacy guidance.
Help me install or reuse Sitrails for my operating system. Ask which AI
harnesses/tools I use, including IDE assistants, CLI agents, local model apps,
or several together. Identify a supported capture path for each selected tool;
do not assume support from its model provider alone. Ask whether I want local
OpenTelemetry (OTEL) forwarding or explicitly routed model-proxy capture where
supported, and whether to capture metadata only or conversation/tool content.
Ask before changing settings, routing, privacy, or services. Preserve existing
data and unrelated settings; keep redaction enabled unless I explicitly approve
otherwise. Verify receipt for each selected integration with a harmless test
and explain any unsupported sources, missing fields, or unverified coverage.
```

Your agent can handle the installation and walk you through the choices; you
stay in control of what gets recorded. Working from an unpublished checkout?
Ask it to read the local setup guide instead of the published `main` version.

## Your data, your control

Evidence stays on your workstation unless you explicitly enable optional S3
forwarding. Review recording settings and purge local logs when needed.
Redaction is best-effort; recorded evidence can still be sensitive.
Local redaction can be disabled explicitly in Settings for investigation; local
records and exports can then contain plaintext credentials. S3 forwarding still
sanitizes its own copy. See the [privacy disclosure](docs/PRIVACY.md).

Optionally, install the `radar` extra to scan local `.gguf` model files with
[GGUF Radar](https://github.com/Root0ne/gguf-radar) and keep each result as a
Trail. See [model file inspection](docs/TECHNICAL_GUIDE.md#optional-model-file-inspection).

## Documentation

[Setup](docs/SETUP.md) · [Benefits and gaps](docs/BENEFITS_AND_GAPS.md) · [VS Code setup](docs/VSCODE_SETUP.md) · [Technical reference](docs/TECHNICAL_GUIDE.md) · [Whitepaper](docs/Sitrails-Whitepaper.pdf) · [Alert rules](docs/ALERT_RULES.md) · [Privacy](docs/PRIVACY.md) · [All docs](docs/README.md)

For agent integrations, use the [local alert-review API](docs/ALERT_REVIEW_API.md)
to inspect findings and mark individual alerts reviewed.

[Report an issue](https://github.com/appatalks/sitrails/issues) · [Contribute](docs/DEVELOPMENT.md) · [MIT license](LICENSE)
