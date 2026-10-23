# Sitrails

**AI audit logging and threat detection, on your workstation.**

Sitrails turns recorded AI activity into searchable audit trails. See what your
agents were given, what they returned, and what tool activity was reported,
with evidence you can inspect.

**Local-first · Open source · No accounts · No telemetry**

[Get started](#get-started) · [Documentation](docs/README.md) · [Latest release](https://github.com/appatalks/sitrails/releases/latest)

![Sitrails product vision](docs/assets/sitrails-splash.png)

*Product vision illustration.*

## AI audit logging

Bring scattered AI activity into one local workspace:

- **Trace activity.** Search conversations, model requests, and recorded tool
  activity in timelines called **Trails**.
- **Inspect the evidence.** Follow events to their source and review captured
  context, responses, and relationships.
- **Understand usage.** Compare reported tokens, activity trends, and estimated
  model costs where data is available.

Works with **VS Code / Copilot**, **EVA**, **LM Studio**, and an optional
**OpenAI-compatible proxy**. Capture coverage varies by source.

## Threat detection

Spot recognized secret patterns in recorded AI context, sensitive-file
references, potential credential-file uploads, and download-to-shell commands.
Each finding links to its evidence, with masked secret identifiers when available.
Add custom rules and review, resolve, or suppress findings.

Alerts are signals to investigate, not proof of malicious activity. Sitrails
does not block actions or independently verify execution.

## Get started

Install and start Sitrails on macOS or Linux with one command:

```sh
curl -fsSL https://raw.githubusercontent.com/appatalks/sitrails/main/install.sh | bash
```

Open **http://127.0.0.1:8000**, keep the recorder running, and continue using
your AI tools. For assisted setup and optional Copilot content export, follow
the [setup guide](docs/TECHNICAL_GUIDE.md#quick-start-passive-copilot-capture).

## Your data, your control

Evidence stays on your workstation unless you explicitly enable optional S3
forwarding. Review recording settings and purge local logs when needed.
Redaction is best-effort; recorded evidence can still be sensitive.

## Documentation

[Setup and usage](docs/TECHNICAL_GUIDE.md) · [Alert rules](docs/ALERT_RULES.md) · [Privacy](docs/PRIVACY.md) · [All docs](docs/README.md)

[Report an issue](https://github.com/appatalks/sitrails/issues) · [Contribute](docs/DEVELOPMENT.md) · [MIT license](LICENSE)
