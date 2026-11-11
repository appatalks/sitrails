# Sitrails Documentation

[Back to Sitrails](../README.md)

## Start Here

| I want to... | Read |
| --- | --- |
| Understand the benefits, fit, and visibility gaps | [Benefits and coverage gaps](BENEFITS_AND_GAPS.md) |
| Evaluate the evidence and security design | [Technical whitepaper (PDF)](Sitrails-Whitepaper.pdf) |
| Install Sitrails and connect one or multiple AI harnesses | [Cross-platform setup and capture](SETUP.md) |
| Configure the tray or start at login | [Desktop tray and login startup](TECHNICAL_GUIDE.md#desktop-tray-and-login-startup) |
| Set up Copilot manually or with my VS Code assistant | [VS Code setup and verification](VSCODE_SETUP.md) |
| Review threats or create alert rules | [Alert rules](ALERT_RULES.md) |
| Let a local agent inspect alerts and mark them reviewed | [Local alert-review API](ALERT_REVIEW_API.md) |
| Understand agent threats, the detector prototype and its roadmap | [Agent threat research and engineering](AGENT_THREAT_RESEARCH.md) |
| Inspect recorded AI activity | [Trails and inspection](TECHNICAL_GUIDE.md#trails-and-inspection) |
| Monitor models, tokens, and estimated costs | [Monitoring](TECHNICAL_GUIDE.md#monitoring) |
| Forward audit events to my S3 bucket | [S3 forwarding](TECHNICAL_GUIDE.md#optional-s3-forwarding) |
| Use Agent Glass with Strata or another local model | [Model proxy and Agent Glass](TECHNICAL_GUIDE.md#optional-model-proxy) |
| Change settings or purge local evidence | [Settings and local storage](TECHNICAL_GUIDE.md#settings) |

## Privacy and Security

- [Privacy and recording disclosure](PRIVACY.md): captured data, redaction,
  reviewer identifiers, and optional exports.
- [Security model](SECURITY.md): local boundaries, credentials, and limitations.
- [Benefits and coverage gaps](BENEFITS_AND_GAPS.md): supported surfaces,
  missing visibility, and checks before recommending Sitrails.

## Technical Reference

- [Technical whitepaper (PDF)](Sitrails-Whitepaper.pdf) and [print source](assets/sitrails-whitepaper.html)
- [Complete setup and usage guide](TECHNICAL_GUIDE.md)
- [CLI and API reference](TECHNICAL_GUIDE.md#command-line-and-api-reference)
- [Local alert-review API and agent instructions](ALERT_REVIEW_API.md)
- [Configuration](TECHNICAL_GUIDE.md#configuration-and-privacy)
- [Supported adapters](ADAPTERS.md)
- [Architecture](ARCHITECTURE.md) and [event model](EVENT_MODEL.md)
- [System capture investigation](SYSTEM_CAPTURE.md)
- [Agent threat research, synthetic evaluation and roadmap](AGENT_THREAT_RESEARCH.md)

## Contribute

[Development guide](DEVELOPMENT.md) · [Design decisions](adr/001-foundation.md) · [Report an issue](https://github.com/appatalks/sitrails/issues)