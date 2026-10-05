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
  activity columns help you find the steps that matter.
- **Follow information to its source.** Inspect recorded relationships,
  conversation evidence, and memory origins across Trails.
- **Monitor model usage.** Explore activity trends, reported tokens, and
  estimated costs with clear coverage and pricing information.
- **Stay in control.** See what is being observed, adjust recording settings,
  and keep your data on your workstation.

## Start with the tools you use

The current release supports saved **VS Code / Copilot** sessions, ordinary
**EVA** conversation and memory evidence, **LM Studio** model diagnostics, and
an optional **OpenAI-compatible proxy**.

Supported passive collectors work without rerouting your client. Capture
coverage varies by source, and Sitrails makes missing evidence visible.

## Get started

Install [uv](https://docs.astral.sh/uv/), then run Sitrails directly:

```sh
uvx --refresh --from https://github.com/appatalks/sitrails/archive/refs/heads/main.tar.gz sitrails
```

For a permanent command, install it once and then run it:

```sh
uv tool install --force --refresh https://github.com/appatalks/sitrails/archive/refs/heads/main.tar.gz
sitrails
```

Open **http://127.0.0.1:7400** and continue using your AI tools normally.
Permanent installs can be updated to the latest stable release with
`sitrails update`.

For setup options, supported capture paths, configuration, and troubleshooting,
see the [technical guide](readme-2.md).

## Your data. Your workstation.

Sitrails runs locally and redacts recognized secrets before storing evidence.
Recording status and controls stay visible. Redaction is best-effort; recorded
content can still be sensitive.

Read the [privacy guide](docs/PRIVACY.md) and
[security model](docs/SECURITY.md) for details.

## Built in the open

Sitrails is an **early v0.2 release**. Contributions, bug reports, and feedback
are welcome.

[Developer guide](docs/DEVELOPMENT.md) · [Design decisions](docs/adr/) · [Issues](https://github.com/appatalks/sitrails/issues)

Licensed under the [MIT License](LICENSE).
