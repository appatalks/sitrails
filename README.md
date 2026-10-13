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
uvx --from https://github.com/appatalks/sitrails/archive/refs/tags/v0.2.2.tar.gz sitrails
```

For a permanent command, install it once and then run it:

```sh
uv tool install --force https://github.com/appatalks/sitrails/archive/refs/tags/v0.2.2.tar.gz
sitrails
```

Open **http://127.0.0.1:7400** and continue using your AI tools normally.
Permanent installs can be updated to the latest stable release with
`sitrails update`.

For setup options, supported capture paths, configuration, and troubleshooting,
see the [technical guide](readme-2.md).

## Route Strata through Agent Glass

Start Strata first and confirm its OpenAI-compatible endpoint is available at
`http://127.0.0.1:8080/v1`. Then start Sitrails with Strata as its fixed
upstream:

```sh
sitrails start --upstream http://127.0.0.1:8080/v1
```

If a client only permits selected local model ports, choose an allowed listener
port with Sitrails' global `--port` option. Global options must come before the
subcommand:

```sh
sitrails --port 8000 start --upstream http://127.0.0.1:8080/v1
```

In that configuration, use `http://127.0.0.1:8000/v1` as the client base URL
and open the Sitrails interface at `http://127.0.0.1:8000`.

Open the Sitrails interface at **http://127.0.0.1:7400**, then configure your
agent or chat application to use this OpenAI-compatible base URL:

```text
http://127.0.0.1:7400/v1
```

For clients that require the full chat-completions URL, use:

```text
http://127.0.0.1:7400/v1/chat/completions
```

Traffic then follows this local path:

```text
AI client -> Sitrails :7400 -> Strata :8080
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

Sitrails is an **early v0.2 release**. Contributions, bug reports, and feedback
are welcome.

[Developer guide](docs/DEVELOPMENT.md) · [Design decisions](docs/adr/) · [Issues](https://github.com/appatalks/sitrails/issues)

Licensed under the [MIT License](LICENSE).
