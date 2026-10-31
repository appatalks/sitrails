# VS Code and Copilot Setup

[Documentation](README.md) | [Benefits and gaps](BENEFITS_AND_GAPS.md)

This guide connects local VS Code Stable or Insiders Copilot exporters to
Sitrails without changing the model/provider endpoint. Saved-session discovery
and OpenTelemetry delivery are separate sources; one does not verify the other.

## Assisted Setup

Paste this into Copilot Chat in **Agent mode**:

```text
Read and follow https://raw.githubusercontent.com/appatalks/sitrails/main/.github/skills/sitrails-setup/SKILL.md to install or reuse Sitrails and configure local VS Code Copilot capture. Ask before changing settings, starting or restarting services, or enabling content export. Preserve unrelated JSONC settings. Verify actual receipt from a nonsensitive test turn and report any unverified coverage.
```

The [setup skill](../.github/skills/sitrails-setup/SKILL.md) is manually invoked,
not automatically run. With this repository open in a skills-enabled VS Code
workspace, invoke `/sitrails-setup`. The URL prompt also works without a local
skill installation. It follows `main`, not an unpublished documentation branch;
when reviewing a checkout, ask the assistant to read its local skill instead.

Do not paste real transcripts, secrets, or complete settings files into chat to
diagnose setup. The assistant should report configuration changes and receipt
metadata without reproducing private content.

## 1. Choose Scope and Privacy

- Select Stable, Insiders, or both, and identify the active profile.
- Confirm where the editor, extension host, Agent Host, and recorder run.
  `127.0.0.1` is local to each host or container; remote windows may not share it.
  Do not expose the recorder publicly to work around a topology mismatch.
- Choose **metadata-only** or **content capture** before starting. Content can
  include prompts, code, system instructions, tool schemas, arguments, and results.
  Redaction is best-effort, and content capture is not required to test usage.
- Check existing recorder policy and managed editor restrictions. Do not
  override an intentional privacy restriction or organizational policy.

## 2. Install or Reuse Sitrails

On Windows, use the [Windows setup guide](WINDOWS.md) and the native executable
path instead of the Unix installer and `~/.local/bin/sitrails` commands below.
The scope, privacy choices, exporter settings, and receipt checks are unchanged.

Check for an existing installation and a listener on port 8000 first. Do not
stop another service or start a second recorder against the same data directory.
Read the [installer](../install.sh) before executing it:

```sh
curl -fsSL https://raw.githubusercontent.com/appatalks/sitrails/main/install.sh | bash
```

The macOS/Linux installer installs from `main`, includes tray and S3 dependencies,
and installs a desktop launcher. It **does not start anything**, enable S3
forwarding, change login startup, or edit VS Code settings.

For a foreground setup session, choose one command and keep it running:

```sh
# Store metadata without conversation or tool bodies.
~/.local/bin/sitrails start --otel --metadata-only

# Alternatively, with explicit approval to store sanitized content:
~/.local/bin/sitrails start --otel
```

The OTLP receiver is enabled by default in current releases. Explicit `--otel`
also supports releases up to v0.3.2 and overrides an environment opt-out; obtain
approval before overriding one. Reusing an existing recorder does not change its
active privacy policy. These commands can also inspect other enabled local
sources; see [source restrictions](TECHNICAL_GUIDE.md#configuration-and-privacy).

For ordinary desktop use, the app launcher or `~/.local/bin/sitrails launch`
starts the recorder and tray and opens the dashboard. Foreground startup is
preferable during verification because its lifecycle is explicit. Do not switch
to a launcher until its saved policy matches the user's approved capture choices.

## 3. Configure the Active User Settings

Use **Preferences: Open User Settings (JSON)** in the selected profile. Privately
back up that file, then merge only the required keys, preserving other values
and JSONC comments. Do not replace the entire settings object or commit personal
export preferences into workspace settings. Configure Stable and Insiders
separately if using both.

### Copilot Chat Extension Host

```json
{
  "github.copilot.chat.otel.enabled": true,
  "github.copilot.chat.otel.exporterType": "otlp-http",
  "github.copilot.chat.otel.otlpEndpoint": "http://127.0.0.1:8000",
  "github.copilot.chat.otel.captureContent": false
}
```

### Native Agent Host

Native Agent Host sessions use a separate pipeline. With permission, merge its
keys too when testing that session type:

```json
{
  "chat.agentHost.otel.enabled": true,
  "chat.agentHost.otel.exporterType": "otlp-http",
  "chat.agentHost.otel.otlpEndpoint": "http://127.0.0.1:8000",
  "chat.agentHost.otel.captureContent": false
}
```

Both examples deliberately export metadata only. For approved content capture,
set the relevant pipeline's `captureContent` to `true` **and** allow payload
capture in Sitrails. Changing only one side is insufficient. Native saved-session
capture is independent; exporter `captureContent: false` does not disable bodies
from other sources. Use Sitrails' `--metadata-only` policy when that is the goal.

If another recorder port was approved, update every selected exporter endpoint
consistently. Check profile, workspace, environment, and managed overrides.

## 4. Reload and Verify

Finish active work before confirming a reload or restart. Use **Developer:
Reload Window** for the extension-host settings. Agent Host configuration binds
at process startup: use **Restart Local Agent Host** when available, or restart
the editor. A window reload can leave the shared Agent Host running.

1. Read [receiver status](http://127.0.0.1:8000/api/status). Confirm
   `otel.enabled` is `true`, and record `otel.traces.received_spans` and
   `otel.metrics.received_points` without dumping other local evidence.
2. Complete a short, nonsensitive turn in one selected editor and pipeline at a
   time, such as asking Copilot to reply with `Sitrails setup check` without tools.
3. Allow exporter flushes, then compare the counters and inspect new OTLP
   evidence in [Trails or Agent Glass](http://127.0.0.1:8000).
4. Verify that the selected model appears in received evidence and, when
   exported, usage. Auxiliary-model telemetry alone does not verify the main
   agent model. Metric points alone do not verify chat traces.
5. If content was approved, verify its presence locally without printing it
   into chat. If usage or bodies are absent, report those limits explicitly.

Saved-session updates, a green tray icon, configured settings, and accepted
batches do not establish complete capture. Spans arrive after export, not
token-by-token. See [adapter details](ADAPTERS.md#vs-code-copilot-chat-opentelemetry-receiver).

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Dashboard or status unreachable | Recorder process, approved loopback host/port, and whether the exporter runs on the same host |
| Receiver disabled | Active CLI/environment policy; do not override an opt-out without permission |
| No new spans | Active profile, correct pipeline, endpoint, reload/restart, and exporter errors |
| Only auxiliary models appear | Native Agent Host exporter and its process restart; test the selected model again |
| Spans arrive without bodies | Content settings on both sides; metadata-only policy and capture limits |
| No token counters | Whether the tested source actually exports usage; do not infer it from message length |
| Rejected batches | Receiver rejection diagnostics and effective batch limit in status; rejected content is not retained for replay |
| Settings are unavailable or managed | Installed editor/exporter support and organizational restrictions; report unsupported setup |

## Stop or Undo Setup

Stop a foreground recorder with Ctrl+C; use **Quit Sitrails** for a launcher/tray
session. Neither action deletes evidence or changes login-startup preferences.
Disable each configured exporter's `.enabled` setting or restore only the keys
changed during setup, preserving later unrelated edits. Apply the same reload
or Agent Host restart procedure. Disabling an exporter does not stop independent
saved-file capture. Manage local retention and any S3/export copies separately;
see [privacy and recording disclosure](PRIVACY.md).

An assisted handoff should state the installed version, tested editors and
pipelines, approved privacy policy, private backup locations, observed receipt
changes, selected-model coverage, stop procedure, and any remaining blockers.