---
name: sitrails-setup
description: "Install Sitrails on Linux or macOS and configure VS Code Stable or Insiders Copilot Chat OpenTelemetry. Use when a user requests Sitrails installation, local OTLP setup, or verification of Copilot capture."
disable-model-invocation: true
---

# Sitrails setup

Install or reuse a local Sitrails instance, configure explicitly approved
Copilot Chat exporters, and verify actual OTLP receipt. Do not claim success
from settings alone.

## 1. Confirm scope and consent

- Check the OS and whether the terminal runs locally, in a container, or on a
  remote host. The Bash installer supports Linux and macOS. If the editor and
  collector are on different machines, clarify the topology before proceeding;
  do not expose the collector publicly or assume `127.0.0.1` is shared.
- Ask whether to configure Stable VS Code, Insiders, or both.
- Explain that Sitrails can collect saved Copilot sessions, ordinary EVA
  history, LM Studio diagnostics, and explicitly exported OTLP activity.
- Ask whether the user approves content capture or wants metadata-only capture.
  Exported content can include prompts, code, system instructions, tool
  schemas, arguments, and results. Redaction is best-effort.
- Get permission before changing editor settings, restarting a service, or
  reloading an editor. Never delete recorded data or change the model/provider
  endpoint as part of this setup.

## 2. Install and start

Check for an existing Sitrails installation and a listener on port 8000 first.
Reuse a suitable running instance; ask before stopping a service or changing
ports. Retain the normal data store unless the user requests another.

Read the official installer before executing it:

https://raw.githubusercontent.com/appatalks/sitrails/main/install.sh

The installer installs `uv` if necessary and Sitrails with tray and S3 support.
It follows `main`, installs a desktop launcher, and does not start the recorder
or tray, configure VS Code, enable forwarding, or change login-startup settings.
Read its current contents and obtain approval before running it:

```sh
curl -fsSL https://raw.githubusercontent.com/appatalks/sitrails/main/install.sh | bash
```

Current ordinary launches enable the local OTLP receiver by default too.
`--no-otel` or `SITRAILS_OTEL_ENABLED=false` disables it; `--otel` explicitly
overrides the environment opt-out and also supports releases up to v0.3.2.
Do not override a deliberate opt-out without confirming the user's choice.

The same installation works for either privacy policy. For an observable setup
session, launch a foreground process with the selected policy only after consent:

```sh
sitrails start --otel
# For metadata-only storage instead:
sitrails start --otel --metadata-only
```

If the executables are not on `PATH`, locate them through the installer or
`uv tool dir --bin`; the Sitrails installer uses `$HOME/.local/bin`.
Keep the server in a visible terminal or an attached background task. Do not
silently detach it or install a persistent service.
An existing recorder must be checked for its active privacy policy; launching
another command does not change the policy of an already-running recorder.

## 3. Configure the selected editors

Prefer **Preferences: Open User Settings (JSON)** to identify the active user
profile. Stable and Insiders have separate settings; profiles, portable
installations, and remote windows may use different locations.

Back up each selected settings file privately without printing its contents.
Merge only these keys, preserving unrelated values and JSONC comments:

```json
{
  "github.copilot.chat.otel.enabled": true,
  "github.copilot.chat.otel.exporterType": "otlp-http",
  "github.copilot.chat.otel.otlpEndpoint": "http://127.0.0.1:8000",
  "github.copilot.chat.otel.captureContent": true
}
```

Use `captureContent: true` only with explicit approval; otherwise use `false`.
For native Agent Host sessions, configure the separate pipeline as well, with
permission:

```json
{
  "chat.agentHost.otel.enabled": true,
  "chat.agentHost.otel.exporterType": "otlp-http",
  "chat.agentHost.otel.otlpEndpoint": "http://127.0.0.1:8000",
  "chat.agentHost.otel.captureContent": false
}
```

Start with metadata-only Agent Host export to test usage coverage; request
separate consent before enabling its content capture. The extension-host keys
above do not configure the Agent Host exporter. Verify which session pipeline
the user is testing rather than assuming every Copilot session uses the same
exporter.

If a different collector port was approved, use that port consistently.
Check for conflicting workspace, profile, environment, or managed settings;
report restrictions rather than attempting to override organizational policy.
If safe file editing is unavailable, guide the user through the manual merge.

## 4. Verify the receiver and reload

Request `http://127.0.0.1:8000/api/status` and confirm `otel.enabled` is `true`.
Report startup or connectivity errors explicitly.

Guide the user through **Developer: Reload Window** separately in each
configured editor, after confirming it will not interrupt active work.
Agent Host settings bind at process startup. A window reload can leave a shared
runtime alive; guide the user through **Restart Local Agent Host** when available
or an editor restart, with confirmation before interrupting agent sessions.

## 5. Test actual receipt

Record the `otel.traces.received_spans` and `otel.metrics.received_points`
counters from `/api/status`. Ask the user to complete a short, nonsensitive
Copilot Chat turn in one editor at a time, then compare counters, allowing
time for exporter flushes.

Verify new evidence in Trails or Agent Glass without printing private
transcript content. Metrics alone do not confirm a chat trace, and saved-file
collector updates are not OTLP receipt. Spans are not token-by-token, and
reasoning-token counts do not guarantee reasoning text or editor visibility.
Do not infer or seek hidden reasoning.
Verify that the selected model appears in received usage. Auxiliary-model
telemetry alone is not evidence that the main agent model is covered.

If receipt is missing, check listener status, the approved settings and
endpoint, reload completion, and exporter errors. Do not enable extra content
or change routing as an unapproved workaround.

## 6. Hand off

Summarize the installation/version, configured editors, selected capture
policy, settings backup locations, and observed counters or remaining blockers.
Provide `http://127.0.0.1:8000` and explain how to stop the process with Ctrl+C
or its specific background-task handle. Restart with `sitrails start` and the
chosen content policy; explicitly use `--otel` for releases up to v0.3.2 or
when the user approves overriding an environment opt-out.
