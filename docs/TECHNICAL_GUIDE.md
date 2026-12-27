# Sitrails Technical Reference

[Project overview](../README.md) · [Documentation](README.md) · [Architecture](ARCHITECTURE.md) · [Development](DEVELOPMENT.md)

Installation, capture coverage, navigation, monitoring, configuration, privacy,
and developer guidance for Sitrails.

New readers: start with [benefits and coverage gaps](BENEFITS_AND_GAPS.md) and
[setup for your AI tools](SETUP.md). This reference retains
advanced configuration and source-specific details.

## Contents

- [Getting started](#quick-start-passive-copilot-capture)
- [Assisted VS Code setup](#set-up-with-your-vs-code-assistant)
- [Optional model proxy](#optional-model-proxy)
- [Optional S3 forwarding](#optional-s3-forwarding)
- [Optional model file inspection](#optional-model-file-inspection)
- [Trails and inspection](#trails-and-inspection)
- [Focused navigation](#focused-navigation-no-growing-page)
- [Time windows](#time-windows)
- [Settings](#settings)
- [Monitoring and pricing](#monitoring)
- [CLI and API reference](#command-line-and-api-reference)
- [Configuration and privacy](#configuration-and-privacy)
- [Development and architecture](#development-and-architecture)

**See the trails your AI systems leave behind.**

Sitrails is a local-first provenance recorder for AI systems, with read-only
VS Code/Copilot sessions, EVA conversations/memory lineage, LM Studio model
diagnostics, an optional OpenAI-compatible proxy, a
private SQLite event log, and a local interface for inspecting and exporting Trails.

A Trail is not a chat: it is a durable collection of evidence and relationships,
capable of connecting future model, memory, tool, file, and artifact adapters.
The proxy records model traffic and tool-call **declarations**. The passive
collector records **session-reported** messages and tool activity, not independent
proof of execution.

## Optional S3 forwarding

S3 forwarding is disabled by default. To send captured evidence to your own
AWS S3 bucket, install the optional SDK and explicitly configure a destination:

```sh
uv sync --extra s3
export SITRAILS_S3_BUCKET=my-private-evidence-bucket
export SITRAILS_S3_PREFIX=sitrails/workstation-name
export SITRAILS_S3_REGION=us-east-1
uv run sitrails start
```

For a package installation, install `sitrails[s3]` instead of `sitrails`.
The bucket must already exist. Use the AWS SDK's standard credential chain
(for example an AWS profile selected with `AWS_PROFILE`, or a workload role).
Sitrails does not store AWS credentials in its settings or captured evidence.
Alternatively, open **Settings > Forwarding** to configure the bucket,
object prefix, AWS region, and an optional local AWS profile name. Click **Save
and restart**, then confirm the restart to apply them. Leave the bucket blank, save,
and restart to disable uploads. Saved startup settings take precedence over the
environment defaults. The optional S3 SDK must be installed before enabling forwarding.

For in-app credentials, enter the
access key ID, secret access key, and optional temporary session token in the
masked fields, then click **Save and restart** and confirm. Saving new keys
automatically selects system-keyring credentials and clears the AWS profile.
Keys are stored in the native OS keyring, separately from startup settings and
captured evidence. To use keys already stored there, select **Use system-keyring
credentials** without re-entering them. **Save startup changes** saves without
restarting; **Save / replace credentials** saves only the keys. Credential-only
replacements and removals also require a restart because a running S3 client can
retain credentials in memory. **Remove credentials** does not revoke them at AWS.

Supported native backends are Linux Secret Service, macOS Keychain, and Windows
Credential Manager. Linux requires a running, unlocked Secret Service such as
GNOME Keyring; headless sessions may not have one. Unavailable or locked keyrings
and non-native backends are refused, with no plaintext fallback. Keyring mode
never falls back to AWS profiles or environment credentials. Leave it unchecked
to keep using the AWS SDK credential chain. AWS SSO or temporary credentials are
preferred; temporary credentials entered here must be replaced when they expire.
Keyring entries are scoped to the current data directory; changing directories
requires entering credentials again. Secrets are never returned by the API or
saved to browser storage. They exist transiently in browser/server memory and
travel only over the loopback connection; the workstation and local processes
remain trusted.
No bucket creation or remote deletion is performed.

**Enabling forwarding uploads all retained captured events, including history,
not only events recorded after enabling it.** Every capture source goes through
the same persisted-event reader: Copilot sessions, EVA, LM Studio, proxy, and
OTLP trace/usage events. Committed event envelopes and their integrity-checked
payloads are independently sanitized immediately before upload, including raw
historical records captured with local redaction disabled. Local evidence is not
rewritten; the outbound payload reference describes the sanitized copy.
Metadata-only events have a null
payload. Existing recorded bodies remain eligible even if new recording is now
metadata-only. Redaction is best-effort; remote copies can contain sensitive data.

Each object is JSON with `schema_version`, `event`, and `payload`, stored at:

```text
<prefix>/events/<trail-id>/<event-id>.json
```

The default prefix is `sitrails`; an empty prefix is permitted. This forwards
captured event logging, not application diagnostic logs, raw source files,
in-memory Agent Glass-only output, relationship tables, settings, or a restorable
database backup.

Uploads use TLS and request SSE-S3 (`AES256`) encryption. Grant only
`s3:PutObject` for the selected bucket prefix. No bucket listing or read access
is needed. Buckets requiring SSE-KMS rather than SSE-S3 are not supported by
this version. Keep S3 Block Public Access enabled and configure bucket retention
and lifecycle policies according to your requirements. Custom S3-compatible
endpoints are not supported; SDK endpoint environment overrides are ignored.

A separate background worker sends at most 100 events per batch, normally
checking for new events every two seconds. Failures retry after 30 seconds and
never block local capture. Successful uploads advance a durable local checkpoint
per destination. Delivery is at least once: an interruption after upload can
repeat a PUT, but the event key and content stay the same. Versioned buckets may
retain duplicate versions. Changing bucket, prefix, or configured region starts
a fresh backfill for that destination. A corrupt or missing payload pauses
delivery at that event rather than silently skipping evidence.

Run `sitrails status` or inspect `/api/status` for `s3_forwarding`, including
`pending_events` and `last_error`. Errors expose only the exception class, not
AWS exception text or captured content. Local recording health is separate from
forwarding health. Shutdown finishes the current upload, leaving the rest on disk.
Local purge resets forwarding checkpoints but **does not delete S3 objects**.
Removing local evidence also removes any not-yet-forwarded backlog.

## Optional model file inspection

Sitrails can scan a local `.gguf` model file with
[GGUF Radar](https://github.com/Root0ne/gguf-radar), a static analyzer for hidden
payloads after the final tensor, data hidden in quantized blocks, and
conditional or risky chat-template logic. Install the optional extra:

```sh
uv sync --extra radar
```

For a package installation, add `radar` to the extras you install, for example
`uv tool install --force 'sitrails[tray,s3,radar] @ https://github.com/appatalks/sitrails/archive/refs/heads/main.tar.gz'`.

Open **GGUF Radar** in the main navigation, enter the absolute path to a `.gguf`
file or a folder, and click **Inspect**. The page credits
[Root0ne/gguf-radar](https://github.com/Root0ne/gguf-radar), the MIT-licensed
upstream project. Folder scans discover
`.gguf` files recursively, skip symbolic links inside the folder, and fail
without scanning if discovery cannot be completed or finds more than 10,000
models. A maximum of 100,000 directories can be traversed. The page shows the
number discovered, completed, failed and cancelled, and elapsed time for active
models. The progress bar counts completed models; Radar does not report
individual file progress or a reliable time remaining. The most recent 100
results appear on the page; all recorded results are available as Trails.
Choose 1–64 simultaneous scans (default 4); higher parallelism can consume
substantial CPU, memory, and disk bandwidth.

For SUSPICIOUS or MALICIOUS results, **Review evidence** shows the recorded
structural anomalies, overlay information and template findings when available.
Low-severity template findings are retained and shown in the report but do not
independently change Radar's verdict. For conditional logic findings, it also
shows Radar's candidate trigger literals, required-absent literals, and reported
branch text. These are bounded excerpts,
not the complete condition or proof of a payload or execution.
The same summary is available in the Trail inspector for historical inspections.
Metadata-only mode or the payload size limit can prevent detailed evidence from
being retained; the UI reports that explicitly.

Optionally tick **Link to the selected
Trail** to record a user-asserted `references` relationship from the inspection
to that Trail's latest evidence for each scanned file. A link does not prove the
file served that Trail.

Each scan runs GGUF Radar `scan --json - --no-token` as a separate process
with a fixed argument list, no shell, a two-hour per-file timeout, bounded output, and a
sanitized environment (Hugging Face tokens removed, hub access offline). One
file or folder job can run at a time; **Cancel scan** or recorder shutdown stops
active scans and leaves queued models unscanned. Relative paths and non-`.gguf`
files are rejected; Hugging Face downloads are not supported. GGUF Radar reads
the whole file, so large models can take minutes.

Each completed, failed, or cancelled scan is recorded as an
`inspection.model_file` event (source `gguf_radar`, lane *Recording / other*)
in one Trail per resolved file path, named *Model inspection: FILE*. Rescans
add new events and never rewrite earlier results. The event records the
Radar version, verdict, exit code, a finding summary, file size, and whether
the file's size or modification time changed during the scan. The payload
holds the validated, bounded Radar report and a coverage statement. Evidence
type is *interpreted*: findings are heuristics, not proof of malicious intent,
and a CLEAN verdict is not a safety guarantee. Model behavior, template
execution with real conversations, and unused-token vocabulary rows are not
checked.

Each Sitrails release supports exactly one GGUF Radar version (pinned by the
`radar` extra). If a different version is installed, scanning is disabled
until the supported version is reinstalled. `sitrails update` keeps the extra
when GGUF Radar is installed. Upstream Radar releases arrive through reviewed
dependency-update pull requests that must pass the compatibility tests.

API: `GET /api/model-inspections` returns availability, coverage, and the
current job; `POST /api/model-inspections` with `{"path": "...",
"link_trail_id": "...", "parallelism": 4}` starts a scan (`202`; `400` invalid path, `404`
unknown Trail, `409` busy, `503` unavailable);
`POST /api/model-inspections/cancel` stops the running scan.

## Quick start: passive Copilot capture

For a single-command macOS/Linux installation:

```sh
curl -fsSL https://raw.githubusercontent.com/appatalks/sitrails/main/install.sh | bash
```

The installer installs Astral's `uv` if needed, installs Sitrails from the
current `main` branch, and registers an application launcher. It does not start
the recorder or tray, change VS Code settings, or enable editor content export.
Open **Sitrails** from your application menu/Applications folder when ready, or
run `~/.local/bin/sitrails launch` to start the app in the background. For
both entry points, one action starts the recorder and tray and opens the dashboard;
no separate recorder or tray command is needed. Reopening reuses running instances.

The dashboard opens in a native window when a desktop extra is installed.
Use `sitrails[desktop]` (`uv tool install --upgrade 'sitrails[tray,desktop]'`,
or `uv sync --extra desktop` in a source checkout) if your system already
provides PyGObject or a Qt binding for pywebview. Otherwise install the
self-contained `sitrails[desktop-qt]` extra
(`uv tool install --upgrade 'sitrails[tray,desktop-qt]'`, or
`uv sync --extra desktop-qt`), which bundles the PySide6 (Qt 6) binding and
its WebEngine wheels.
Without either, Sitrails falls back to the system browser and records the
remedy in `launcher.log`.
`sitrails launch --browser` forces the browser. Only one window is hosted per
data directory; a second `sitrails launch` exits quietly. Closing the window
never stops the recorder or tray. External links open in the system browser,
and Trail, rule, and agent-glass exports use the engine's native save dialog.

On macOS, the installer creates `~/Applications/Sitrails.app` with a native app
icon and registers it for application discovery. Search **Sitrails** in Spotlight
or open it from your user Applications folder. Opening the app starts the recorder
in the background if needed, opens the dashboard, and starts the tray when its
dependencies are available. The macOS installer includes those dependencies.
Opening it again reuses the recorder and existing tray rather than adding icons.
App, terminal, and login-started trays share one instance per recorder address on
macOS/Linux. Without tray dependencies, the app still opens the dashboard; install
`sitrails[tray]` to add the icon. Login startup stays opt-in and unchanged.

The tray menu's **Open Sitrails** and **Open alerts** actions use the native
window launcher; they do not open an external browser. If the native window is
unavailable, the tray reports the problem rather than falling back to a browser.
Use `sitrails open` or `sitrails launch --browser` when browser mode is desired.

In the tray menu, **Quit Sitrails** gracefully stops recording and closes the
tray and any open window within roughly half a minute. Active proxy calls block full
shutdown until you retry after they finish. A failed shutdown leaves the tray
available with a failure status. Quitting does not delete evidence or disable
login startup.

For an existing package installation, run `sitrails install-launcher`. From a
source checkout, use `.venv/bin/sitrails install-launcher`. Use `--home` after
`install-launcher` for a custom configuration directory. The launcher uses the
Python installation that created it; reinstall it if that installation moves.
Startup failures appear in a native alert, with diagnostic output in
`launcher.log` inside the configured data directory. Remove the app bundle to
uninstall the macOS launcher; this does not delete evidence or stop a running recorder.

On Linux, the installer adds Sitrails to the application menu with a native icon.
Opening it starts the recorder and tray in the background and opens the dashboard,
without leaving a terminal window open. The launcher is stored in
`${XDG_DATA_HOME:-~/.local/share}/applications/sitrails.desktop`; remove that file
to remove the launcher. The icon is installed under the matching `icons/hicolor`
directory. Use GNOME application search to find **Sitrails**; installation does
not add a shortcut to the desktop or pin the app to the dock.

Open **http://127.0.0.1:8000** and **keep using Copilot normally**. No client
base URL, API key, model configuration, routing changes, or session-path
selection are needed. The model proxy is disabled unless explicitly configured.
**Redacted payload capture is on by default**, including saved message content,
tool arguments/results, and supported model input/output. Earlier metadata-only
records can recover available source payloads without overwriting original evidence.
For local investigation, **Settings > Recording > Redact local audit trails** can
be turned off explicitly. New local content and exports can then contain plaintext
credentials. Detection still uses a sanitized view, S3 forwarding remains redacted,
and source/body/reasoning restrictions still apply. Re-enabling redaction does not
rewrite raw history. See the [privacy disclosure](PRIVACY.md).

Sitrails automatically discovers native VS Code/Insiders workspace sessions
and Copilot SDK sessions under the standard local stores. It watches files
saved within five minutes before startup or changed afterward, including
new sessions and workspaces created while it runs. Untouched older archives
are not imported. When a session is picked up, its existing history is included.

Locations and saved changes are polled on a 60-second interval that backs off
up to five minutes during sustained idle periods, plus scan time; known backlogs
are processed on a two-second cadence. New activity resets the idle backoff.
Newly saved evidence and its alerts may therefore be delayed until the next scan. This is not real-time
network capture or process interception: evidence appears only when Copilot saves
it. The UI displays discovery locations, automatically watched sources, scan
health, and omitted event types. With no recent activity, it shows
**Discovering AI activity**, rather than requiring you to locate files.

For sensitive sessions, add `--metadata-only` to avoid persisting conversation
and tool body content. Raw source files are read, never modified or copied.
Their permissions are not changed. VS Code/SDK retention still controls the
original source; Sitrails retains already imported evidence.

### Desktop tray and login startup

The one-command installer includes tray and S3 forwarding dependencies on macOS
and Linux, including when reinstalling. It does not enable forwarding or change
login-startup preferences. The launcher starts the tray when a graphical session
and a menu-capable backend are available. For other installations, use
`uv tool install --upgrade 'sitrails[tray]'` or `uv sync --extra tray` in a
source checkout, then run `sitrails launch` in a graphical desktop session.

The tray checks open alerts every five seconds and shows those with medium or
higher confidence: **green** means none meet that threshold, **yellow** means
medium-severity alerts, **red** means high-severity alerts, and **gray** means
the recorder or its alert response is unavailable. Green does not guarantee
safety or complete capture. **Open alerts** lets you review findings; resolved
and suppressed alerts do not affect the color. Low-confidence history is
available in Alerts with **All confidence levels** selected. See
[confidence and alert noise](ALERT_RULES.md#confidence-and-alert-noise).

**Quit Sitrails** stops the recorder and tray without deleting evidence or
changing login-startup settings. If requests are active or shutdown fails, the
tray remains open for retry. Shutdown runs outside the tray UI thread; while
pending, the tooltip reports **quitting**, repeated Quit clicks do not send
extra requests, and other menu actions remain available.

In **Settings → Login**, enable **Start Sitrails at login** and save.
Optionally enable **Start tray icon at login** if tray dependencies work. Both
are off by default. Disabling them removes login entries but does not stop the
current recorder or tray.

Login startup uses per-user XDG autostart entries on Linux and LaunchAgents on
macOS. Changes take effect at the next desktop login, need no administrator
privileges, and do not open a browser or install a system-wide service. The
saved Python installation, recorder configuration, and explicit privacy
restrictions are used; keep the installation and configuration directory
available, including source-checkout virtual environments at their original paths.

Linux tray support requires a menu-capable pystray backend (GTK/AppIndicator with
PyGObject). GNOME may also need an AppIndicator extension. The Xorg-only backend
has no tray menu and is unsupported. Missing desktop support is reported without
stopping the recorder. See [pystray's Linux setup](https://pystray.readthedocs.io/en/latest/usage.html#selecting-a-backend).
On Debian/Ubuntu, install `python3-gi`, `gir1.2-gtk-3.0`, and
`gir1.2-ayatanaappindicator3-0.1`; GNOME also needs an enabled AppIndicator
extension, commonly `gnome-shell-extension-appindicator`. Rerun the installer
after adding these prerequisites. It selects Python 3.11+ with GTK bindings and
exposes its system packages to Sitrails, avoiding a PyGObject source build.
Tray diagnostics are in `tray.log` in the data directory.

The launcher checks HTTP readiness separately from capture and forwarding health.
If it reports that the recorder is still starting, the process remains running;
try opening Sitrails again. An exited process is a startup failure. Check
`launcher.log` in the data directory if the recorder does not become ready.

### Set up with your VS Code assistant

Use the [assisted setup prompt](VSCODE_SETUP.md#assisted-setup), or invoke
`/sitrails-setup` with this repository open in a skills-enabled workspace.
The guide covers consent, installation, preserving JSONC settings, both editor
pipelines, and verification. The [setup skill](../.github/skills/sitrails-setup/SKILL.md)
requires permission for settings and lifecycle changes; it must not infer
capture success from configuration alone.

### Coverage, not a universal-capture claim

For product fit and visibility beyond these supported sources, read
[benefits and coverage gaps](BENEFITS_AND_GAPS.md).

| Source | Automatic capture | Important boundary |
|---|---|---|
| Copilot | Saved messages and tool arguments/results | Only what the harness saves; not complete model context |
| EVA | Ordinary SQLite conversations, memory snapshots, explicit origin links | No protected memory, raw model stream, or unrecorded retrieval influence |
| LM Studio | Formatted model inputs and completed outputs across its clients | Requires its running server and `lms`; no per-token output or prediction IDs |
| Other local endpoints | Model-list discovery and visible coverage gaps | **Detection does not capture traffic** |
| Optional proxy | Routed OpenAI-compatible JSON/SSE | Must be explicitly configured |
| Copilot Chat OpenTelemetry | Exported traces, content, and metric points | Local receiver enabled by default; VS Code exporter settings remain explicit |
| System interception | Investigated, not enabled | Privileged helper and HTTPS plaintext handling remain future work |

EVA's default source is `~/.eva/memory.db` (or `EVA_MEMORY_DB` /
`SITRAILS_EVA_DB`). Existing ordinary conversation/memory history is included.
Sitrails opens it query-only, never migrates it, and never reads the protected
vault. Explicit memory-origin links can be followed across Trails in the GUI.

For LM Studio, Sitrails subscribes to its existing `lms log stream --json`
diagnostics on an explicit loopback port. It does **not** start/install its
daemon, alter logging settings, or reroute clients. The source reports complete
formatted outputs, not token deltas. Model/UTC-day grouping does not claim
request pairing. The GUI shows payload policy, source health, omissions, and
**detected but NOT CAPTURED** endpoints. See [system capture](SYSTEM_CAPTURE.md).

### Capture built-in Copilot Chat through OpenTelemetry

Sitrails can receive VS Code's supported Copilot Chat telemetry without
rerouting the model endpoint. Follow [VS Code setup](VSCODE_SETUP.md) for
installation, extension-host and native Agent Host settings, privacy choices,
restart requirements, troubleshooting, and actual-receipt verification.

The local OTLP/HTTP receiver is enabled by default. `--no-otel` or
`SITRAILS_OTEL_ENABLED=false` disables it; explicit `--otel` overrides that
environment opt-out. For releases up to v0.3.2, explicitly enable `--otel`.

Upstream exporter references:
[Agent Host OTel pipeline](https://github.com/microsoft/vscode/blob/main/src/vs/platform/agentHost/OTEL.md)
and [extension-host exporter guide](https://github.com/microsoft/vscode/blob/main/extensions/copilot/docs/monitoring/agent_monitoring.md).

The receiver accepts local OTLP/HTTP JSON or protobuf at `/v1/traces` and
`/v1/metrics`. With content capture enabled in VS Code and payload capture
allowed in Sitrails, traces can include prompts, responses, system instructions,
tool schemas, arguments, and results. Content is redacted before storage, but
may still contain sensitive code or personal data. `--metadata-only` prevents
message and tool content from being persisted; metrics remain metadata.

OTLP exports have a separate 16 MiB batch limit because one export can contain
multiple spans and their content. Set `SITRAILS_OTEL_MAX_BODY_BYTES` to change
it within 1 KiB to 64 MiB, then restart Sitrails. The model/proxy body limit
remains separate. Oversized exports are rejected in full with HTTP 413;
receipt counters do not prove complete capture. Check `/api/status` for each
receiver's effective limit and rejected-batch diagnostics. Rejected content
is not retained for replay.

Saved native Copilot sessions have separate streaming limits: 2 MiB per encoded
JSON string, a 4 MiB parser byte budget per request, and 20,000 request nodes.
New native gap events report `limit_diagnostics` with the limit kind, threshold,
and observed size/count; the byte budget is a parser accounting measure, not the
source file's exact size. Content is omitted for the affected request while
metadata and a gap event remain. Existing gap records without measurements are
not rewritten. Watched-source omissions appear as **Recording with coverage
gaps**, separately from current read/parse/storage errors that degrade recording.
The coverage count describes watched checkpoints, not all historical gap events;
removing a source does not delete its recorded evidence.

This is span-level delivery, not token-by-token streaming. The exporter reports
reasoning-token counts when available but does not guarantee raw visible
thinking text. Sitrails separates explicitly typed reasoning parts only when
**Capture visible Copilot reasoning** is enabled; exported labels alone do not
prove editor visibility. See the [Copilot monitoring guide](https://github.com/microsoft/vscode/blob/main/extensions/copilot/docs/monitoring/agent_monitoring.md).

For nonstandard installations or deliberate history backfill, the optional
`--copilot-sessions "/path/to/chatSessions"` override watches only that directory
(or one SDK session directory containing `events.jsonl`), including all its history.
`sitrails copilot-paths` is a diagnostic listing, not a required setup step.
`--no-discovery` disables automatic discovery; use it with an explicit source
or configured proxy.

## Optional model proxy

```sh
sitrails start --upstream http://127.0.0.1:1234/v1
```

Open **http://127.0.0.1:8000**. Point your application's OpenAI base URL at
**http://127.0.0.1:8000/v1**. Authentication is forwarded to the configured
upstream in memory, never stored. LM Studio needs its local server running.
Ollama can use `http://127.0.0.1:11434/v1`.

For Strata's default endpoint, start Sitrails with
`sitrails start --upstream http://127.0.0.1:8080/v1`, then change the agent or
chat application's base URL from Strata's port to
`http://127.0.0.1:8000/v1`. Sitrails forwards the request to Strata unchanged
while Agent Glass observes the sanitized response stream.

To override the listener, place the global option before the subcommand, for
example `sitrails --port 9000 start --upstream http://127.0.0.1:8080/v1`.

```sh
curl http://127.0.0.1:8000/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"your-loaded-model","messages":[{"role":"user","content":"Hello!"}],"stream":true}'
```

Supported: `POST /v1/chat/completions`, `/v1/completions`, `/v1/embeddings`,
and `GET /v1/models`. JSON and SSE response bytes are forwarded unchanged;
the stored copy is redacted. The Responses API, MCP proxying, independent
filesystem/shell observation, generic log import, and system interception are
**not implemented**.
Supplying `--upstream` enables the optional proxy alongside automatic discovery.
To isolate proxy capture, disable other surfaces with `--no-discovery`,
`--no-eva`, `--no-lmstudio`, and `--no-otel`; use `--copilot-sessions` to restrict
persisted Copilot collection to one source.
Proxy and passive Trails remain separate because no cross-source correlation is assumed.

### Agent Glass

The **Agent Glass** tab mirrors sanitized proxy traffic while requests are in
flight. Each concurrent request has an independent pane labeled with its
`X-Sitrails-Agent` value and model. OpenAI-compatible SSE fragments are
assembled into a readable live view with Context, Input, Tool descriptions,
provider-reported reasoning, and Output sections. Agent Glass also shows
in-progress VS Code Copilot session turns when their session files are updated.
Those are session-reported snapshots, not raw provider traffic; visibility
depends on when VS Code persists each update and may lag behind its UI. For
Copilot, enable **Capture visible Copilot reasoning** in Settings to retain
serialized native `thinking` parts and SDK `think` tool output in both the
Trail and Agent Glass. This is provider-reported output, not access to
unexposed model state.

The default presentation uses dark terminal-style panes without raw event
envelopes or transport metadata. Each turn's **Tools** section includes available
call IDs, status, structured arguments, captured file/command context, and results
or errors. SDK tool events and OTEL spans include start/completion timestamps and
duration when both endpoints are available. Native VS Code snapshots show their
reported time and explicitly distinguish session-snapshot or turn-completion
timestamps from an unknown execution time. Proxy tool calls are marked as
requested: a model requesting a tool is not evidence that the tool executed.
These details are redacted, require content capture, and are included in
**Save JSONL** exports. Missing source details are not inferred.
Sequential requests from the same agent/model/path continue as turns in one
pane for up to 15 minutes. Concurrent unidentified requests remain separate.
For deterministic grouping across model changes or concurrency, clients should
send a stable `X-Sitrails-Agent` or `X-Sitrails-Trail-ID` header.

Terminals stay in first-seen order rather than moving when another event
arrives or a request completes. New streams append at the end, and updates
do not change the current page. **Clear completed** removes completed streams
from the recorder's in-memory Agent Glass buffer, so they stay cleared after
refreshing the page. Active streams and recorded Trails/payloads are preserved.
New activity can create a fresh pane for a cleared stream. This is not a local
evidence purge, and cleared buffered streams are no longer available to Save JSONL.

Titles prefer an explicit client label such as `X-Sitrails-Agent`; otherwise,
they use the first nonblank line of the first captured user request, after
redaction, capped at 64 characters. That title stays fixed for the buffered
session, with its source shown beneath it. System instructions and assistant
output are not used to name terminals. Without captured input, the source
label or a stable short session identifier is shown instead of page-based
`agent-03` numbering. Titles appear in saved Agent Glass JSONL headers too.

The Agent Glass live buffer is bounded and exists only in memory. **Save JSONL**
downloads one buffered session through the browser; no extra server-side log
file is created automatically. The browser retains at most 64 live, 64
completed, and 64 unavailable previews, with at most 20 turns and 256 KiB of
serialized turn data per preview. Older content and oversized fields are
truncated visibly. When the live-preview limit is reached, the oldest preview
is retired and coverage is marked incomplete; a retired or unavailable preview
is not proof that the underlying activity stopped. A server preview can track
up to 1,024 distinct snapshot keys; after that, new keys are omitted and the
preview is marked incomplete, though tracked keys can still update. Server
previews also track at most 256 active requests each; exceeding that limit
retires and replaces the preview without interrupting capture. SDK previews
retain at most 256 tools and 256 KiB of serialized tool context, or less if the
session byte limit is smaller; older context may be omitted and truncation is
shown. These limits are not a process-wide memory cap. Saved Trail evidence
remains subject to its separate capture and retention settings.
Copilot session evidence is also imported into its durable Trail, subject to
redaction and the capture-content setting.
Durable Trail payloads omit reasoning by default. The separate Copilot
reasoning setting opts into serialized native `thinking` parts and SDK
`think`-tool text only; hidden internal reasoning is never inferred. External
Copilot sessions that persist metadata only cannot provide body content.
Agent Glass content is unavailable in metadata-only mode.

## Trails and inspection

For proxy traffic, each request starts a new Trail without context. Set `X-Sitrails-Trail-ID` to
a UUID to group multiple calls, including concurrent calls and later resumptions.
The response supplies this header when none was provided. It is not forwarded.
Optional `X-Sitrails-Agent` supplies a display label. A valid version-00 W3C
`traceparent` is preserved, but does not implicitly group Trails.

The UI provides a chronological Trail list, timeline, relationship graph,
event inspector, redaction counts, and JSON export. Search supports plain text
and exact `model:`, `agent:`, `tool:`, `status:`, `after:`, `before:` filters.
Dates are UTC ISO-8601 (a date alone means midnight). Unsupported or malformed
filters return a visible error rather than quietly matching everything.
Text search covers event metadata and the first 64 KiB of each sanitized
payload. It is not yet a full-content search index.

The **Common searches** dropdown offers 20 editable Trail searches: last
15 minutes, 24 hours, or 7 days; in-progress, completed, failed, or cancelled
Trails; failures in the last 24 hours; conversations/model calls, memory
snapshots, or capture issues; Copilot Chat telemetry, saved Copilot sessions,
EVA, LM Studio, or proxied traffic; recorded tool activity; and testing,
commit, or timeout mentions.

Selecting a preset runs it immediately, replaces the search text, clears the
Trail source/status/type/model/agent filters and time window, restores
recent-activity sorting, and returns to the first page. The query remains
visible and editable. Recent presets use `after:` and the Trail's **last
activity**, not individual event times; use the time-window controls for
event-level bounds. Workflow mentions search names and recorded evidence, not
independently observed execution. Presets do not alter saved preferences or
delete evidence.

### Finding and following Trails

Trail names use the first nonblank line of the earliest recorded user input,
after redaction, capped at 120 characters. Leading runtime datetime wrappers and
Markdown heading markers are removed; no AI naming call is made. Proxy names
use the first user message (including text parts), or legacy prompt/input text.
Memory snapshots use a clearly prefixed `Memory:` excerpt. If content is absent,
the name falls back to agent and short Trail ID; metadata-only mode does not
persist raw prompt text just to create names.

Existing stored Trails receive names during the schema-3 migration. Later
requests do not replace the first-input name. The detail view links to the
evidence used for naming, retains the model as secondary information, numbers
steps, and offers **Previous Trail** after following links or changing Trails.

Use the source, status, and type dropdowns; expand **More filters** for model and
agent. Filters combine with text/exact search and remain selected on refresh.
Sorting applies across the full result set before pagination: recently active,
newest/oldest started, name A-Z/Z-A, most evidence, and longest recorded activity
window. An activity window is not model-generation latency. **Reset** clears
filters and restores recent activity order.

Trail cards include colored activity icons: a database for memory snapshots,
a warning triangle for capture issues, and source-specific icons for Copilot,
EVA, LM Studio, and proxied calls. Other tool-bearing Trails use a wrench;
other recorded activity uses a conversation icon. The icons describe recorded
Trail types and sources, not independently verified tool execution. Text labels
and status badges remain available alongside the icons.

### Focused navigation: no growing page

The application is a fixed-height workspace. Trail list, activity, and inspector
scroll independently, while their controls stay visible. On narrow screens,
switch between **Trails**, **Activity**, and **Inspector** rather than scrolling
through all three.

On desktop, drag the divider beside the Trails list or Event inspector to
resize it. Focus a divider and use Left/Right arrows (Shift for larger steps),
Home/End for its width limits, or Enter to reset its default width. Double-click
also resets that divider. Widths are remembered in this browser, not in the
recorder's saved preferences; they are constrained to keep the center activity
panel usable when the window narrows. Mobile layouts hide the dividers and
continue using panel switching.

Timeline pages replace one another (25 events by default), never accumulate.
Use **First**, **Latest**, an event-number jump, or a time jump to move directly.
Search within a Trail, filter by activity/status, or select a turn. **Locate this
step** opens a linked event's context without paging through intervening records.
Its context may use all times while the Trail-list window stays unchanged.

Relationships are activity columns: **Inputs → Model/agent → Tools →
Memory/artifacts/other**. They share the selected turn and bounded event page.
Selecting a card highlights linked records on that page and exposes explicit
evidence links. Request/turn IDs are used when available; otherwise chronological
grouping is labeled as a display aid, **not proof of causation**.

Recording-detail events (payload recovery, coverage notices, session and
internal-turn lifecycle) are hidden by default in the focused view. Enable
**Recording details** to inspect them; raw events and exports remain unchanged.

### Time windows

Use an exact From/To interval or a rolling relative range:
`-15m`, `-24h`, `-5d`, `-36w`, `-1y` (also other positive amounts).
Minutes/hours/days/weeks are fixed elapsed durations; years are UTC calendar
years, with February 29 clamped to February 28 where needed. Intervals include
their start and exclude their end. Invalid or reversed ranges produce an error.

The visible time window matches **events inside Trails**, not only a Trail's
latest timestamp, so long sessions remain discoverable. Times are source-event
times, which may be reported rather than independently observed. Display defaults
to local time; Settings can select UTC. Date-time controls use that display zone.
Exact search `after:` / `before:` accepts relative ranges too and retains its
documented last-activity semantics.

### Settings

Open Settings from the sidebar or the top-bar button. Both open the same
full-page view at `/#settings`; it is also available in the mobile section menu.
Browser back/forward navigation and refreshing the page preserve the selected
app section. Within Settings, use the Display, Recording, Updates, Login,
Forwarding, Service, and Storage tabs; arrow keys, Home, and End also navigate
the tabs. Switching tabs preserves unsaved edits while Settings stays open.
Saving display or recording preferences keeps Settings open and saves both
groups. Forwarding and Service share startup changes and their save/restart
controls. Leaving Settings reloads saved values the next time it opens; refreshing
starts on Display, except that a newly reported purge result opens Storage.

**Updates > Check for updates** contacts GitHub only when clicked and compares the running
version with the latest stable release. It shows the release link, an update
command when needed, or a visible failure if the check cannot complete. It never
installs software or restarts the recorder automatically; no recorded activity
is sent. Run `sitrails update` to install a newer release, then restart Sitrails.

The Settings menu persists preferences in the local recorder database:
refresh paused/5/10/30 seconds, 25/50/100 events per page, local/UTC display,
default timeline/activity-columns view, default relative window, and recording
detail visibility. Payload recording and passive Copilot/EVA/LM Studio collectors
can also be enabled/disabled. Existing evidence is never deleted by these switches.

Capture-policy changes wait for idle proxy activity and close/drain subscriptions
before replacing collectors. Existing evidence is retained.

Turn off **Recording > Retain audit trails** to keep new Trails, payloads, alerts,
and review state in memory until recorder shutdown. Trails and Monitoring combine
saved and temporary evidence; labels distinguish saved, temporary, and mixed Trails.
The top bar shows **TEMPORARY TRAILS** and the budget banner reports usage and
evictions. The configurable **Temporary Trail budget** defaults to 256 MiB. The
oldest completed Trails are evicted first, followed by active Trails if necessary.
The budget covers retained storage, not total process memory or transient buffers.

Existing history is not removed; use the separate confirmed local purge when needed.
S3 forwarding can send previously saved backlog, but never new temporary evidence.
Saved alert backlog is paused while retention is off; new temporary activity remains
inspected. Temporary history is not promoted when retention is re-enabled and may
be exported explicitly. Source checkpoints can remain on disk. OS swap and crash
dumps can contain memory, and source working state and Agent Glass buffers have
separate bounds. See [privacy](PRIVACY.md) for the full storage disclosure.

**Service configuration** edits the upstream URL, recorder and LM Studio ports,
data/session/EVA paths, payload size limit, proxy timeout/concurrency, and capture
source permissions. **Save startup changes** persists a pending configuration;
it does not change the running recorder. **Discard pending changes** restores the
active configuration. **Save and restart** saves current edits and shows a confirmation,
gracefully stops collectors and the listener, and reconnects the browser. Active
proxy requests block restart; retry when they finish. Embedded launches without
managed restart display manual restart guidance instead.

**Storage > Purge local logs...** opens a confirmation before permanently
removing all local Trails, events, relationships, and captured payloads. Cancel
leaves evidence unchanged. Confirming briefly stops the recorder, runs the purge,
restarts capture with a fresh boundary, and returns to Settings with removal
counts or an error. Settings, credentials, original source logs, and uploaded S3
objects are preserved. No backup is created. Apply pending startup changes and
wait for active proxy requests to finish before purging. Embedded launches must
use the stopped-recorder CLI procedure below instead.

Explicit privacy restrictions still take precedence: `--metadata-only`,
`--passive-only`, `--no-otel`, `--no-discovery`, `--no-eva`, `--no-lmstudio`, and
explicitly false matching environment options cannot be enabled through the GUI.
Relaunch without those restrictions to unlock them. Source permissions do not
automatically enable previously disabled recording preferences.

Configuration is written atomically with private permissions to `startup.json`
inside the original launch data directory. Subsequent `sitrails start` launches
using that directory load saved settings ahead of ordinary CLI/environment
defaults, while explicit privacy restrictions remain enforced. Keep using that
original launch directory even after changing the storage location. To return to
CLI/environment-only configuration, stop Sitrails and remove that configuration
file. Changing the data directory requires a new empty directory and starts a
separate store; it does not migrate evidence. Changing the recorder port requires
updating client and OTLP exporter addresses. Public binding, permissive CORS, and
privileged interception remain unavailable.

### Monitoring

Open **Monitoring** in the sidebar or the top-bar section selector. The dashboard
shows the same time-window controls as Trails: exact From/To bounds, a rolling
relative range, and quick presets including All. Apply a window directly on
either tab; the selection carries over when switching between them. Date-time
inputs use the local/UTC display zone selected in Settings. The dashboard provides:

- reported input/output/total tokens, usage coverage, and missing-data counts;
- recorded response/model/Trail activity;
- time-bucket trend graphs and model-share donut charts;
- per-model/provider usage and estimated USD cost, with pricing basis;
- source filtering and drill-through to recorded Trails.

**Missing token counts or prices are unavailable, not zero.** Recorded responses
are not guaranteed to equal inference calls. Known source request/API-call IDs
deduplicate revisions/metadata receipts; recovered payload events are excluded.
Independent capture sources may overlap, so source filters matter. EVA's ordinary
word-count `TokenEstimate` is deliberately not counted as billable model tokens.
Copilot subscription checkpoints are cumulative session units, not token counts
or per-window dollar spend.

For Copilot OTLP, responses and token receipts from the same chat span count
as one usage observation. This also corrects coverage for previously stored
OTLP records without rewriting evidence. Chat spans without message content
still count as recorded calls; missing counters remain unavailable. Agent
orchestration totals and cumulative metric snapshots are not added to chat
token totals. The model table shows input/output coverage, token reports, and
priced observations with explicit denominators.

**Pricing & overrides** contains an offline, dated snapshot of verified official
[OpenAI](https://developers.openai.com/api/docs/pricing) and
[Anthropic](https://platform.claude.com/docs/en/about-claude/pricing) standard text
rates, with source links. Direct-provider estimates require provider/model
identity. For Copilot, verified exact model names and explicitly verified
aliases (including `gpt-4o-mini-2024-07-18`) can use **API-equivalent** rates;
the rate basis names the provider/model and explicitly says this is **not
Copilot billing**. Unknown model names are not guessed from prefixes. Exact
locally configured model rates override the catalog; Copilot-specific overrides
take priority for Copilot access, and explicit zero is a free rate.

Estimates require a usable token breakdown. Supported cached-input/cache-write
counts use their matching rates; unknown pricing modes remain unpriced. Bundled
estimates conservatively support up to 200,000 reported input tokens—this is a
Sitrails support boundary, not a universal provider threshold. Batch/priority,
tools, audio/images, regional adjustments, subscriptions, and historical invoices
are outside these estimates. Rates are not automatically refreshed from the
internet, and monitoring sends no recorded data to pricing providers.

Cached-input and reasoning-token counts are displayed when reported and are
already included in input/output totals; reasoning tokens are never added a
second time. Cache-creation counts with no reported pricing duration remain
unpriced. Missing token reports, invalid counters, unsupported service tiers,
and unmatched rates are distinguished in coverage and rate-basis explanations.
Partial aggregate USD values cover only priced observations, not all activity.

**Cumulative session usage** is a separate table populated from saved Copilot
SDK `session.shutdown.modelMetrics` snapshots. Only the latest snapshot per
session/model within the selected window is used; repeated or growing snapshots
are not added together. Totals can be combined across distinct sessions, with
the contributing session count shown. Input/output, request counts, and cache
or reasoning counters are shown when reported, including in metadata-only mode.

These values cover each whole session up to its snapshot, **not usage during
the selected time window**. They do not fill the per-call table or enter the
charts, headline token/cost totals, or usage-coverage denominator. Active sessions
may not emit a saved shutdown snapshot until their lifecycle ends or changes.
Unknown counters remain unavailable; cumulative costs remain unpriced because
per-call pricing/context details are not available. Ambiguous `requests.cost`
values are not treated as USD. Existing eligible session logs can supply past
snapshots when reread by the updated collector; previously omitted fields cannot
be recovered from stored message events alone.

Monitoring separates three evidence categories: **Reported per-call usage
evidence**, **Cumulative session usage**, and **Activity without token reports**.
The first contains models with at least one usable reported counter and shows
source labels and coverage for the reported subset. A partial report can show
an output count while its input remains **Not reported by source**. Records
with no usable counters are listed separately, including source-specific counts
and invalid-report explanations. They are not additional calls.

Missing pricing is distinguished from missing tokens: **No verified pricing
rate**, **Needs input/output breakdown**, or unsupported pricing details.
**No cumulative snapshot in this window** means the filter did not select a
saved snapshot; it does not imply a zero session total. Waiting cannot recreate
missing per-call counters.

Recording transparency and `/api/status` expose accepted and rejected OTLP
batch counts for traces and metrics, plus the last payload-free rejection
reason. Known format, body-limit, and storage failures are counted. These
transient diagnostics reset on recorder restart; accepted batches can contain
auxiliary activity or no spans, so they do not prove selected-model coverage.
Zero received/rejected counts also do not prove that an exporter is correctly
configured or sending traffic.

For native VS Code sessions, enable **Observe VS Code numeric usage metadata**
in Settings to collect the host's retained numeric usage. This is opt-in,
read-only, and works with payload capture off. It does not depend on parsing
an increasingly large SDK event archive.

**Reported turn usage · numeric metadata** shows whole-turn model totals and
a separate reported Copilot-credit ledger. It does not use the latest-call
context snapshot as a whole-turn total. Credits are provider-reported units,
scaled from nano-AIU, not USD; the amount covers the inclusive turn across
models/agents, not each model row. Receipt observation times drive this section's
window filter because the source usage table has no per-row call timestamp.
Exact SDK IDs can link a receipt to its recorded input when available.

The original **per-call** and **cumulative session** tables remain separate.
Some sessions can have reliable turn totals but no replayable per-call usage
events, because live SDK usage notifications are ephemeral.

For the large-log limit, see [resumable SDK ingestion](ADAPTERS.md#resumable-sdk-jsonl-ingestion)
and [native checkpoint/replay](ADAPTERS.md#native-snapshot-and-mutation-checkpointreplay).
The cap is not being raised again. The current reader rejects already oversized
files before loading them; the planned replacement tails complete SDK records
with durable cursors and bounded batches.

Charts render locally with accessible SVG, with no external chart service.
Usage monitoring scans at most 50,000 candidate metadata records and exposes its limits
instead of silently truncating totals. `/api/monitoring` accepts `after`, `before`,
`source`, `model`, and `bucket`; `/api/pricing` reads/writes local rate overrides.
The separate URLs tab reads a paginated, capture-time index of new events rather
than scanning history. Its `/api/monitoring/urls` endpoint accepts the same time
and source filters and an `offset`. Existing events are not backfilled, and the
view reports events that exceeded per-event indexing limits. This index uses
schema 6, which older releases may not open.
Model rows distinguish the reported or structured model provider from the access
channel (for example, a local LM Studio model reached through Copilot ACP).
Unreported underlying providers remain unknown rather than being inferred from
model names.

## Command-line and API reference

For a trusted local agent to list findings, inspect linked evidence and mark
individual alerts reviewed, see the [local alert-review API](ALERT_REVIEW_API.md).
The UI's **Mark reviewed** action is `PUT /api/alerts/{alert_id}` with
`{"action":"acknowledged"}`. This uses the existing loopback API, not a hosted
service or a new remotely accessible listener.

```sh
sitrails status
sitrails trails --query 'model:my-model status:ok'
sitrails trails --source eva_sqlite --type activity --sort name --order asc
sitrails trails --after=-15m --before=now
sitrails inspect TRAIL_UUID
sitrails inspect TRAIL_UUID --offset 100 --limit 100
sitrails export TRAIL_UUID > trail.json
sitrails open
sitrails doctor
sitrails version
sitrails update --check
sitrails update
```

The list API accepts `sort`, `order`, `source`, `status`, `trail_type`, `model`,
and `agent` alongside `q`, `limit`, and `offset`. `/api/trails/facets` supplies
recorded metadata choices (up to 200 per field, with a truncation flag).
Exact search also supports `source:` and `type:activity|memory|issues`.
Time-window API fields are `after` and `before`. Focused event retrieval supports
`q`, `lane`, `status`, `turn`, `after`, `before`, `at`, `locate`, `include_details`,
and `order=time`. `/api/trails/{id}/turns` returns bounded navigation groups.
`GET` / `PUT /api/settings` reads/applies validated local preferences.
Display settings include light, dark, and system-matched themes. The selected
theme is stored locally with the other workspace preferences.

Running `sitrails` with no subcommand is equivalent to `sitrails start`. It runs
in the foreground: Ctrl-C stops it. There is intentionally no daemon or ambiguous
`stop` command. `doctor` checks storage, database integrity, and upstream
reachability; a missing upstream is diagnosed, never simulated. In passive-only
mode, `doctor` does not require or contact a model server.

`update --check` explicitly contacts the GitHub Releases API and reports the
latest stable release without changing the installation. `update` installs that
release through `uv tool install`; it never updates silently in the background.
The updater accepts only stable `vMAJOR.MINOR.PATCH` release tags and installs
from GitHub source archives, avoiding Git object-format compatibility issues.

## Configuration and privacy

| Environment variable | Default | Meaning |
|---|---|---|
| `SITRAILS_UPSTREAM` | unset | Set a fixed upstream base URL to enable the optional proxy |
| `SITRAILS_PORT` | `8000` | Loopback listener |
| `SITRAILS_HOME` | `~/.sitrails` | Private database and objects |
| `SITRAILS_MAX_BODY_BYTES` | `2097152` | Model/proxy request limit and response capture limit |
| `SITRAILS_MAX_SESSION_BYTES` | `268435456` | Maximum bytes read per Copilot/CLI session file and decompressed Codex rollout |
| `SITRAILS_MAX_SESSION_AGE_DAYS` | `5` | Maximum last-write age for session files included in ingestion |
| `SITRAILS_PI_LIVE_CORRELATION_LIMIT` | `1024` | Maximum saved assistant entries retained for Pi live correlation |
| `SITRAILS_PI_LIVE_WARNINGS` | `true` | Set to `false` in Pi's environment to suppress Sitrails Pi extension warnings; capture behavior is unchanged |
| `SITRAILS_OTEL_MAX_BODY_BYTES` | `16777216` | OTLP trace/metric export batch limit; 1 KiB to 64 MiB |
| `SITRAILS_TIMEOUT_SECONDS` | `120` | Upstream inactivity timeout |
| `SITRAILS_MAX_CONCURRENT` | `16` | Maximum simultaneous proxy calls |
| `SITRAILS_CAPTURE_CONTENT` | `true` | Set `false` for metadata-only capture |
| `SITRAILS_OTEL_ENABLED` | `true` | Loopback OTLP/HTTP traces and metrics; set `false` or use `--no-otel` to disable, `--otel` to explicitly enable |
| `SITRAILS_COPILOT_SESSIONS` | unset | Explicit read-only session directory |
| `SITRAILS_PROXY_ENABLED` | `false` unless upstream set | Explicit proxy override |
| `SITRAILS_COPILOT_AUTO_DISCOVER` | `true` | Discover supported recently active session stores |
| `SITRAILS_CAPTURE_EVA` | `true` | Read ordinary EVA conversation/memory evidence |
| `SITRAILS_EVA_DB` | `EVA_MEMORY_DB` or `~/.eva/memory.db` | Ordinary EVA SQLite source |
| `SITRAILS_CAPTURE_LMSTUDIO` | `true` | Subscribe to diagnostics and inspect known local endpoints |
| `SITRAILS_LMSTUDIO_PORT` | `1234` | Explicit local LM Studio port |

`--no-eva` and `--no-lmstudio` disable those collectors. `--no-discovery`
disables broad Copilot discovery; `--no-otel` disables the local OTLP receiver.
At least one capture surface must remain enabled.

HTTP upstreams must be loopback; remote upstreams require HTTPS and explicit
configuration. Remote URLs send the client's traffic to that endpoint; Sitrails
does not send telemetry. A base URL may include `/v1`, or omit it.
If the proxy is explicitly enabled without an upstream URL, its fallback is
`http://127.0.0.1:1234/v1`. Default passive operation never contacts it.

**Redaction is best-effort, not a guarantee that arbitrary text is secret-free.**
Prompts and outputs remain sensitive even after filtering. For sensitive work,
use metadata-only mode. Oversized response captures are omitted entirely while
forwarding continues. Hidden reasoning fields are excluded from persistence.
No request/response headers are persisted.
Neither native VS Code snapshots/mutation logs nor SDK archives have a
whole-file size cap. Native documents use bounded streaming projection and
checkpoint/replay; SDK `events.jsonl` files use resumable tailing: up to
8 MiB of record data, 256 records, and 1000 normalized events per poll, with a
one-second budget checked between records. SDK records over 2 MiB are drained
in bounded chunks with visible capture-gap evidence; later valid records are
still collected. There is no whole-file SDK archive size cap.
Native processing also uses an 8 MiB per-poll input budget, small input chunks,
and bounded request/value projections. Resume tables are optional additions
to core schema 4, so they do not force a schema-5 upgrade.
Events exceeding the body capture limit omit their payload. Unsupported schemas,
malformed complete records, and unreadable files degrade the collector visibly;
unfinished ordinary JSONL tails wait for the writer. Restart, truncation,
rotation, and compaction preserve immutable evidence through deduplication.
See [the supported session formats, recovery behavior, and limits](ADAPTERS.md).

There is no automatic retention deletion. Storage grows with usage.
To permanently clear recorded evidence and captured payloads without deleting
settings or source archives, use **Settings > Storage > Purge local logs...**
and confirm. Alternatively, stop the app and run:

```sh
sitrails purge --confirm
```

Use `--home /path/to/private/store` for a non-default store. No backup is created.
The purge reclaims SQLite space and starts a fresh recording epoch; current
readers do not re-import pre-purge evidence. Older releases can open schema 4
but do not honor this new epoch. Exports remain potentially sensitive.

## Development and architecture

Sitrails follows [Semantic Versioning](https://semver.org/). Before 1.0, minor
versions may include breaking changes and patch versions remain backward
compatible. Releases use stable `vMAJOR.MINOR.PATCH` tags. To release, update
`__version__` in `src/sitrails/__init__.py`, commit the change, and push the
matching tag. The release workflow verifies the tag, runs validation, builds
the distributions, and publishes the GitHub release used by `sitrails update`.

```sh
uv sync --locked
uv run pytest
uv run ruff check .
uv run mypy
uv build
```

See [architecture](ARCHITECTURE.md), [event model](EVENT_MODEL.md),
[privacy](PRIVACY.md), [security](SECURITY.md),
[adapters](ADAPTERS.md), [development](DEVELOPMENT.md), and
[decisions](adr/001-foundation.md). MIT licensed.
