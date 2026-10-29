# Sitrails

**AI audit logging and threat detection, on your workstation.**

Sitrails turns recorded AI activity into searchable audit trails. See what your
agents were given, what they returned, and what tool activity was reported,
with evidence you can inspect.

**Local-first · Open source · No accounts · No telemetry**

[Get started](#get-started) · [Documentation](docs/README.md) · [Latest release](https://github.com/appatalks/sitrails/releases/latest)

![Sitrails product vision](docs/assets/sitrails-splash-at.png)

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

Install Sitrails on macOS or Linux with one command:

```sh
curl -fsSL https://raw.githubusercontent.com/appatalks/sitrails/main/install.sh | bash
```

Installation does not start the recorder or tray. Open **Sitrails** from your
application menu on Linux or your user Applications folder/Spotlight on macOS.
The launcher opens the dashboard and starts the recorder and tray in the
background without a terminal window. You can also run `~/.local/bin/sitrails launch`.
That single command starts both the recorder and tray and opens the dashboard;
there is no need to run separate start or tray commands. Opening it again reuses
the running recorder and tray.

Open **http://127.0.0.1:8000**, keep the recorder running, and continue using
your AI tools. For assisted setup and optional Copilot content export, follow
the [VS Code setup guide](docs/VSCODE_SETUP.md). Review
[benefits and coverage gaps](docs/BENEFITS_AND_GAPS.md) before relying on capture.

The desktop launcher checks lightweight HTTP readiness separately from detailed
capture and forwarding health. If it reports that the recorder is still starting,
the background process remains running; try opening Sitrails again in a moment.
An exited process is reported as a startup failure. Check `launcher.log` in the
data directory if the recorder does not become ready.

### Desktop tray

The one-command installer includes tray and S3 forwarding dependencies on macOS
and Linux, so reinstalling preserves support for saved forwarding settings. It
does not enable forwarding, start anything, or change login-startup preferences.
Opening the app launcher starts the tray when a graphical session and a
menu-capable backend are available.

For other installations, install optional tray support with
`uv tool install --upgrade 'sitrails[tray]'`
(or `uv sync --extra tray` for a source checkout). Run `sitrails launch` in your
graphical desktop session to start the recorder, tray, and dashboard together.

The icon polls every five seconds and considers open alerts with medium or higher
confidence: **green** means none meet that threshold, **yellow** means medium-severity
alerts, and **red** means high-severity alerts. **Gray** means the
recorder is unreachable or its alert response could not be read. Green is not a
guarantee of safety or complete capture coverage.

Choose **Open alerts** from the tray menu to review and acknowledge findings.
The icon returns to green once no open alerts meet its confidence threshold;
other qualifying findings keep their severity color. Low-confidence history is
available in Alerts with **All confidence levels** selected. Resolved and suppressed
alerts do not affect the color. See [confidence and alert noise](docs/ALERT_RULES.md#confidence-and-alert-noise).
**Quit Sitrails** cleanly stops the recorder and tray without deleting evidence. If model requests are
active or shutdown fails, the tray stays open so you can retry. Quitting does
not change your login-startup preferences.
The shutdown request runs outside the tray UI thread. While it is pending, the
tooltip reports **quitting** and repeated Quit clicks do not send extra requests.
Other menu actions remain available; failed requests return to the retryable state.

### Start at login

In **Settings → Login startup**, enable **Start Sitrails at login** and save login
settings. Optionally enable **Start tray icon at login** when that installation
has working tray dependencies. Both options are off by default. Disable and save
to remove the login entries; this does not stop the current recorder or tray.

Login startup uses per-user XDG autostart entries on Linux and LaunchAgents on
macOS. Changes apply at the next desktop login, not immediately, and need no
administrator privileges. It launches the Python installation that saved the
setting, using the saved recorder configuration and explicit privacy restrictions.
Keep that installation and configuration directory available. Source-checkout
virtual environments must remain at their original paths. No system-wide service
is installed, and a browser window is not opened automatically.

Linux requires desktop tray support and a menu-capable pystray backend
(GTK/AppIndicator with PyGObject available to the Python environment). GNOME may
also require an AppIndicator extension. The Xorg-only backend has no tray menu
and is not supported. Missing desktop support is reported without stopping the
recorder. See [pystray's Linux setup](https://pystray.readthedocs.io/en/latest/usage.html#selecting-a-backend).

On Debian/Ubuntu, install `python3-gi`, `gir1.2-gtk-3.0`, and
`gir1.2-ayatanaappindicator3-0.1` using your system package manager. GNOME also
needs an enabled AppIndicator extension (commonly packaged as
`gnome-shell-extension-appindicator`). Rerun the installer after adding these
prerequisites. It selects a Python 3.11+ interpreter with GTK bindings and exposes
its system packages to the Sitrails environment, avoiding a PyGObject source build.
Tray diagnostics are saved in `tray.log` in the Sitrails data directory.

## Your data, your control

Evidence stays on your workstation unless you explicitly enable optional S3
forwarding. Review recording settings and purge local logs when needed.
Redaction is best-effort; recorded evidence can still be sensitive.
Local redaction can be disabled explicitly in Settings for investigation; local
records and exports can then contain plaintext credentials. S3 forwarding still
sanitizes its own copy. See the [privacy disclosure](docs/PRIVACY.md).

## Documentation

[Benefits and gaps](docs/BENEFITS_AND_GAPS.md) · [VS Code setup](docs/VSCODE_SETUP.md) · [Technical reference](docs/TECHNICAL_GUIDE.md) · [Alert rules](docs/ALERT_RULES.md) · [Privacy](docs/PRIVACY.md) · [All docs](docs/README.md)

[Report an issue](https://github.com/appatalks/sitrails/issues) · [Contribute](docs/DEVELOPMENT.md) · [MIT license](LICENSE)
