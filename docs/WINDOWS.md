# Windows Setup

Sitrails runs natively on Windows with Python 3.11 or newer. WSL is not required.
Install [uv](https://docs.astral.sh/uv/getting-started/installation/) first.
Installation is per-user and requires no administrator access.

## Installation

Review [install.ps1](../install.ps1), then run it from a checkout in PowerShell:

```powershell
.\install.ps1
```

The installer installs the current `main` branch, including tray and S3
dependencies, and adds Sitrails to the current user's Start menu. It does not
start a recorder, enable login startup, configure S3, or change VS Code settings.
It does not modify PATH. Use the full executable path printed by the installer
if `sitrails` is not already on PATH.

To test an unpublished checkout instead of `main`, install it directly:

```powershell
uv tool install --force ".[tray,s3]"
& "$env:USERPROFILE\.local\bin\sitrails.exe" install-launcher
```

If local policy prevents PowerShell scripts, use the direct `uv tool install`
command above. Do not bypass organization-managed execution policies.

## Starting And Stopping

Open Sitrails from the Start menu or run:

```powershell
& "$env:USERPROFILE\.local\bin\sitrails.exe" launch
```

The launcher starts the recorder in the background, starts the native tray when
available, and opens the dashboard at `http://127.0.0.1:8000` by default. Reopening
it reuses the existing recorder and tray. The tray's **Quit Sitrails** command
requests a graceful recorder shutdown; it does not kill unrelated processes.

For a foreground recorder with an explicit privacy choice:

```powershell
& "$env:USERPROFILE\.local\bin\sitrails.exe" start --metadata-only
```

Stop a foreground recorder with Ctrl+C. The desktop launcher writes startup
diagnostics to `launcher.log` in the configured evidence directory.

## Windows Integration

The default evidence directory is `%USERPROFILE%\.sitrails`. Managed storage
directories and files use protected Windows ACLs granting access to the owner,
SYSTEM, and administrators. Use an NTFS location that supports these ACLs; an
ACL failure stops storage rather than silently falling back to shared access.
Managed data directories reject symlinks and directory reparse points such as
junctions. Windows launcher installation also rejects a linked configuration
home before writing, including when startup settings already exist. Lock-file
preparation failures preserve their error; only an actual lock conflict is
reported as another running recorder.
`sitrails doctor` does not independently audit ACLs; inspect access with `icacls`.

The Start menu entry is a native `Sitrails.lnk` shortcut under
`%APPDATA%\Microsoft\Windows\Start Menu\Programs`. Find it in **All apps** or
search for **Sitrails**; installation does not pin it automatically. Registration
uses PowerShell and the native Windows shortcut COM interface. Reinstallation
replaces only a Sitrails-managed shortcut and removes the old managed `.vbs`
Start menu launcher, without changing startup settings.
The shortcut uses the packaged road-to-skyline icon, copied into the private
configuration directory as `sitrails.ico`. A copy of `Sitrails.lnk` on your
Windows Desktop uses the same artwork and launch configuration.

Optional login entries remain UTF-16 `.vbs` launchers in the `Startup` directory.
**Settings > Startup** can enable or remove the separate recorder/tray entries.
Windows Script Host and VBScript must be available and permitted by local policy
for login entries. No system service, registry Run key, or scheduled task is
installed.

Saved-session discovery uses the native Stable and Insiders stores under
`%APPDATA%`. Follow the [VS Code setup guide](VSCODE_SETUP.md) for optional OTLP
export and privacy verification. A recorder inside WSL or a remote/container
session has a different filesystem and loopback interface; use same-host capture
instead of exposing the recorder publicly.