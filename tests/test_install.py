from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import httpx
import pytest


def test_packaged_app_icon_formats():
    from importlib.resources import files
    from io import BytesIO

    image = pytest.importorskip("PIL.Image")
    assets = files("sitrails").joinpath("assets")
    with image.open(BytesIO(assets.joinpath("sitrails.png").read_bytes())) as icon:
        assert icon.size == (256, 256)
        assert icon.mode == "RGBA"
        assert icon.getpixel((0, 0))[3] == 0
        assert icon.getbbox() is not None
    with image.open(BytesIO(assets.joinpath("sitrails.ico").read_bytes())) as icon:
        assert {(16, 16), (32, 32), (48, 48), (256, 256)} <= icon.ico.sizes()
        assert icon.ico.getimage((16, 16)).getbbox() is not None
    with image.open(BytesIO(assets.joinpath("sitrails.icns").read_bytes())) as icon:
        assert icon.format == "ICNS"
        assert icon.width >= 256


@pytest.mark.skipif(os.name != "nt", reason="Exercises native Windows shortcut registration")
def test_windows_launcher_registration(settings, tmp_path, monkeypatch):
    from sitrails.launcher import install_launcher

    monkeypatch.setattr("sitrails.launcher.sys.platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    executable = tmp_path / "Python runtime" / "python.exe"
    executable.parent.mkdir()
    executable.with_name("pythonw.exe").touch()
    monkeypatch.setattr("sitrails.launcher.sys.executable", str(executable))
    legacy = tmp_path / "Programs/Sitrails.vbs"
    legacy.parent.mkdir()
    legacy.write_text("' Sitrails managed launcher\n", encoding="utf-16")
    launcher = install_launcher(settings, tmp_path / "Programs", register=False)
    assert launcher.name == "Sitrails.lnk"
    assert not legacy.exists()
    inspect = (
        "$shell = New-Object -ComObject WScript.Shell; "
        "$link = $shell.CreateShortcut($env:SITRAILS_TEST_SHORTCUT); "
        "@{Target=$link.TargetPath; Arguments=$link.Arguments; Icon=$link.IconLocation} "
        "| ConvertTo-Json"
    )
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", inspect],
        env=dict(os.environ, SITRAILS_TEST_SHORTCUT=str(launcher)),
        capture_output=True, text=True, check=True, timeout=10,
    )
    details = json.loads(result.stdout)
    assert details["Target"] == str(executable.with_name("pythonw.exe"))
    assert "sitrails.launcher" in details["Arguments"]
    assert details["Icon"] == str(settings.home / "sitrails.ico") + ",0"
    assert (settings.home / "sitrails.ico").read_bytes().startswith(b"\x00\x00\x01\x00")
    configuration = settings.home / "startup.json"
    original = configuration.read_bytes()
    assert install_launcher(settings, tmp_path / "Programs", register=False) == launcher
    assert configuration.read_bytes() == original
    launcher.write_text("unrelated")
    with pytest.raises(ValueError, match="unrelated"):
        install_launcher(settings, tmp_path / "Programs", register=False)
    assert launcher.read_text() == "unrelated"


def test_windows_launcher_rejects_symlinked_home_on_reinstall(settings, tmp_path, monkeypatch):
    from sitrails.launcher import install_launcher
    from sitrails.startup import StartupSettings

    settings.home.mkdir()
    configuration = settings.home / "startup.json"
    configuration.write_text(StartupSettings.from_settings(settings).model_dump_json())
    icon = settings.home / "sitrails.ico"
    icon.write_bytes(b"unrelated synthetic icon")
    original_configuration = configuration.read_bytes()
    original_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path, "is_symlink", lambda path: path == settings.home or original_is_symlink(path),
    )
    monkeypatch.setattr("sitrails.launcher.sys.platform", "win32")

    def unexpected_registration(*args, **kwargs):
        pytest.fail("A linked home must be rejected before shortcut registration")

    monkeypatch.setattr("sitrails.launcher.subprocess.run", unexpected_registration)
    with pytest.raises(ValueError, match="Symlinked"):
        install_launcher(settings, tmp_path / "Programs", register=False)
    assert configuration.read_bytes() == original_configuration
    assert icon.read_bytes() == b"unrelated synthetic icon"
    assert not (tmp_path / "Programs").exists()


def test_windows_launcher_rejects_junctioned_home_on_reinstall(
    settings, tmp_path, monkeypatch, directory_junction,
):
    from sitrails.launcher import install_launcher
    from sitrails.startup import StartupSettings

    outside = tmp_path / "outside launcher target"
    outside.mkdir()
    configuration = outside / "startup.json"
    configuration.write_text(StartupSettings.from_settings(settings).model_dump_json())
    icon = outside / "sitrails.ico"
    icon.write_bytes(b"unrelated synthetic icon")
    original_configuration = configuration.read_bytes()
    directory_junction(settings.home, outside)
    assert not settings.home.is_symlink()
    monkeypatch.setattr("sitrails.launcher.sys.platform", "win32")

    def unexpected_registration(*args, **kwargs):
        pytest.fail("A junctioned home must be rejected before shortcut registration")

    monkeypatch.setattr("sitrails.launcher.subprocess.run", unexpected_registration)
    with pytest.raises(ValueError, match="Symlinked|reparse"):
        install_launcher(settings, tmp_path / "Programs", register=False)
    assert configuration.read_bytes() == original_configuration
    assert icon.read_bytes() == b"unrelated synthetic icon"
    assert not (tmp_path / "Programs").exists()


@pytest.mark.parametrize("argument", ["bad\npath", "bad\rpath", "bad\x00path"])
def test_windows_launcher_rejects_control_characters(argument):
    from sitrails.launcher import windows_script

    with pytest.raises(ValueError, match="control characters"):
        windows_script([sys.executable, "-c", "pass", argument])


@pytest.mark.skipif(os.name != "nt", reason="Exercises native Windows Script Host")
def test_windows_launcher_preserves_literal_arguments(tmp_path):
    from network import eventually

    from sitrails.launcher import windows_script

    output = tmp_path / "arguments.json"
    arguments = ["space value", 'a"quote', "percent %TEMP% value", "caf\u00e9", "end\\"]
    code = (
        "import json,sys; from pathlib import Path; "
        f"Path({str(output)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')"
    )
    script = tmp_path / "launcher with spaces.vbs"
    script.write_bytes(windows_script([sys.executable, "-c", code, *arguments]))
    result = subprocess.run(
        ["cscript.exe", "//Nologo", str(script)], capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
    eventually(output.exists, timeout=5)
    assert json.loads(output.read_text(encoding="utf-8")) == arguments


@pytest.mark.skipif(os.name != "nt", reason="Exercises the Windows PowerShell installer")
@pytest.mark.parametrize("launcher_fails", [False, True])
def test_windows_installer_never_starts_recorder(tmp_path, launcher_fails):
    home = tmp_path / "user with spaces"
    directory = home / ".local/bin"
    directory.mkdir(parents=True)
    uv = directory / "uv.cmd"
    uv.write_text(
        '@echo off\necho uv-%1-%2>> "%SITRAILS_TEST_LOG%"\nexit /b 0\n',
    )
    (directory / "sitrails.cmd").write_text(
        '@echo off\necho sitrails-%1>> "%SITRAILS_TEST_LOG%"\n'
        f"exit /b {int(launcher_fails)}\n",
    )
    log = tmp_path / "commands.txt"
    installer = Path(__file__).resolve().parents[1] / "install.ps1"
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-File", str(installer), "-UvPath", str(uv), "-Source", "synthetic-package"],
        env=dict(os.environ, USERPROFILE=str(home), SITRAILS_TEST_LOG=str(log)),
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "Sitrails installed. Nothing has been started." in result.stdout
    assert log.read_text().splitlines() == ["uv-tool-install", "sitrails-install-launcher"]
    if launcher_fails:
        assert "optional Start menu launcher" in result.stdout


@pytest.mark.parametrize("platform", ["Linux", "Darwin"])
@pytest.mark.parametrize("custom_data_home", [False, True])
@pytest.mark.parametrize("launcher_fails", [False, True])
@pytest.mark.skipif(os.name == "nt", reason="Exercises the POSIX shell installer")
def test_installer_desktop_launcher(tmp_path, platform, custom_data_home, launcher_fails):
    home = tmp_path / 'home with spaces $cash `tick` "quote" %field% \\slash'
    bin_dir = home / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    tool_dir = tmp_path / "tools"
    tool_python = tool_dir / "sitrails" / "bin" / "python"
    tool_python.parent.mkdir(parents=True)
    tool_python.write_text("#!/bin/sh\nexit 1\n")
    tool_python.chmod(0o755)
    configuration = tool_dir / "sitrails" / "pyvenv.cfg"
    configuration.write_text("include-system-site-packages = false\n")
    commands = {
        "uname": f"#!/bin/sh\nprintf '%s\\n' '{platform}'\n",
        "curl": "#!/bin/sh\nexit 99\n",
        "uv": (
            '#!/bin/sh\nif [ "$2" = dir ]; then\n'
            '  printf "%s\\n" "$SITRAILS_TEST_TOOL_DIR"\n'
            'else\n  printf "uv-args=%s\\n" "$*"\nfi\n'
        ),
        "sitrails": (
            '#!/bin/sh\nif [ "$1" = install-launcher ]; then\n'
            '  printf "launcher-otel=%s\\n" "$SITRAILS_OTEL_ENABLED"\n'
            '  if [ "$SITRAILS_TEST_LAUNCHER_FAIL" = true ]; then exit 1; fi\n'
            '  if [ "$(uname -s)" = Linux ]; then\n'
            f'    {shlex.quote(sys.executable)} -c '
            + shlex.quote(
                "import sys; from pathlib import Path; from sitrails.config import Settings; "
                "from sitrails.launcher import install_launcher; "
                "sys.platform = 'linux'; "
                "print(install_launcher(Settings(home=Path.home() / '.sitrails')))"
            ) + '\n  fi\n'
            'fi\nprintf "%s\\n" "$*"\n'
        ),
    }
    for name, content in commands.items():
        command = bin_dir / name
        command.write_text(content)
        command.chmod(0o755)
    environment = dict(os.environ, HOME=str(home), PATH=f"{bin_dir}:/usr/bin:/bin")
    environment["SITRAILS_OTEL_ENABLED"] = "false"
    environment["SITRAILS_TEST_TOOL_DIR"] = str(tool_dir)
    environment["SITRAILS_TEST_LAUNCHER_FAIL"] = str(launcher_fails).lower()
    environment.pop("XDG_DATA_HOME", None)
    data_home = home / ".local" / "share"
    if custom_data_home:
        data_home = tmp_path / "custom data"
        environment["XDG_DATA_HOME"] = str(data_home)

    installer = Path(__file__).resolve().parents[1] / "install.sh"
    result = subprocess.run(
        ["bash", str(installer)], env=environment, capture_output=True, text=True, timeout=10
    )

    assert result.returncode == 0, result.stderr
    assert "Sitrails installed. Nothing has been started." in result.stdout
    assert "\nstart --otel\n" not in result.stdout
    assert "\nlaunch\n" not in result.stdout
    assert "\ntray\n" not in result.stdout
    assert "Start Sitrails:" in result.stdout
    assert "Either starts the recorder and tray in the background" in result.stdout
    assert "start --otel" not in result.stdout
    assert "another terminal" not in result.stdout
    assert "sitrails[tray,s3] @ https://github.com/appatalks/sitrails/" in result.stdout
    assert "--extra" not in result.stdout
    launcher = data_home / "applications" / "sitrails.desktop"
    if launcher_fails:
        assert not launcher.exists()
        assert "optional desktop app launcher; continuing" in result.stderr
        return
    if platform == "Darwin":
        assert not launcher.exists()
        assert "launcher-otel=false\n" in result.stdout
        assert "install-launcher\n" in result.stdout
        return
    content = launcher.read_text()
    assert "Name=Sitrails\n" in content
    assert "Terminal=false\n" in content
    assert "from sitrails.launcher import launch" in content
    assert " start --otel\n" not in content
    icon = data_home / "icons/hicolor/256x256/apps/sitrails.png"
    assert icon.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert "utilities-system-monitor" not in content


@pytest.mark.parametrize("mode", ["desktop", "headless"])
@pytest.mark.skipif(os.name == "nt", reason="Exercises the POSIX shell installer")
def test_linux_installer_native_tray_stays_stopped(tmp_path, mode):
    home = tmp_path / "home with spaces"
    bin_dir = home / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    tool_dir = tmp_path / "tools with spaces"
    tool_python = tool_dir / "sitrails" / "bin" / "python"
    tool_python.parent.mkdir(parents=True)
    configuration = tool_python.parent.parent / "pyvenv.cfg"
    configuration.write_text("version_info = 3.13.5\ninclude-system-site-packages = false\n")
    commands = {
        "uname": "#!/bin/sh\nprintf 'Linux\\n'\n",
        "curl": "#!/bin/sh\nexit 99\n",
        "uv": (
            '#!/bin/sh\nif [ "$2" = dir ]; then\n'
            '  printf "%s\\n" "$SITRAILS_TEST_TOOL_DIR"\n'
            'else\n  printf "uv-args=%s\\n" "$*"\nfi\n'
        ),
        "python3": (
            '#!/bin/sh\nif [ "$1" = -c ]; then exit 0; fi\n'
            f'exec {shlex.quote(sys.executable)} "$@"\n'
        ),
        "sitrails": '#!/bin/sh\nprintf "%s\\n" "$*"\n',
    }
    for name, content in commands.items():
        path = bin_dir / name
        path.write_text(content)
        path.chmod(0o755)
    tool_python.write_text('#!/bin/sh\nprintf "tray-launch-attempted\\n"\nexit 99\n')
    tool_python.chmod(0o755)
    environment = dict(
        os.environ, HOME=str(home), PATH=f"{bin_dir}:/usr/bin:/bin",
        SITRAILS_TEST_TOOL_DIR=str(tool_dir), SITRAILS_TEST_TRAY_MODE=mode,
        DISPLAY="" if mode == "headless" else ":1", WAYLAND_DISPLAY="",
        XDG_DATA_HOME=str(home / ".local" / "share"),
    )
    installer = Path(__file__).resolve().parents[1] / "install.sh"
    result = subprocess.run(
        ["bash", str(installer)], env=environment, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "Sitrails installed. Nothing has been started." in result.stdout
    assert "\nstart --otel\n" not in result.stdout
    assert f"--python {bin_dir / 'python3'}" in result.stdout
    assert configuration.read_text() == (
        "version_info = 3.13.5\ninclude-system-site-packages = true\n"
    )
    assert "tray-launch-attempted" not in result.stdout
    assert not (home / ".sitrails" / "tray.log").exists()


def test_linux_launcher_has_native_icon_and_never_starts_the_app(settings, tmp_path, monkeypatch):
    import shutil
    from unittest.mock import Mock

    from sitrails.launcher import install_launcher

    validator = shutil.which("desktop-file-validate")
    original_popen = subprocess.Popen
    monkeypatch.setattr("sitrails.launcher.sys.platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data with spaces"))
    monkeypatch.setattr("sitrails.launcher.shutil.which", lambda name: None)
    start = Mock()
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", start)
    name = 'config with spaces $cash `tick` "quote" %field'
    settings = replace(
        settings, home=tmp_path / (name.replace('"', "") if os.name == "nt" else name),
    )
    launcher = install_launcher(settings)
    content = launcher.read_text()
    assert "Terminal=false\n" in content
    assert "StartupNotify=false\n" in content
    assert "from sitrails.launcher import launch" in content
    assert "%%field" in content
    icon = tmp_path / "data with spaces/icons/hicolor/256x256/apps/sitrails.png"
    assert "Icon=" + str(icon).replace("\\", "\\\\") + "\n" in content
    assert icon.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    configuration = settings.home / "startup.json"
    original = configuration.read_bytes()
    install_launcher(settings)
    assert configuration.read_bytes() == original
    start.assert_not_called()
    if validator:
        monkeypatch.setattr("sitrails.launcher.subprocess.Popen", original_popen)
        result = subprocess.run([validator, str(launcher)], capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("target", ["launcher", "icon", "configuration"])
def test_linux_launcher_rejects_symlinks(settings, tmp_path, monkeypatch, target):
    from sitrails.launcher import install_launcher

    monkeypatch.setattr("sitrails.launcher.sys.platform", "linux")
    data = tmp_path / "data"
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    paths = {
        "launcher": data / "applications/sitrails.desktop",
        "icon": data / "icons/hicolor/256x256/apps/sitrails.png",
        "configuration": settings.home / "startup.json",
    }
    path = paths[target]
    path.parent.mkdir(parents=True, exist_ok=True)
    unrelated = tmp_path / "unrelated"
    unrelated.write_text("unchanged")
    path.symlink_to(unrelated)
    with pytest.raises(ValueError, match="Symlinked"):
        install_launcher(settings)
    assert unrelated.read_text() == "unchanged"


def test_macos_application_bundle_preserves_configuration_and_quotes_paths(
    settings, tmp_path, monkeypatch,
):
    import plistlib
    import shlex

    from sitrails.launcher import install_launcher
    from sitrails.startup import load_startup

    monkeypatch.setattr("sitrails.launcher.sys.platform", "darwin")
    name = 'config with spaces $cash `tick` "quote"'
    settings = replace(
        settings, home=tmp_path / (name.replace('"', "") if os.name == "nt" else name),
    )
    applications = tmp_path / "Applications"
    bundle = install_launcher(settings, applications, register=False)
    metadata = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
    assert metadata["CFBundleIdentifier"] == "org.sitrails.app"
    assert metadata["CFBundleExecutable"] == "sitrails"
    assert metadata["CFBundleIconFile"] == "sitrails.icns"
    assert metadata["LSUIElement"] is True
    executable = bundle / "Contents/MacOS/sitrails"
    command = shlex.split(executable.read_text().splitlines()[1])
    assert command[0] == "exec"
    assert command[2] == "-c"
    assert repr(str(settings.home)) in command[3]
    if os.name != "nt":
        assert executable.stat().st_mode & 0o111
    assert (bundle / "Contents/Resources/sitrails.icns").read_bytes().startswith(b"icns")
    configuration = settings.home / "startup.json"
    original = configuration.read_bytes()
    install_launcher(settings, applications, register=False)
    assert configuration.read_bytes() == original
    assert load_startup(configuration, settings) == settings


def test_macos_application_bundle_refuses_symlinks_and_unrelated_apps(
    settings, tmp_path, monkeypatch,
):
    from sitrails.launcher import install_launcher

    monkeypatch.setattr("sitrails.launcher.sys.platform", "darwin")
    applications = tmp_path / "Applications"
    applications.mkdir()
    target = tmp_path / "unrelated"
    target.mkdir()
    bundle = applications / "Sitrails.app"
    bundle.symlink_to(target)
    with pytest.raises(ValueError, match="Symlinked"):
        install_launcher(settings, applications, register=False)
    bundle.unlink()
    bundle.mkdir()
    with pytest.raises(ValueError, match="unrelated"):
        install_launcher(settings, applications, register=False)
    metadata = bundle / "Contents/Info.plist"
    metadata.parent.mkdir()
    metadata.write_bytes(b"unrelated malformed metadata")
    with pytest.raises(ValueError, match="unrelated"):
        install_launcher(settings, applications, register=False)
    assert metadata.read_bytes() == b"unrelated malformed metadata"


@pytest.mark.parametrize("mode", ["already-running", "start-recorder", "startup-failure"])
@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
def test_application_launch_reuses_recorder_and_reports_failure(
    settings, monkeypatch, mode, platform,
):
    from unittest.mock import Mock

    from sitrails.launcher import launch

    requests = []
    opened = []

    def handle(request):
        requests.append(request)
        if mode == "startup-failure" or mode == "start-recorder" and len(requests) == 1:
            raise httpx.ConnectError("Synthetic recorder unavailable")
        return httpx.Response(200, json={"version": "fixture", "recording": True})

    client = httpx.Client(transport=httpx.MockTransport(handle), base_url="http://127.0.0.1:8000")
    process = Mock()
    process.poll.return_value = 1
    start = Mock(return_value=process)
    notify = Mock()
    import ctypes

    monkeypatch.setattr(ctypes, "windll", Mock(), raising=False)
    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: settings)
    monkeypatch.setattr("sitrails.launcher.sys.platform", platform)
    monkeypatch.setattr("sitrails.launcher.shutil.which", lambda name: "/usr/bin/notify-send")
    monkeypatch.setattr("sitrails.launcher.find_spec", lambda name: None)
    monkeypatch.setattr("sitrails.launcher.httpx.Client", lambda **kwargs: client)
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", start)
    monkeypatch.setattr("sitrails.launcher.subprocess.run", notify)
    monkeypatch.setattr("sitrails.launcher.webbrowser.open", lambda url: opened.append(url) or True)
    monkeypatch.setitem(sys.modules, "webview", None)  # exercise the browser path
    launch(str(settings.home))
    if mode == "already-running":
        start.assert_not_called()
    else:
        assert start.call_args.args[0][-3:] == ["start", "--home", str(settings.home)]
        assert start.call_args.kwargs["start_new_session"] is (os.name != "nt")
        assert start.call_args.kwargs["creationflags"] == (0x08000000 if os.name == "nt" else 0)
        if os.name != "nt":
            assert (settings.home / "launcher.log").stat().st_mode & 0o777 == 0o600
    if mode == "startup-failure":
        assert not opened
        if platform == "win32":
            assert "Recorder startup failed" in ctypes.windll.user32.MessageBoxW.call_args.args[1]
        else:
            assert "Recorder startup failed" in notify.call_args.args[0][-1]
            expected = "/usr/bin/osascript" if platform == "darwin" else "/usr/bin/notify-send"
            assert notify.call_args.args[0][0] == expected
    else:
        assert opened == ["http://127.0.0.1:8000"]
        notify.assert_not_called()


def test_launcher_readiness_does_not_wait_for_database_backed_status(settings, monkeypatch):
    from unittest.mock import Mock

    from sitrails.launcher import launch

    actions = []

    def handle(request):
        if "start" not in actions:
            raise httpx.ConnectError("Synthetic recorder not started")
        if request.url.path == "/api/ready":
            return httpx.Response(200, json={
                "service": "sitrails", "ready": True, "version": "fixture",
            })
        raise httpx.ReadTimeout("Synthetic detailed status is busy")

    client = httpx.Client(transport=httpx.MockTransport(handle), base_url="http://127.0.0.1:8000")

    def start(command, **kwargs):
        actions.append(command[-3])
        process = Mock()
        process.poll.return_value = None
        return process

    notifications = Mock()
    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: settings)
    monkeypatch.setattr("sitrails.launcher.sys.platform", "darwin")
    monkeypatch.setattr("sitrails.launcher.httpx.Client", lambda **kwargs: client)
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", start)
    monkeypatch.setattr("sitrails.launcher.subprocess.run", notifications)
    monkeypatch.setattr("sitrails.launcher.find_spec", lambda name: object())
    monkeypatch.setattr("sitrails.launcher.time.monotonic", Mock(side_effect=[0, 20]))
    monkeypatch.setattr("sitrails.launcher.webbrowser.open",
                        lambda url: actions.append("browser") or True)
    monkeypatch.setitem(sys.modules, "webview", None)  # exercise the browser path
    launch(str(settings.home))
    assert actions == ["start", "tray", "browser"]
    notifications.assert_not_called()


def test_launcher_timeout_reports_still_starting_without_claiming_process_failed(
    settings, monkeypatch,
):
    from unittest.mock import Mock

    from sitrails.launcher import launch

    def handle(request):
        raise httpx.ConnectError("Synthetic startup pending")

    client = httpx.Client(transport=httpx.MockTransport(handle), base_url="http://127.0.0.1:8000")
    process = Mock()
    process.poll.return_value = None
    notify = Mock()
    opened = Mock()
    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: settings)
    monkeypatch.setattr("sitrails.launcher.sys.platform", "darwin")
    monkeypatch.setattr("sitrails.launcher.httpx.Client", lambda **kwargs: client)
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", Mock(return_value=process))
    monkeypatch.setattr("sitrails.launcher.subprocess.run", notify)
    monkeypatch.setattr("sitrails.launcher.find_spec", lambda name: None)
    monkeypatch.setattr("sitrails.launcher.time.monotonic", Mock(side_effect=[0, 20]))
    monkeypatch.setattr("sitrails.launcher.webbrowser.open", opened)
    launch(str(settings.home))
    message = notify.call_args.args[0][-1]
    assert "still starting" in message.lower()
    assert "startup failed" not in message.lower()
    opened.assert_not_called()
    process.terminate.assert_not_called()


async def test_readiness_avoids_database_and_rejects_shutdown_or_restart(settings, monkeypatch):
    from sitrails.app import create_app
    from sitrails.startup import StartupManager

    startup = StartupManager(settings)
    app = create_app(settings, startup=startup)

    def unavailable(*args, **kwargs):
        raise AssertionError("Readiness must not access the event database")

    monkeypatch.setattr(app.state.store, "connection", unavailable)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
    ) as http:
        response = await http.get("/api/ready")
        assert response.status_code == 200
        assert response.json()["service"] == "sitrails"
        assert response.json()["ready"] is True
        assert response.headers["cache-control"] == "no-store"
        startup.shutting_down = True
        assert (await http.get("/api/ready")).json()["ready"] is False
        startup.shutting_down = False
        startup.restarting = True
        assert (await http.get("/api/ready")).json()["ready"] is False


@pytest.mark.parametrize("entry", ["command", "desktop"])
@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_one_launch_action_starts_recorder_and_tray(
    settings, tmp_path, monkeypatch, entry, platform,
):
    from configparser import ConfigParser
    from unittest.mock import Mock

    from sitrails.cli import main
    from sitrails.launcher import install_launcher

    actions = []

    def respond(request):
        if "start" not in actions:
            raise httpx.ConnectError("Synthetic recorder not started")
        return httpx.Response(200, json={"version": "fixture", "recording": True})

    client = httpx.Client(
        transport=httpx.MockTransport(respond), base_url=f"http://127.0.0.1:{settings.port}",
    )

    def start(command, **kwargs):
        actions.append(command[-3])
        assert command[-2:] == ["--home", str(settings.home)]
        assert kwargs["start_new_session"] is (os.name != "nt")
        process = Mock()
        process.poll.return_value = None
        return process

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))
    monkeypatch.setattr("sitrails.launcher.sys.platform", platform)
    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: settings)
    monkeypatch.setattr("sitrails.launcher.httpx.Client", lambda **kwargs: client)
    monkeypatch.setattr("sitrails.launcher.find_spec", lambda name: object())
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", start)
    monkeypatch.setattr("sitrails.launcher.shutil.which", lambda name: None)
    monkeypatch.setattr(
        "sitrails.launcher.webbrowser.open", lambda url: actions.append("browser") or True,
    )
    monkeypatch.setitem(sys.modules, "webview", None)  # exercise the browser path
    if entry == "command":
        monkeypatch.setattr(sys, "argv", ["sitrails", "launch"])
        main()
    else:
        launcher = install_launcher(settings, tmp_path / "applications", register=False)
        if platform == "linux":
            metadata = ConfigParser(interpolation=None)
            metadata.read(launcher)
            arguments = shlex.split(metadata["Desktop Entry"]["Exec"].replace("\\\\", "\\"))
        else:
            script = (launcher / "Contents/MacOS/sitrails").read_text()
            arguments = shlex.split(script.splitlines()[1])[1:]
        assert arguments[:2] == [sys.executable, "-c"]
        exec(arguments[2], {})
    assert actions == ["start", "tray", "browser"]


def test_application_launch_starts_tray_even_when_browser_cannot_open(settings, monkeypatch):
    from unittest.mock import Mock

    from sitrails.launcher import launch

    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(
        200, json={"version": "fixture", "recording": True},
    )), base_url="http://127.0.0.1:8000")
    start = Mock()
    notify = Mock()
    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: settings)
    monkeypatch.setattr("sitrails.launcher.httpx.Client", lambda **kwargs: client)
    monkeypatch.setattr("sitrails.launcher.find_spec", lambda name: object())
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", start)
    monkeypatch.setattr("sitrails.launcher.subprocess.run", notify)
    monkeypatch.setattr("sitrails.launcher.sys.platform", "linux")
    monkeypatch.setattr("sitrails.launcher.shutil.which", lambda name: "/usr/bin/notify-send")
    monkeypatch.setattr("sitrails.launcher.webbrowser.open", lambda url: False)
    monkeypatch.setitem(sys.modules, "webview", None)  # exercise the browser path
    launch(str(settings.home))
    assert start.call_args.args[0][-3:] == ["tray", "--home", str(settings.home)]
    assert "Open http://127.0.0.1:8000 in your browser" in notify.call_args.args[0][-1]


def test_application_launcher_starts_real_recorder_once(settings, tmp_path, monkeypatch):
    import socket

    from sitrails.launcher import launch
    from sitrails.startup import StartupSettings, save_startup

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    configured = replace(
        settings, home=tmp_path / "configuration with spaces", port=port,
        proxy_enabled=False, otel_enabled=True, capture_content=False,
    )
    data = tmp_path / "separate local evidence"
    save_startup(
        configured.home / "startup.json",
        StartupSettings.from_settings(replace(configured, home=data)), configured,
    )
    processes = []
    opened = []
    original = subprocess.Popen

    def start(*args, **kwargs):
        process = original(*args, **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: configured)
    monkeypatch.setattr("sitrails.launcher.find_spec", lambda name: None)
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", start)
    monkeypatch.setattr("sitrails.launcher.webbrowser.open", lambda url: opened.append(url) or True)
    monkeypatch.setitem(sys.modules, "webview", None)  # exercise the browser path
    try:
        launch(str(configured.home))
        launch(str(configured.home))
        assert len(processes) == 1
        assert processes[0].poll() is None
        base = f"http://127.0.0.1:{port}"
        assert opened == [base, base]
        with httpx.Client(trust_env=False) as client:
            status = client.get(base + "/api/status").json()
        assert status["capture_content"] is False
        assert (data / "launcher.log").is_file()
    finally:
        for process in processes:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


@pytest.mark.parametrize("tray_available", [False, True])
def test_application_launch_starts_optional_tray_with_saved_configuration(
    settings, tmp_path, monkeypatch, tray_available,
):
    from unittest.mock import Mock

    from sitrails.launcher import launch
    from sitrails.startup import StartupSettings, save_startup

    configuration = tmp_path / "configuration with spaces"
    actual = replace(settings, home=tmp_path / "separate evidence", port=8765)
    save_startup(
        configuration / "startup.json", StartupSettings.from_settings(actual), settings,
    )
    opened = []
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(
        200, json={"version": "fixture", "recording": True},
    )), base_url="http://127.0.0.1:8765")
    start = Mock()
    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: settings)
    monkeypatch.setattr("sitrails.launcher.httpx.Client", lambda **kwargs: client)
    monkeypatch.setattr(
        "sitrails.launcher.find_spec", lambda name: object() if tray_available else None,
    )
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", start)
    monkeypatch.setattr("sitrails.launcher.webbrowser.open", lambda url: opened.append(url) or True)
    monkeypatch.setitem(sys.modules, "webview", None)  # exercise the browser path
    launch(str(configuration))
    assert opened == ["http://127.0.0.1:8765"]
    if tray_available:
        assert start.call_args.args[0][-3:] == ["tray", "--home", str(configuration)]
        assert start.call_args.kwargs["start_new_session"] is (os.name != "nt")
        assert (actual.home / "launcher.log").is_file()
    else:
        start.assert_not_called()

def test_launcher_rotates_oversized_log_before_launch(settings, monkeypatch):
    import sys
    from unittest.mock import Mock

    from sitrails.launcher import LAUNCHER_LOG_ROTATION_BYTES, launch

    oversized = b"a" * (LAUNCHER_LOG_ROTATION_BYTES + 1)
    settings.home.mkdir(parents=True, exist_ok=True)
    (settings.home / "launcher.log").write_bytes(oversized)
    requests: list[httpx.Request] = []

    def handle(request):
        requests.append(request)
        if len(requests) == 1:
            raise httpx.ConnectError("Synthetic recorder unavailable")
        if request.url.path == "/api/ready":
            return httpx.Response(200, json={
                "service": "sitrails", "ready": True, "version": "fixture",
            })
        return httpx.Response(200, json={"version": "fixture", "recording": True})

    client = httpx.Client(transport=httpx.MockTransport(handle), base_url="http://127.0.0.1:8000")
    process = Mock()
    process.poll.return_value = None
    start = Mock(return_value=process)
    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: settings)
    monkeypatch.setattr("sitrails.launcher.sys.platform", "linux")
    monkeypatch.setattr("sitrails.launcher.httpx.Client", lambda **kwargs: client)
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", start)
    monkeypatch.setattr("sitrails.launcher.subprocess.run", Mock())
    monkeypatch.setattr("sitrails.launcher.find_spec", lambda name: None)
    monkeypatch.setattr("sitrails.launcher.shutil.which", lambda name: None)
    monkeypatch.setattr("sitrails.launcher.webbrowser.open", lambda url: True)
    monkeypatch.setitem(sys.modules, "webview", None)  # Test rotation, not a real desktop window.
    launch(str(settings.home))
    assert start.called
    assert (settings.home / "launcher.log.1").read_bytes() == oversized
    assert (settings.home / "launcher.log").exists()


def test_launcher_log_rotation_is_bounded_and_best_effort(tmp_path):
    from sitrails.launcher import LAUNCHER_LOG_ROTATION_BYTES, rotate_launcher_log

    log = tmp_path / "launcher.log"
    oversized = b"a" * (LAUNCHER_LOG_ROTATION_BYTES + 1)
    log.write_bytes(oversized)
    rotate_launcher_log(log)
    assert not log.exists()
    assert (tmp_path / "launcher.log.1").read_bytes() == oversized
    log.write_bytes(oversized)
    rotate_launcher_log(log)
    assert (tmp_path / "launcher.log.1").read_bytes() == oversized

    small = tmp_path / "small.log"
    small.write_bytes(b"small")
    rotate_launcher_log(small)
    assert small.read_bytes() == b"small"

    rotate_launcher_log(tmp_path / "missing.log")
    assert not (tmp_path / "missing.log").exists()

    link = tmp_path / "linked.log"
    target = tmp_path / "target.log"
    target.write_bytes(oversized)
    link.symlink_to(target)
    rotate_launcher_log(link)
    assert target.read_bytes() == oversized
    assert not (tmp_path / "linked.log.1").exists()
