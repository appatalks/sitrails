from __future__ import annotations

import os
import shlex
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import httpx
import pytest


@pytest.mark.parametrize("platform", ["Linux", "Darwin"])
@pytest.mark.parametrize("custom_data_home", [False, True])
@pytest.mark.parametrize("launcher_fails", [False, True])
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
    assert result.stdout.endswith("start --otel\n")
    assert "sitrails[tray] @ https://github.com/appatalks/sitrails/" in result.stdout
    assert "--extra" not in result.stdout
    launcher = data_home / "applications" / "sitrails.desktop"
    if platform == "Darwin":
        assert not launcher.exists()
        assert "launcher-otel=true\n" in result.stdout
        if launcher_fails:
            assert "optional macOS app launcher; continuing" in result.stderr
        else:
            assert "install-launcher\n" in result.stdout
        return
    assert "desktop tray unavailable; the recorder will still start" in result.stderr
    content = launcher.read_text()
    assert "Name=Sitrails\n" in content
    assert "Terminal=true\n" in content
    assert "[Desktop Action OpenDashboard]\n" in content
    executable = str(bin_dir / "sitrails")
    for character in ("\\", '"', "`", "$"):
        executable = executable.replace(character, "\\" + character)
    executable = executable.replace("%", "%%").replace("\\", "\\\\")
    assert f'Exec="{executable}" start --otel\n' in content
    assert f'Exec="{executable}" open\n' in content


@pytest.mark.parametrize("mode", ["ready", "headless", "backend-missing", "launch-failure"])
def test_linux_installer_native_tray(tmp_path, mode):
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
    launch_probe = (
        "import subprocess, sys; "
        "subprocess.Popen = lambda command, **kwargs: print('tray-command=' + repr(command)); "
        "exec(sys.stdin.read())"
    )
    tool_python.write_text(
        '#!/bin/sh\nif [ "$1" = -c ]; then\n'
        '  [ "$SITRAILS_TEST_TRAY_MODE" != backend-missing ]\n  exit $?\nfi\n'
        'printf "tray-launch-attempted\\n"\n'
        'if [ "$SITRAILS_TEST_TRAY_MODE" = launch-failure ]; then exit 1; fi\n'
        f'exec {shlex.quote(sys.executable)} -c {shlex.quote(launch_probe)}\n'
    )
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
    assert result.stdout.endswith("start --otel\n")
    assert f"--python {bin_dir / 'python3'}" in result.stdout
    assert configuration.read_text() == (
        "version_info = 3.13.5\ninclude-system-site-packages = true\n"
    )
    if mode == "ready":
        assert "tray-launch-attempted\n" in result.stdout
        assert "'from sitrails.cli import main; main()', 'tray']" in result.stdout
        log = home / ".sitrails" / "tray.log"
        assert log.is_file()
        assert log.stat().st_mode & 0o777 == 0o600
        assert "Started desktop tray" in result.stdout
    elif mode == "launch-failure":
        assert "tray-launch-attempted\n" in result.stdout
        assert "could not launch desktop tray; the recorder will still start" in result.stderr
    else:
        assert "tray-launch-attempted" not in result.stdout
        assert "desktop tray unavailable; the recorder will still start" in result.stderr


def test_macos_application_bundle_preserves_configuration_and_quotes_paths(
    settings, tmp_path, monkeypatch,
):
    import plistlib
    import shlex

    from sitrails.launcher import install_launcher
    from sitrails.startup import load_startup

    monkeypatch.setattr("sitrails.launcher.sys.platform", "darwin")
    settings = replace(settings, home=tmp_path / 'config with spaces $cash `tick` "quote"')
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
    assert str(settings.home) in command[3]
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
def test_application_launch_reuses_recorder_and_reports_failure(settings, monkeypatch, mode):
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
    monkeypatch.setattr("sitrails.launcher.Settings.from_env", lambda: settings)
    monkeypatch.setattr("sitrails.launcher.find_spec", lambda name: None)
    monkeypatch.setattr("sitrails.launcher.httpx.Client", lambda **kwargs: client)
    monkeypatch.setattr("sitrails.launcher.subprocess.Popen", start)
    monkeypatch.setattr("sitrails.launcher.subprocess.run", notify)
    monkeypatch.setattr("sitrails.launcher.webbrowser.open", lambda url: opened.append(url) or True)
    launch(str(settings.home))
    if mode == "already-running":
        start.assert_not_called()
    else:
        assert start.call_args.args[0][-3:] == ["start", "--home", str(settings.home)]
        assert start.call_args.kwargs["start_new_session"] is True
        assert (settings.home / "launcher.log").stat().st_mode & 0o777 == 0o600
    if mode == "startup-failure":
        assert not opened
        assert "Recorder startup failed" in notify.call_args.args[0][-1]
    else:
        assert opened == ["http://127.0.0.1:8000"]
        notify.assert_not_called()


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
    launch(str(configuration))
    assert opened == ["http://127.0.0.1:8765"]
    if tray_available:
        assert start.call_args.args[0][-3:] == ["tray", "--home", str(configuration)]
        assert start.call_args.kwargs["start_new_session"] is True
        assert (actual.home / "launcher.log").is_file()
    else:
        start.assert_not_called()