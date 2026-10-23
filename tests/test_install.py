from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize("platform", ["Linux", "Darwin"])
@pytest.mark.parametrize("custom_data_home", [False, True])
def test_installer_desktop_launcher(tmp_path, platform, custom_data_home):
    home = tmp_path / 'home with spaces $cash `tick` "quote" %field% \\slash'
    bin_dir = home / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    commands = {
        "uname": f"#!/bin/sh\nprintf '%s\\n' '{platform}'\n",
        "curl": "#!/bin/sh\nexit 99\n",
        "uv": "#!/bin/sh\nexit 0\n",
        "sitrails": '#!/bin/sh\nprintf "%s\\n" "$*"\n',
    }
    for name, content in commands.items():
        command = bin_dir / name
        command.write_text(content)
        command.chmod(0o755)
    environment = dict(os.environ, HOME=str(home), PATH=f"{bin_dir}:/usr/bin:/bin")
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
    launcher = data_home / "applications" / "sitrails.desktop"
    if platform == "Darwin":
        assert not launcher.exists()
        return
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