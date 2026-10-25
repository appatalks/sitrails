#!/usr/bin/env bash
set -euo pipefail

case "$(uname -s)" in
  Darwin|Linux) ;;
  *)
    printf 'Sitrails installer supports macOS and Linux.\n' >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  printf 'The Sitrails installer requires curl.\n' >&2
  exit 1
fi

bin_dir="${HOME}/.local/bin"
mkdir -p "$bin_dir"

if command -v uv >/dev/null 2>&1; then
  uv_bin="$(command -v uv)"
elif [[ -x "${bin_dir}/uv" ]]; then
  uv_bin="${bin_dir}/uv"
else
  printf 'Installing uv into %s\n' "$bin_dir"
  curl -LsSf https://astral.sh/uv/install.sh |
    env UV_INSTALL_DIR="$bin_dir" UV_NO_MODIFY_PATH=1 sh
  uv_bin="${bin_dir}/uv"
fi

if [[ ! -x "$uv_bin" ]]; then
  printf 'uv installation failed; expected executable at %s\n' "$uv_bin" >&2
  exit 1
fi

printf 'Installing Sitrails from the latest main branch\n'
tool_options=(--force)
linux_python=""
if [[ "$(uname -s)" == Linux ]]; then
  for candidate in "$(command -v python3 || true)" /usr/bin/python3; do
    if [[ -n "$candidate" ]] && "$candidate" -c \
      'import sys, gi; assert sys.version_info >= (3, 11); gi.require_version("Gtk", "3.0"); from gi.repository import Gtk' \
      >/dev/null 2>&1; then
      linux_python="$candidate"
      tool_options+=(--python "$linux_python")
      break
    fi
  done
fi
UV_TOOL_BIN_DIR="$bin_dir" "$uv_bin" tool install "${tool_options[@]}" \
  'sitrails[tray] @ https://github.com/appatalks/sitrails/archive/refs/heads/main.tar.gz'

if [[ -n "$linux_python" ]]; then
  tool_dir="$("$uv_bin" tool dir)"
  "$linux_python" - "${tool_dir}/sitrails/pyvenv.cfg" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines()
lines = [line for line in lines if not line.startswith("include-system-site-packages")]
path.write_text("\n".join([*lines, "include-system-site-packages = true", ""]))
PY
fi

if [[ "$(uname -s)" == Linux ]]; then
  applications_dir="${XDG_DATA_HOME:-${HOME}/.local/share}/applications"
  mkdir -p "$applications_dir"
  launcher_bin="${bin_dir}/sitrails"
  launcher_bin="${launcher_bin//\\/\\\\}"
  launcher_bin="${launcher_bin//\"/\\\"}"
  launcher_bin="${launcher_bin//\`/\\\`}"
  launcher_bin="${launcher_bin//\$/\\\$}"
  launcher_bin="${launcher_bin//%/%%}"
  launcher_bin="${launcher_bin//\\/\\\\}"
  printf '%s\n' \
    '[Desktop Entry]' \
    'Type=Application' \
    'Name=Sitrails' \
    'Comment=Local-first provenance for AI systems' \
    "Exec=\"${launcher_bin}\" start --otel" \
    'Icon=utilities-system-monitor' \
    'Terminal=true' \
    'Categories=Development;Utility;' \
    'Actions=OpenDashboard;' \
    '' \
    '[Desktop Action OpenDashboard]' \
    'Name=Open Dashboard' \
    "Exec=\"${launcher_bin}\" open" \
    > "${applications_dir}/sitrails.desktop"
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$applications_dir" || true
  fi
  printf 'Installed application launcher at %s/sitrails.desktop\n' "$applications_dir"
fi

if [[ "$(uname -s)" == Darwin ]]; then
  if ! SITRAILS_OTEL_ENABLED=true "${bin_dir}/sitrails" install-launcher; then
    printf 'Warning: could not install the optional macOS app launcher; continuing.\n' >&2
  fi
fi

export PATH="${bin_dir}:${PATH}"
if [[ "$(uname -s)" == Linux ]]; then
  tool_dir="$("$uv_bin" tool dir)"
  if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && \
    "${tool_dir}/sitrails/bin/python" -c \
      'import pystray; assert pystray.Icon.HAS_MENU' >/dev/null 2>&1; then
    if "${tool_dir}/sitrails/bin/python" - <<'PY'
import os
import subprocess
import sys

from sitrails.config import Settings
from sitrails.storage import private_dir, secure_file

settings = Settings.from_env()
private_dir(settings.home)
with os.fdopen(secure_file(settings.home / "tray.log"), "ab") as log:
    subprocess.Popen(
        [sys.executable, "-c", "from sitrails.cli import main; main()", "tray"],
        stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        start_new_session=True,
    )
PY
    then
      printf 'Started desktop tray; diagnostics are in tray.log in the Sitrails data directory.\n'
    else
      printf 'Warning: could not launch desktop tray; the recorder will still start.\n' >&2
    fi
  else
    printf '%s\n' \
      'Warning: desktop tray unavailable; the recorder will still start.' \
      'Linux needs a graphical session, GTK/PyGObject, and desktop tray support (AppIndicator on GNOME).' \
      "After installing desktop support, rerun this installer or run 'sitrails tray'." >&2
  fi
fi
printf 'Starting Sitrails with the local OpenTelemetry receiver enabled\n'
exec "${bin_dir}/sitrails" start --otel
