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

if ! "${bin_dir}/sitrails" install-launcher; then
  printf 'Warning: could not install the optional desktop app launcher; continuing.\n' >&2
fi

printf '\nSitrails installed. Nothing has been started.\n'
printf 'Find Sitrails in your application menu (Linux) or Applications folder (macOS).\n'
printf 'Start the app without a terminal window: %q launch\n' "${bin_dir}/sitrails"
printf 'Start the recorder: %q start --otel\n' "${bin_dir}/sitrails"
printf 'Open the dashboard: http://127.0.0.1:8000\n'
printf 'Start the optional tray in another terminal: %q tray\n' "${bin_dir}/sitrails"
