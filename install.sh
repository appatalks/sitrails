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
UV_TOOL_BIN_DIR="$bin_dir" "$uv_bin" tool install --force \
  https://github.com/appatalks/sitrails/archive/refs/heads/main.tar.gz

export PATH="${bin_dir}:${PATH}"
printf 'Starting Sitrails with the local OpenTelemetry receiver enabled\n'
exec "${bin_dir}/sitrails" start --otel
