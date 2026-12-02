from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from importlib.util import find_spec

import httpx
from pydantic import JsonValue

from sitrails import __version__

RELEASES_URL = "https://api.github.com/repos/appatalks/sitrails/releases/latest"
SOURCE_URL = "https://github.com/appatalks/sitrails/archive/refs/tags/{tag}.tar.gz"
SEMVER = re.compile(r"^(?:v)?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


class UpdateError(RuntimeError):
    pass


@dataclass(frozen=True)
class Release:
    tag: str
    version: tuple[int, int, int]


def parse_version(value: str) -> tuple[int, int, int]:
    match = SEMVER.fullmatch(value)
    if match is None:
        raise UpdateError(f"unsupported release version: {value}")
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def latest_release(client: httpx.Client) -> Release:
    try:
        response = client.get(
            RELEASES_URL,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": f"sitrails/{__version__}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        response.raise_for_status()
        payload: object = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise UpdateError("could not check GitHub for a stable release") from exc
    if not isinstance(payload, dict):
        raise UpdateError("GitHub returned an invalid release response")
    tag = payload.get("tag_name")
    if not isinstance(tag, str):
        raise UpdateError("GitHub's latest release has no valid tag")
    version = parse_version(tag)
    if tag != f"v{'.'.join(str(part) for part in version)}":
        raise UpdateError("the latest release tag is not in vMAJOR.MINOR.PATCH format")
    return Release(tag=tag, version=version)


def install_release(release: Release) -> None:
    uv = shutil.which("uv")
    if uv is None:
        raise UpdateError("uv is required to update Sitrails")
    command = [uv, "tool", "install", "--force"]
    if find_spec("boto3") is not None or find_spec("keyring") is not None:
        command.extend(["--extra", "s3"])
    if find_spec("pystray") is not None or find_spec("PIL") is not None:
        command.extend(["--extra", "tray"])
    if find_spec("gguf_radar") is not None:
        command.extend(["--extra", "radar"])
    command.append(SOURCE_URL.format(tag=release.tag))
    result = subprocess.run(command, check=False)
    if result.returncode != 0:
        raise UpdateError("uv could not install the release")


def check_for_updates() -> dict[str, JsonValue]:
    with httpx.Client(timeout=10, trust_env=False, follow_redirects=False) as client:
        release = latest_release(client)
    current = parse_version(__version__)
    status = (
        "update_available" if release.version > current
        else "up_to_date" if release.version == current
        else "ahead"
    )
    return {
        "current_version": __version__,
        "latest_version": release.tag[1:],
        "status": status,
        "release_url": f"https://github.com/appatalks/sitrails/releases/tag/{release.tag}",
        "update_command": "sitrails update",
    }


def update(check_only: bool = False) -> None:
    with httpx.Client(timeout=10, trust_env=False, follow_redirects=False) as client:
        release = latest_release(client)
    current = parse_version(__version__)
    if release.version <= current:
        print(f"Sitrails {__version__} is up to date.")
        return
    if check_only:
        print(f"Sitrails {release.tag[1:]} is available (installed: {__version__}).")
        return
    print(f"Updating Sitrails {__version__} to {release.tag[1:]}...")
    install_release(release)
    print(f"Updated to Sitrails {release.tag[1:]}. Restart Sitrails to use it.")
