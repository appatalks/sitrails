from __future__ import annotations

import re
from urllib.parse import urlsplit

from pydantic import JsonValue

from sitrails.redaction import parse_json

MAX_URLS = 10000
MAX_URL_LENGTH = 8192
URL_CANDIDATE = re.compile(
    r"""(?<![A-Za-z0-9+.-])(?:[A-Za-z][A-Za-z0-9+.-]*://|"""
    r"""(?:mailto|tel|sms|sip|sips|geo|magnet|data|file):)[^\s<>"'`\\]+""",
    re.IGNORECASE,
)
NETWORK_SCHEMES = {"http", "https", "ftp", "ftps", "ssh", "ws", "wss"}


class UrlIndexLimit(ValueError):
    pass


def recorded_urls(value: JsonValue, depth: int = 0) -> set[str]:
    if depth > 32:
        raise UrlIndexLimit("URL index exceeds the supported nesting depth")
    found: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            found.update(recorded_urls(key, depth + 1))
            found.update(recorded_urls(child, depth + 1))
            if len(found) > MAX_URLS:
                raise UrlIndexLimit("URL index exceeds the per-event candidate limit")
    elif isinstance(value, list):
        for child in value:
            found.update(recorded_urls(child, depth + 1))
            if len(found) > MAX_URLS:
                raise UrlIndexLimit("URL index exceeds the per-event candidate limit")
    elif isinstance(value, str):
        stripped = value.strip()
        for match in URL_CANDIDATE.finditer(value):
            url = match.group()
            if stripped != url:
                url = url.rstrip(".,;:!?")
                for opening, closing in (("(", ")"), ("[", "]"), ("{", "}")):
                    while url.endswith(closing) and url.count(closing) > url.count(opening):
                        url = url[:-1]
            try:
                parts = urlsplit(url)
                valid = parts.scheme not in {"data", "file"} and (
                    parts.scheme not in NETWORK_SCHEMES or bool(parts.hostname)
                ) and bool(parts.netloc or parts.path or parts.query)
            except ValueError:
                continue
            if valid:
                if len(url) > MAX_URL_LENGTH:
                    raise UrlIndexLimit("URL index exceeds the per-URL length limit")
                found.add(url)
                if len(found) > MAX_URLS:
                    raise UrlIndexLimit("URL index exceeds the per-event candidate limit")
        if value.lstrip().startswith(("{", "[", '"')) and len(value) <= 65536:
            try:
                nested = parse_json(value)
            except (ValueError, RecursionError):
                pass
            else:
                if nested != value:
                    found.update(recorded_urls(nested, depth + 1))
    if len(found) > MAX_URLS:
        raise UrlIndexLimit("URL index exceeds the per-event candidate limit")
    return found
