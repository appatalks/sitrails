from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class HttpObservation:
    origin: str
    inline_body: bool
    uploads: bool = False


METADATA_ORIGINS = frozenset(
    f"{scheme}://{host}:{port}"
    for scheme, port in (("http", 80), ("https", 443))
    for host in ("169.254.169.254", "[fd00:ec2::254]", "metadata.google.internal")
)


def http_origin(value: str, *, origin_only: bool = False) -> str | None:
    if len(value.encode()) > 65536 or re.search(r"[\x00-\x20\x7f$`\\{}<>#]", value):
        return None
    try:
        url = urlsplit(value)
        if (
            url.scheme not in {"http", "https"} or not url.hostname
            or url.username is not None or url.password is not None
            or url.fragment or "%" in url.netloc or url.netloc.endswith(":")
            or re.search(r"[\[\]]", url.path + url.query)
            or (origin_only and (url.path not in {"", "/"} or url.query))
        ):
            return None
        hostname = url.hostname.removesuffix(".")
        if len(hostname) > 253:
            return None
        if ":" in hostname:
            hostname = f"[{ipaddress.IPv6Address(hostname)}]"
        elif re.fullmatch(r"[0-9.]+", hostname):
            hostname = str(ipaddress.IPv4Address(hostname))
        elif not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                     for label in hostname.split(".")):
            return None
        port = url.port if url.port is not None else (80 if url.scheme == "http" else 443)
        if not 1 <= port <= 65535:
            return None
    except ValueError:
        return None
    return f"{url.scheme}://{hostname}:{port}"


def command_requests(tokens: list[str]) -> list[HttpObservation] | None:
    if any(re.search(r"[\x00-\x1f\x7f`<>]|\$\(", token) for token in tokens):
        return None
    if not tokens or tokens[0] not in {
        "curl", "wget", "/bin/curl", "/usr/bin/curl", "/usr/local/bin/curl",
        "/bin/wget", "/usr/bin/wget", "/usr/local/bin/wget",
    }:
        return None
    program = tokens[0].rsplit("/", 1)[-1]
    if program == "curl":
        switches = {
            "--fail", "--fail-with-body", "--silent", "--show-error", "--location",
            "--head", "--insecure", "--ipv4", "--ipv6", "--globoff", "--no-buffer",
            "--compressed", "--verbose", "--disable", "--http1.1", "--http2", "--get",
        }
        options = {
            "--header", "--output", "--max-time", "--connect-timeout", "--noproxy",
            "--request", "--user-agent", "--referer", "--data", "--data-binary",
            "--data-raw", "--data-urlencode", "--proxy", "--write-out", "--url",
            "--json", "--form", "--upload-file",
        }
        short_switches = "fsSLIikv46gNqG"
        short_options = "HomXAedxwFT"
    else:
        switches = {
            "--quiet", "--no-verbose", "--server-response", "--spider",
            "--no-check-certificate", "--verbose",
        }
        options = {
            "--header", "--output-document", "--output-file", "--timeout", "--tries",
            "--user-agent", "--post-data", "--post-file", "--body-data", "--body-file",
            "--method", "--referer",
        }
        short_switches = "qSv"
        short_options = "OoTtU"
    targets = []
    inline_body = query_only = head = False
    file_backed = False
    body_kinds: set[str] = set()
    position = 1
    positional = False
    while position < len(tokens):
        token = tokens[position]
        position += 1
        option, separator, value = token.partition("=")
        if not positional and token == "--":
            positional = True
            continue
        if positional or not token.startswith("-"):
            target = http_origin(token)
            if target is None:
                return None
            targets.append(target)
            continue
        if token in switches or (program == "wget" and token == "-nv"):
            query_only |= token == "--get"
            head |= token in {"--head", "--spider"}
            continue
        if token.startswith("--"):
            if option not in options:
                return None
            if not separator:
                value = tokens[position] if position < len(tokens) else ""
                position += 1
        else:
            flags = token[1:]
            for index, flag in enumerate(flags):
                if flag in short_options:
                    option = "-" + flag
                    value = flags[index + 1:]
                    if not value:
                        value = tokens[position] if position < len(tokens) else ""
                        position += 1
                    break
                if flag not in short_switches:
                    return None
                query_only |= program == "curl" and flag == "G"
                head |= program == "curl" and flag == "I"
            else:
                if not flags:
                    return None
                continue
            if value.startswith("="):
                return None
        if value.startswith("-") and value != "-":
            return None
        data_options = {"-d", "--data", "--data-binary", "--data-raw", "--json",
                        "--data-urlencode", "--post-data", "--body-data"}
        if not value and option not in data_options:
            return None
        if option in {"-m", "--max-time", "--connect-timeout", "--timeout"} or (
            program == "wget" and option == "-T"
        ):
            if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
                return None
        if option in {"-t", "--tries"} and not re.fullmatch(r"[0-9]+", value):
            return None
        if option == "--url":
            target = http_origin(value)
            if target is None:
                return None
            targets.append(target)
        elif option in data_options:
            body_kinds.add("data")
            if option == "--data-urlencode" and "@" in value:
                return None
            file_backed |= value.startswith("@") and option != "--data-raw"
            inline_body |= bool(value) and (option == "--data-raw" or not value.startswith("@"))
        elif option in {"-F", "--form"}:
            body_kinds.add("form")
            name, equal, content = value.partition("=")
            if not equal or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
                return None
            file_backed |= content.startswith("@")
            inline_body |= not content.startswith(("@", "<"))
        elif program == "curl" and option in {"-T", "--upload-file"}:
            body_kinds.add("file")
        elif option in {"--post-file", "--body-file"}:
            body_kinds.add("file")
    if not targets or head and body_kinds or len(body_kinds) > 1:
        return None
    uploads = "file" in body_kinds or file_backed
    return [
        HttpObservation(origin, inline_body and not query_only, uploads)
        for origin in targets
    ]
