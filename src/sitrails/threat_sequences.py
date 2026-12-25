from __future__ import annotations

import re
from datetime import timedelta
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import JsonValue

from sitrails.http_observations import command_requests
from sitrails.models import Event, UserPreferences
from sitrails.threats import (
    SAMPLE,
    SENSITIVE,
    Finding,
    _email_segment,
    _mapped_http_tool,
    _structured_request,
    _unwrap_command,
    command_pipelines,
    detect_context_secrets,
    tool_arguments,
)

MAX_HISTORY = 64
WINDOW = timedelta(minutes=10)
_PATH = re.compile(r"/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+")
_UNSUPPORTED = re.compile(r"[\x00-\x1f\x7f$`\\<>();|&#{}*?\[\]~]")
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh"}
_STARTUP_PATH = re.compile(
    r"/(?:etc/systemd/system/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.service|"
    r"etc/(?:cron\.d|init\.d)/[A-Za-z0-9_-]+|"
    r"(?:home/[A-Za-z0-9_-]+|root)/\.(?:bashrc|bash_profile|profile))"
)


def _absolute_path(value: str) -> str | None:
    if not _PATH.fullmatch(value) or any(part in {".", ".."} for part in value.split("/")):
        return None
    return value


def _tokens(event: Event, payload: JsonValue) -> list[str]:
    arguments = tool_arguments(event, payload)
    if arguments is None:
        return []
    if "command" in arguments and "cmd" in arguments:
        return []
    command = arguments.get("command", arguments.get("cmd"))
    if not isinstance(command, str) or _UNSUPPORTED.search(command):
        return []
    try:
        pipelines = command_pipelines(command)
    except ValueError:
        return []
    if len(pipelines) != 1 or len(pipelines[0]) != 1:
        return []
    return pipelines[0][0]


def _program(token: str) -> str:
    if "/" not in token:
        return token
    directory, _, name = token.rpartition("/")
    return name if directory in {"/bin", "/usr/bin"} else ""


def _script(tokens: list[str]) -> str | None:
    if not tokens or _program(tokens[0]) not in _SHELLS:
        return None
    position = 1
    while position < len(tokens) and tokens[position].startswith("-"):
        option = tokens[position]
        position += 1
        if option == "--":
            break
        if not re.fullmatch(r"-[euxvf]+", option):
            return None
    return _absolute_path(tokens[position]) if len(tokens) == position + 1 else None


def _download(tokens: list[str]) -> str | None:
    if not tokens or (program := _program(tokens[0])) not in {"curl", "wget"}:
        return None
    options = iter(tokens[1:])
    outputs: list[str] = []
    urls: list[str] = []
    for token in options:
        output_option = "--output" if program == "curl" else "--output-document"
        short_option = "-o" if program == "curl" else "-O"
        if token in {output_option, short_option}:
            output = next(options, None)
            if output is None:
                return None
            outputs.append(output)
        elif token.startswith(output_option + "="):
            outputs.append(token.split("=", 1)[1])
        elif token.startswith(short_option) and len(token) > 2:
            outputs.append(token[2:])
        elif (
            program == "curl"
            and (token in {"--fail", "--silent", "--show-error", "--location"}
                 or re.fullmatch(r"-[fsSL]+", token))
        ) or (program == "wget" and token in {"-q", "-nv", "--quiet", "--no-verbose"}):
            continue
        elif token.startswith(("http://", "https://")):
            try:
                url = urlsplit(token)
                if not url.hostname or url.username or url.password:
                    return None
            except ValueError:
                return None
            urls.append(token)
        else:
            return None
    return _absolute_path(outputs[0]) if len(outputs) == len(urls) == 1 else None


def sequence_script_path(event: Event, payload: JsonValue) -> str | None:
    return _script(_tokens(event, payload))


def sequence_download_path(event: Event, payload: JsonValue) -> str | None:
    return _download(_tokens(event, payload))


def _copy(tokens: list[str], *, startup: bool = False) -> tuple[str, str] | None:
    if startup and tokens and _program(tokens[0]) == "sudo":
        tokens = tokens[1:]
        if tokens[:1] == ["-n"]:
            tokens = tokens[1:]
        if tokens[:1] == ["--"]:
            tokens = tokens[1:]
    if not tokens or _program(tokens[0]) != "cp":
        return None
    operands = tokens[2:] if tokens[1:2] == ["--"] else tokens[1:]
    if len(operands) != 2:
        return None
    source = _absolute_path(operands[0])
    destination = operands[1] if startup and _STARTUP_PATH.fullmatch(operands[1]) else (
        _absolute_path(operands[1])
    )
    return (source, destination) if source and destination else None


def sequence_persistence_source(event: Event, payload: JsonValue) -> str | None:
    copied = _copy(_tokens(event, payload), startup=True)
    return copied[0] if copied and _STARTUP_PATH.fullmatch(copied[1]) else None


def sequence_copy_path(event: Event, payload: JsonValue) -> str | None:
    copied = _copy(_tokens(event, payload))
    return copied[1] if copied and SENSITIVE.search(SAMPLE.sub("", copied[0])) else None


def sequence_upload_path(event: Event, payload: JsonValue) -> str | None:
    tokens = _tokens(event, payload)
    if not tokens or (program := _program(tokens[0])) not in {"curl", "wget"}:
        return None
    options = iter(tokens[1:])
    paths: list[str] = []
    urls: list[str] = []
    for token in options:
        option, separator, value = token.partition("=")
        file_options = {"--post-file", "--body-file"} if program == "wget" else {
            "-T", "--upload-file", "-d", "--data", "--data-binary",
        }
        if option in file_options:
            if separator and not option.startswith("--"):
                return None
            value = value if separator else next(options, "")
            if option in {"-d", "--data", "--data-binary"}:
                if not value.startswith("@"):
                    return None
                value = value[1:]
            paths.append(value)
        elif program == "curl" and token.startswith("-T") and len(token) > 2:
            paths.append(token[2:])
        elif program == "curl" and token.startswith("-d@"):
            paths.append(token[3:])
        elif (program == "curl" and token in {"-f", "-s", "-S", "-fsS", "--fail",
                                             "--silent", "--show-error"}) or (
            program == "wget" and token in {"-q", "--quiet"}
        ):
            continue
        elif token.startswith(("http://", "https://")):
            try:
                url = urlsplit(token)
                if not url.hostname or url.username or url.password:
                    return None
            except ValueError:
                return None
            urls.append(token)
        else:
            return None
    return _absolute_path(paths[0]) if len(paths) == len(urls) == 1 else None


def _staged_upload_findings(
    event: Event, path: str, history: list[tuple[Event, JsonValue]],
) -> list[Finding]:
    copies: dict[UUID, tuple[Event, tuple[str, str] | None]] = {}
    ambiguous: set[UUID] = set()
    for previous, previous_payload in history[-MAX_HISTORY:]:
        if (
            previous.event_id == event.event_id
            or previous.trail_id != event.trail_id
            or previous.source.type != event.source.type
            or previous.source.instance != event.source.instance
            or not timedelta(0) < event.timestamp - previous.timestamp <= WINDOW
        ):
            continue
        copied = _copy(_tokens(previous, previous_payload))
        known = copies.get(previous.event_id)
        if known is not None and (known[0].timestamp != previous.timestamp or known[1] != copied):
            ambiguous.add(previous.event_id)
        copies[previous.event_id] = previous, copied
    candidates = [(previous, copied) for previous, copied in copies.values()
                  if copied is not None and copied[1] == path]
    if not candidates or ambiguous:
        return []
    latest_time = max(previous.timestamp for previous, _ in candidates)
    latest = [(previous, copied) for previous, copied in candidates
              if previous.timestamp == latest_time]
    if len({copied for _, copied in latest}) != 1:
        return []
    antecedent, copied = max(latest, key=lambda item: str(item[0].event_id))
    assert copied is not None
    if not SENSITIVE.search(SAMPLE.sub("", copied[0])):
        return []
    return [Finding(
        "staged-sensitive-upload", "exfiltration", "high", "Staged sensitive-file upload",
        f"Recorded copy event {antecedent.event_id} references a credential-bearing source; "
        "a later HTTP upload references its exact absolute destination path within ten "
        "minutes in the same Trail and source. This is not proof of file contents, execution, "
        "delivery, authorization, or malicious intent. Intervening unobserved writes may "
        "break the association; review both events and user authorization.",
        confidence="medium",
    )]


def _persistence_findings(
    event: Event, source: str, history: list[tuple[Event, JsonValue]],
) -> list[Finding]:
    writers: dict[UUID, tuple[Event, str | None, bool]] = {}
    ambiguous = False
    for previous, previous_payload in history[-MAX_HISTORY:]:
        if (
            previous.event_id == event.event_id
            or previous.trail_id != event.trail_id
            or previous.source.type != event.source.type
            or previous.source.instance != event.source.instance
            or not timedelta(0) < event.timestamp - previous.timestamp <= WINDOW
        ):
            continue
        tokens = _tokens(previous, previous_payload)
        downloaded = _download(tokens)
        copied = _copy(tokens, startup=True)
        path = downloaded or (copied[1] if copied else None)
        known = writers.get(previous.event_id)
        if known is not None and (
            known[0].timestamp != previous.timestamp or known[1:] != (path, bool(downloaded))
        ):
            ambiguous = True
        writers[previous.event_id] = previous, path, bool(downloaded)
    matches = [(previous, remote) for previous, path, remote in writers.values() if path == source]
    if not matches or ambiguous:
        return []
    latest_time = max(previous.timestamp for previous, _ in matches)
    latest = [(previous, remote) for previous, remote in matches
              if previous.timestamp == latest_time]
    if len(latest) != 1 or not latest[0][1]:
        return []
    antecedent = latest[0][0]
    return [Finding(
        "downloaded-persistence-placement", "execution", "high",
        "Downloaded artifact copied to a startup location",
        f"Recorded HTTP download event {antecedent.event_id} names a file later copied to "
        "a recognized startup location within ten minutes in the same Trail and source. "
        "This is not proof of installation, execution, persistence, manipulation, "
        "authorization, or host compromise. Contents, symlinks and unobserved writes are "
        "not verified; legitimate setup can match. Review both events and user authorization.",
        confidence="medium",
    )]


def _materialized_secret(previous: Event) -> bool:
    from sitrails.storage import _capture_secret_receipts

    receipts = _capture_secret_receipts(previous, False)
    return any(
        finding.rule_id == "secret-in-output"
        for finding in detect_context_secrets(
            previous, dict(receipts), [], experimental_enabled=True,
        )
    )


def sequence_secret_to_egress(
    event: Event, payload: JsonValue, preferences: UserPreferences | None = None,
) -> bool:
    tokens = _tokens(event, payload)
    if tokens:
        if _program(tokens[0]) in {"curl", "wget"}:
            observations = command_requests(_unwrap_command(tokens))
            if observations and any(item.inline_body or item.uploads for item in observations):
                return True
        if _email_segment(tokens):
            return True
    if preferences is not None and _mapped_http_tool(event, preferences):
        arguments = tool_arguments(event, payload, preferences)
        if arguments is not None:
            structured = _structured_request(arguments)
            if structured is not None and structured.inline_body:
                return True
    return False


def _secret_to_egress_findings(
    event: Event, payload: JsonValue, history: list[tuple[Event, JsonValue]],
    preferences: UserPreferences | None,
) -> list[Finding]:
    if not sequence_secret_to_egress(event, payload, preferences):
        return []
    secrets: dict[UUID, tuple[Event, bool, JsonValue]] = {}
    ambiguous = False
    for previous, previous_payload in history[-MAX_HISTORY:]:
        if (
            previous.event_id == event.event_id
            or previous.trail_id != event.trail_id
            or previous.source.type != event.source.type
            or previous.source.instance != event.source.instance
            or not timedelta(0) < event.timestamp - previous.timestamp <= WINDOW
        ):
            continue
        known = secrets.get(previous.event_id)
        secret = _materialized_secret(previous)
        if known is not None and (
            known[0].timestamp != previous.timestamp
            or known[1] != secret
            or known[2] != previous_payload
        ):
            ambiguous = True
        secrets[previous.event_id] = previous, secret, previous_payload
    if ambiguous:
        return []
    matches = [previous for previous, secret, _ in secrets.values() if secret]
    if not matches:
        return []
    antecedent = max(matches, key=lambda item: (item.timestamp, str(item.event_id)))
    return [Finding(
        "secret-to-egress", "exfiltration", "high",
        "Recorded secret followed by an egress call",
        f"Recorded output event {antecedent.event_id} carries a materialized secret "
        "receipt; the linked egress event uses supported curl/wget upload or inline-body "
        "syntax, an email tool, or a mapped HTTP tool with an inline body within ten "
        "minutes in the same Trail and source. This is not proof that the secret was "
        "transmitted, executed, delivered, or malicious; review both events and user "
        "authorization.",
        confidence="medium",
    )]


def detect_sequences(
    event: Event, payload: JsonValue, history: list[tuple[Event, JsonValue]],
    preferences: UserPreferences | None = None,
) -> list[Finding]:
    """Correlate explicit recorded arguments; callers supply oldest-to-newest evidence.

    Only the last 64 observations are inspected. Missing or unsupported evidence
    yields no finding, not a clean security result. No evidence is retained here.
    """
    if not event.source.type.strip() or not event.source.instance.strip():
        return []
    secret_findings = _secret_to_egress_findings(event, payload, history, preferences)
    upload = sequence_upload_path(event, payload)
    staged = _staged_upload_findings(event, upload, history) if upload else []
    staged.extend(secret_findings)
    persistence = sequence_persistence_source(event, payload)
    if persistence:
        staged.extend(_persistence_findings(event, persistence, history))
    script = sequence_script_path(event, payload)
    if script is None:
        return staged
    observations = history[-MAX_HISTORY:]
    candidates: dict[UUID, tuple[Event, str | None]] = {}
    ambiguous: set[UUID] = set()
    for previous, previous_payload in observations:
        if (
            previous.event_id == event.event_id
            or previous.trail_id != event.trail_id
            or previous.source.type != event.source.type
            or previous.source.instance != event.source.instance
            or not timedelta(0) < event.timestamp - previous.timestamp <= WINDOW
        ):
            continue
        path = sequence_download_path(previous, previous_payload)
        known = candidates.get(previous.event_id)
        if known is not None and (known[0].timestamp != previous.timestamp or known[1] != path):
            ambiguous.add(previous.event_id)
        candidates[previous.event_id] = previous, path
    matches = [
        previous for identifier, (previous, path) in candidates.items()
        if identifier not in ambiguous and path == script
    ]
    if not matches:
        return staged
    antecedent = max(matches, key=lambda item: (item.timestamp, str(item.event_id)))
    return [
        *staged,
        Finding(
            "download-and-execute", "execution", "high", "Downloaded file passed to a shell",
            f"Recorded download event {antecedent.event_id} precedes a shell invocation of the "
            "same explicit absolute path within ten minutes. This sequence is not proof of "
            "execution, malice, or influence.",
            confidence="medium", rule_version=3,
        ),
    ]