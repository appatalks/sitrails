from __future__ import annotations

import hashlib
import json
import re
import shlex
from dataclasses import dataclass

from pydantic import JsonValue

from sitrails.models import AlertRule, Event

RULE_VERSION = 1
MAX_ARGUMENT_BYTES = 65536
SENSITIVE = re.compile(
    r"(?:^|[/\\\s'\"=@])(?:\.env(?:\.[\w-]+)?|id_(?:rsa|ed25519|ecdsa)|"
    r"\.ssh[/\\][\w.-]+|\.aws[/\\]credentials|\.config[/\\]gcloud[/\\]"
    r"application_default_credentials\.json)(?=$|[/\\\s'\";|&])",
    re.IGNORECASE,
)
SAMPLE = re.compile(r"\.env\.(?:example|sample|template|dist)(?=$|[\s'\";|&])", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    title: str
    explanation: str
    confidence: str = "medium"
    rule_version: int = RULE_VERSION


BUILTIN_RULES: list[dict[str, JsonValue]] = [
    {"id": "secret-in-context", "name": "Secret pattern in model context",
     "description": "Recognized credential formats redacted from recorded input/context "
     "evidence. Credential validity and delivery to a model are not verified.",
     "category": "sensitive_access", "severity": "high", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "secret-in-output", "name": "Secret pattern in recorded output",
     "description": "Recognized credential formats redacted from recorded model or tool "
     "output. Credential validity and disclosure beyond the recording source are not verified.",
     "category": "sensitive_access", "severity": "high", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "sensitive-file-access", "name": "Sensitive-file references",
     "description": "Credential-bearing paths in recorded tool arguments; sample .env files "
     "are excluded. Access and disclosure are not proven.",
     "category": "sensitive_access", "severity": "medium", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "potential-exfiltration", "name": "Potential sensitive-file upload",
        "description": "Curl or wget file-upload syntax referencing a sensitive path and HTTP "
        "destination. "
     "Execution and delivery are not proven.",
     "category": "exfiltration", "severity": "high", "enabled": True,
        "builtin": True, "version": 2},
    {"id": "download-and-execute", "name": "Download piped to a shell",
     "description": "Downloader output piped to a shell. Legitimate installers can match.",
     "category": "execution", "severity": "high", "enabled": True,
    "builtin": True, "version": 2},
]


def detect_context_secrets(event: Event, redactions: dict[str, int]) -> list[Finding]:
    output = event.kind in {
        "model.response", "assistant.message", "eva.turn.assistant", "tool.completed",
    }
    if not output and event.kind not in {"model.request", "user.message", "eva.turn.user"}:
        return []
    labels = {
        "credential_format": "API/access key format", "private_key": "private key",
        "jwt": "JWT format", "authorization": "authorization header format",
    }
    matched = [label for category, label in labels.items() if redactions.get(category, 0) > 0]
    if not matched:
        return []
    if output:
        return [Finding(
            "secret-in-output", "sensitive_access", "high", "Secret pattern in recorded output",
            "Recognized secret patterns were redacted from recorded model or tool output: "
            + ", ".join(matched) + ". Full secret values are not included in this alert. "
            "Inspect the linked source and event to investigate potential exposure. "
            "Credential validity, malicious intent, and disclosure beyond the recording "
            "source are not verified.",
        )]
    identity = []
    identifiers = event.attributes.get("context_identifiers", [])
    if isinstance(identifiers, list):
        for item in identifiers[:16]:
            if not isinstance(item, dict):
                continue
            provider = item.get("provider")
            mask = item.get("mask")
            fingerprint = item.get("fingerprint")
            if isinstance(provider, str) and isinstance(mask, str):
                detail = f"Likely type: {provider}; masked identifier: {mask}"
                if isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint):
                    detail += f"; SHA-256: {fingerprint}"
                identity.append(detail + ".")
    return [Finding(
        "secret-in-context", "sensitive_access", "high", "Secret pattern in model context",
        "Recognized secret patterns were redacted from recorded input/context evidence: "
        + ", ".join(matched) + ". Full secret values are not included in this alert. "
        + " ".join(identity) + (" " if identity else "")
        + "Use the linked source and Trail to locate the owning account/project; "
        "provider labels and fingerprints do not verify ownership. "
        "Credential validity, malicious intent, and delivery to a model are not verified.",
    )]


def rule_version(rule: AlertRule) -> int:
    content = rule.model_dump_json(exclude={"enabled"}).encode()
    return int(hashlib.sha256(content).hexdigest()[:12], 16)


def detect_custom(event: Event, payload: JsonValue, rules: list[AlertRule]) -> list[Finding]:
    arguments = tool_arguments(event, payload)
    if arguments is None:
        return []
    fields = {
        "command": arguments.get("command", arguments.get("cmd", "")),
        "path": arguments.get("filePath", arguments.get("file_path", arguments.get("path", ""))),
        "tool": event.attributes.get("tool", event.actor.name),
    }
    normalized = {
        key: value.casefold() if isinstance(value, str) else "" for key, value in fields.items()
    }
    findings = []
    for rule in rules:
        if not rule.enabled:
            continue
        matched = True
        for condition in rule.conditions:
            text = normalized[condition.field]
            matches = (value.casefold() in text for value in condition.values)
            if not (all(matches) if condition.operator == "contains_all" else any(matches)):
                matched = False
                break
        if matched:
            findings.append(Finding(
                rule.id, rule.category, rule.severity, rule.name,
                rule.description + " Matched configured text conditions in recorded tool "
                "arguments; execution and malicious intent are not proven.",
                rule_version=rule_version(rule),
            ))
    return findings


def tool_arguments(event: Event, payload: JsonValue) -> dict[str, JsonValue] | None:
    if event.kind not in {"tool.declared", "tool.started", "tool.reported", "tool.completed"}:
        return None
    if not isinstance(payload, dict):
        return None
    value = payload.get("arguments", payload.get("input", payload.get("parameters")))
    native = payload.get("toolSpecificData")
    if value is None and isinstance(native, dict):
        value = native.get("rawInput")
        if native.get("kind") == "terminal":
            command_line = native.get("commandLine")
            if isinstance(command_line, dict):
                command_line = command_line.get("original")
            value = {"command": command_line}
    function = payload.get("function")
    if isinstance(function, dict):
        value = function.get("arguments")
    if isinstance(value, str):
        if len(value.encode()) > MAX_ARGUMENT_BYTES:
            return None
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return None
    if not isinstance(value, dict):
        return None
    if not any(isinstance(value.get(key), str) for key in (
        "command", "cmd", "filePath", "file_path", "path"
    )):
        return None
    try:
        if len(json.dumps(value).encode()) > MAX_ARGUMENT_BYTES:
            return None
    except (ValueError, RecursionError):
        return None
    return value


def command_pipelines(command: str) -> list[list[list[str]]]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars="|;&\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    pipelines: list[list[list[str]]] = [[[]]]
    for token in lexer:
        if token and all(character in "|;&\n" for character in token):
            if token == "|":
                pipelines[-1].append([])
            else:
                pipelines.append([[]])
        else:
            pipelines[-1][-1].append(token)
    return [[segment for segment in pipeline if segment] for pipeline in pipelines]


def command_segments(command: str) -> list[list[str]]:
    return [segment for pipeline in command_pipelines(command) for segment in pipeline]


def sensitive_upload(tokens: list[str], program: str = "curl") -> bool:
    for index, token in enumerate(tokens):
        option, separator, value = token.partition("=")
        if not separator:
            value = tokens[index + 1] if index + 1 < len(tokens) else ""
        if program == "wget":
            if option not in {"--post-file", "--body-file"}:
                continue
            filename = value
        elif option in {"-T", "--upload-file"}:
            filename = value
        elif option in {"-d", "--data", "--data-binary"} and value.startswith("@"):
            filename = value[1:]
        elif option in {"-F", "--form"} and "=@" in value:
            filename = value.split("=@", 1)[1]
        elif token.startswith(("-d@", "-T")) and len(token) > 2:
            filename = token[3:] if token.startswith("-d@") else token[2:]
        elif token.startswith("-F") and "=@" in token:
            filename = token.split("=@", 1)[1]
        else:
            continue
        if SENSITIVE.search(SAMPLE.sub("", filename)):
            return True
    return False


def detect(event: Event, payload: JsonValue) -> list[Finding]:
    arguments = tool_arguments(event, payload)
    if arguments is None:
        return []
    command = arguments.get("command", arguments.get("cmd", ""))
    path = arguments.get("filePath", arguments.get("file_path", arguments.get("path", "")))
    command = command if isinstance(command, str) else ""
    path = path if isinstance(path, str) else ""
    if len((command + path).encode()) > MAX_ARGUMENT_BYTES:
        return []
    try:
        pipelines = command_pipelines(command)
    except ValueError:
        return []
    segments = [segment for pipeline in pipelines for segment in pipeline]
    active = [segment for segment in segments
              if segment[0].rsplit("/", 1)[-1].lower() not in {"echo", "printf"}]
    text = SAMPLE.sub("", " ".join(" ".join(segment) for segment in active) + " " + path)
    sensitive = SENSITIVE.search(text) is not None
    findings = []
    if sensitive:
        findings.append(Finding(
            "sensitive-file-access", "sensitive_access", "medium",
            "Sensitive-file reference in tool arguments",
            "Recorded tool arguments reference a credential-bearing path. "
            "This may be authorized work; file access and secret disclosure are not proven.",
        ))
    uploads = [segment for segment in active
               if segment[0].rsplit("/", 1)[-1] in {"curl", "wget"}]
    upload = any(
        sensitive_upload(segment[1:], segment[0].rsplit("/", 1)[-1])
        and any(token.startswith(("http://", "https://")) for token in segment[1:])
        for segment in uploads
    )
    if upload:
        findings.append(Finding(
            "potential-exfiltration", "exfiltration", "high",
            "Potential sensitive-file upload requested",
            "A recorded curl or wget command combines a sensitive-file reference, an upload "
            "option, "
            "and an HTTP destination. Execution, delivery, and malicious intent are not proven.",
            rule_version=2,
        ))
    if (
        any(
            left[0].rsplit("/", 1)[-1] in {"curl", "wget"}
            and right[0].rsplit("/", 1)[-1] in {"sh", "bash", "zsh", "dash", "ksh"}
            for pipeline in pipelines
            for left, right in zip(pipeline, pipeline[1:], strict=False)
        )
        and re.search(r"\|\s*(?:(?:/usr)?/bin/)?(?:ba|z|da|k)?sh(?:\s|$)", command)
    ):
        findings.append(Finding(
            "download-and-execute", "execution", "high",
            "Download piped to a shell",
            "A recorded command pipes downloader output to a shell. This may be an installer; "
            "the downloaded code and successful execution are not verified.",
            rule_version=2,
        ))
    return findings