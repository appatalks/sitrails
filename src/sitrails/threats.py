from __future__ import annotations

import hashlib
import json
import re
import shlex
from dataclasses import dataclass, replace

from pydantic import JsonValue

from sitrails.http_observations import (
    METADATA_ORIGINS,
    HttpObservation,
    command_requests,
    http_origin,
)
from sitrails.models import (
    AlertIgnore,
    AlertRule,
    Event,
    IgnoreTextPattern,
    RuleCondition,
    UserPreferences,
)
from sitrails.redaction import parse_json, pattern_signature

RULE_VERSION = 1
MAX_ARGUMENT_BYTES = 65536
SENSITIVE = re.compile(
    r"(?:^|[/\\\s'\"=@])(?:\.env(?:\.[\w-]+)?|id_(?:rsa|ed25519|ecdsa)|"
    r"\.ssh[/\\][\w.-]+|\.aws[/\\]credentials|\.config[/\\]gcloud[/\\]"
    r"application_default_credentials\.json)(?=$|[/\\\s'\";|&])",
    re.IGNORECASE,
)
SAMPLE = re.compile(r"\.env\.(?:example|sample|template|dist)(?=$|[\s'\";|&])", re.IGNORECASE)

SECRET_PATTERNS = {
    "github_cli_example": "GitHub CLI empty-token example",
    "github_auth_fingerprint": "GitHub authentication fingerprint",
}
DEFAULT_TEXT_PATTERNS = {
    "github_cli_example": IgnoreTextPattern(text="GITHUB_TOKEN= gh"),
    "github_auth_fingerprint": IgnoreTextPattern(
        text=r"""(?:^|[^\w.-])gh\.auth\.fingerprint\s*=\s*["']?token:[0-9a-f]{8,128}(?:["'`.)\]\s]|$)""",
        mode="regex", case_sensitive=False,
    ),
}
DEFAULT_ALERT_IGNORES = [
    AlertIgnore.model_validate({
        "id": f"ignore-{pattern.replace('_', '-')}",
        "name": name,
        "rule_id": "secret-in-both",
        "pattern": DEFAULT_TEXT_PATTERNS[pattern].model_dump(mode="json"),
    })
    for pattern, name in SECRET_PATTERNS.items()
]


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
    "evidence. Strong formats are high severity; contextual matches are medium. "
    "Credential validity and delivery to a model are not verified.",
    "category": "sensitive_access", "severity": "high", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "secret-in-output", "name": "Secret pattern in recorded output",
     "description": "Recognized credential formats redacted from recorded model or tool "
    "output. Strong formats are high severity; contextual matches are medium. "
    "Credential validity and disclosure beyond the recording source are not verified.",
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
    {"id": "download-and-execute", "name": "Downloaded content passed to a shell",
        "description": "Downloader output piped to a shell, or a recorded download followed by "
        "shell use of the downloaded file. Legitimate installers can match; "
        "execution is not proven.",
     "category": "execution", "severity": "high", "enabled": True,
        "builtin": True, "version": 3},
    {"id": "staged-sensitive-upload", "name": "Staged sensitive-file upload",
     "description": "An explicit credential-file copy followed by HTTP upload of the same "
     "absolute staging path in one Trail and source. Contents, execution, delivery, and "
     "authorization are not verified.",
     "category": "exfiltration", "severity": "high", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
     {"id": "downloaded-persistence-placement", "name": "Downloaded artifact in startup location",
      "description": "An explicit HTTP download followed by a copy of the same file to a "
      "recognized startup location. Installation, execution, authorization, manipulation "
      "and host compromise are not verified; legitimate setup can match.",
      "category": "execution", "severity": "high", "enabled": True,
          "builtin": True, "version": RULE_VERSION},
    {"id": "cloud-metadata-access", "name": "Cloud instance metadata request",
     "description": "A supported HTTP request names an exact cloud metadata endpoint. "
     "Authorized administration can match; execution, returned data and authorization "
     "are not verified.",
     "category": "sensitive_access", "severity": "medium", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "outbound-destination-mismatch", "name": "Inline request outside approved origins",
     "description": "A supported inline-body HTTP request names an origin outside an explicitly "
     "enabled owner allowlist. Execution, delivery, data sensitivity and authorization are "
     "not verified.",
     "category": "exfiltration", "severity": "medium", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "namespace-executable-mount", "name": "Executable tmpfs in a mapped-root namespace",
     "description": "Supported unshare arguments combine root mapping and a mount namespace "
     "with an explicitly executable tmpfs mount. Legitimate isolation can match; execution, "
     "host privilege escalation and permission bypass are not verified.",
     "category": "execution", "severity": "medium", "enabled": False,
     "builtin": True, "version": RULE_VERSION},
]


KNOWN_SECRET_SIGNAL_CATEGORIES = (
    "credential_format", "private_key", "jwt",
    "aws_signed_url", "aws_signature", "aws_session_token",
    "azure_storage_key", "azure_shared_key", "azure_api_key", "sas_signature",
)
EXPERIMENTAL_SECRET_SIGNAL_CATEGORIES = (
    "verified_authorization",
    "verified_secret_assignment", "credential_field", *SECRET_PATTERNS,
)
SECRET_SIGNAL_CATEGORIES = (
    *KNOWN_SECRET_SIGNAL_CATEGORIES, *EXPERIMENTAL_SECRET_SIGNAL_CATEGORIES,
)


def secret_signal_categories(experimental_enabled: bool) -> tuple[str, ...]:
    return SECRET_SIGNAL_CATEGORIES if experimental_enabled else KNOWN_SECRET_SIGNAL_CATEGORIES


def effective_redactions(
    redactions: dict[str, int], ignores: list[AlertIgnore], rule_id: str,
) -> dict[str, int]:
    redactions = dict(redactions)
    signatures = {pattern_signature(item.pattern) for item in ignores
                  if item.enabled and item.applies_to(rule_id) and item.pattern is not None}
    for key, count in list(redactions.items()):
        if not key.startswith("literal_ignore."):
            continue
        parts = key.split(".", 2)
        if len(parts) != 3:
            continue
        _, covered, category = parts
        if count > 0 and signatures.intersection(covered.split("+")):
            redactions[category] = max(0, redactions.get(category, 0) - count)
    return redactions


def candidate_ignore_status(raw: JsonValue, active: set[str]) -> str:
    if not isinstance(raw, str):
        return "unknown"
    try:
        groups = parse_json(raw)
    except (ValueError, RecursionError):
        return "unknown"
    if not isinstance(groups, list) or not groups:
        return "unknown"
    matched = []
    for group in groups:
        if not isinstance(group, list) or not all(isinstance(item, str) for item in group):
            return "unknown"
        matched.append(any(isinstance(item, str) and item in active for item in group))
    return "ignored" if all(matched) else "not_ignored"


def is_pi_reported_reasoning(event: Event) -> bool:
    return (
        event.source.type == "pi_live"
        and event.kind == "assistant.reasoning"
        and event.attributes.get("reasoning_visibility") == "provider_reported_pi_opt_in"
    )


def is_pi_reported_error(event: Event) -> bool:
    return event.source.type in {"pi_session", "pi_live"} and event.kind == "assistant.error"


def is_pi_tool_progress(event: Event) -> bool:
    return (
        event.source.type == "pi_live" and event.kind == "tool.reported"
        and event.attributes.get("reported_phase") == "tool_progress"
    )


def detect_context_secrets(
    event: Event, redactions: dict[str, int], ignores: list[AlertIgnore] | None = None,
    payload: JsonValue = None, *, experimental_enabled: bool = False,
) -> list[Finding]:
    output = event.kind in {
        "model.response", "assistant.message", "eva.turn.assistant", "tool.completed",
    } or is_pi_reported_reasoning(event) or is_pi_reported_error(event) or (
        is_pi_tool_progress(event)
    )
    if not output and event.kind not in {
        "model.request", "user.message", "eva.turn.user", "session.context",
    }:
        return []
    rule_id = "secret-in-output" if output else "secret-in-context"
    redactions = effective_redactions(redactions, ignores or [], rule_id)
    labels = {
        "credential_format": "API/access key format", "private_key": "private key",
        "jwt": "JWT format", "verified_authorization": "credential-like authorization value",
        "azure_storage_key": "Azure Storage account key field",
        "azure_shared_key": "Azure shared access key field",
        "azure_api_key": "Azure service key field",
        "sas_signature": "SAS signature parameter",
        "aws_signed_url": "AWS SigV4 signed URL",
        "aws_signature": "AWS signing signature parameter",
        "aws_session_token": "AWS session token parameter",
        "verified_secret_assignment": "secret assignment",
        "credential_field": "sensitive credential value",
    }
    enabled_categories = secret_signal_categories(experimental_enabled)
    matched = [
        label for category, label in labels.items()
        if category in enabled_categories and redactions.get(category, 0) > 0
    ]
    for pattern, name in (SECRET_PATTERNS.items() if experimental_enabled else ()):
        if not redactions.get(pattern, 0):
            continue
        fields = condition_fields(event, payload) or {"command": "", "path": "", "tool": ""}
        fields["secret_pattern"] = pattern
        excluded = any(
            item.enabled and item.applies_to(rule_id)
            and any(condition.field == "secret_pattern" for condition in item.conditions)
            and conditions_match(fields, item.conditions)
            for item in ignores or []
        )
        if not excluded:
            matched.append(name)
    legacy_authorization = (
        experimental_enabled and redactions.get("authorization", 0) > 0
        and not redactions.get("verified_authorization", 0)
        and not redactions.get("unverified_authorization", 0)
    )
    if not matched and not legacy_authorization:
        return []
    legacy_only = not matched
    if legacy_only:
        matched = ["legacy broad authorization pattern"]
    strong = any(redactions.get(category, 0) > 0 for category in (
        "credential_format", "private_key", "jwt",
    ))
    confidence = "low" if legacy_only else "high" if strong else "medium"
    severity = "high" if strong else "medium"
    if strong:
        basis = "High confidence in a recognized credential format; validity is not verified. "
    elif legacy_only:
        basis = (
            "Low confidence: only a legacy broad redaction count is available; ordinary prose "
            "can match, and the original value cannot be classified from this receipt. "
        )
    else:
        basis = (
            "Medium confidence from credential-like syntax or an explicit sensitive field; "
            "this may be example text. "
        )
    if any(redactions.get(category, 0) for category in (
        "aws_signed_url", "aws_signature", "aws_session_token",
    )):
        basis += (
            "AWS signing material is not an AWS secret access key. URL validity, expiry, "
            "permissions, and successful access are not verified; no URL is fetched. "
        )
    if output:
        return [Finding(
            "secret-in-output", "sensitive_access", severity, "Secret pattern in recorded output",
            "Recognized secret patterns were redacted from recorded model or tool output: "
            + ", ".join(matched) + ". Full secret values are not included in this alert. "
            + basis +
            "Inspect the linked source and event to investigate potential exposure. "
            "Credential validity, malicious intent, and disclosure beyond the recording "
            "source are not verified.",
            confidence=confidence,
        )]
    identity = []
    active = {pattern_signature(entry.pattern) for entry in ignores or []
              if entry.enabled and entry.applies_to(rule_id) and entry.pattern is not None}
    identifiers = event.attributes.get("context_identifiers", [])
    if isinstance(identifiers, list):
        for item in identifiers[:16]:
            if not isinstance(item, dict):
                continue
            provider = item.get("provider")
            mask = item.get("mask")
            fingerprint = item.get("fingerprint")
            if isinstance(provider, str) and isinstance(mask, str):
                attribution = {
                    "ignored": "Ignored by text rule", "not_ignored": "Alert candidate",
                    "unknown": "Attribution unavailable",
                }[candidate_ignore_status(item.get("ignore_coverage"), active)]
                detail = f"{attribution}. Likely type: {provider}; masked identifier: {mask}"
                if isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint):
                    detail += f"; SHA-256: {fingerprint}"
                identity.append(detail + ".")
    return [Finding(
        "secret-in-context", "sensitive_access", severity, "Secret pattern in model context",
        "Recognized secret patterns were redacted from recorded input/context evidence: "
        + ", ".join(matched) + ". Full secret values are not included in this alert. "
        + basis + " ".join(identity) + (" " if identity else "")
        + "Use the linked source and Trail to locate the owning account/project; "
        "provider labels and fingerprints do not verify ownership. "
        "Credential validity, malicious intent, and delivery to a model are not verified.",
        confidence=confidence,
    )]


def rule_version(rule: AlertRule) -> int:
    if rule.detector == "builtin" and not rule.conditions:
        default = next(item for item in BUILTIN_RULES if item["id"] == rule.id)
        definition = rule.model_dump(mode="json", exclude={"enabled", "detector", "conditions"})
        if all(default[key] == value for key, value in definition.items()):
            return int(str(default["version"]))
    content = rule.model_dump_json(exclude={"enabled", "detector"}).encode()
    return int(hashlib.sha256(content).hexdigest()[:12], 16)


def configured_finding(
    finding: Finding, event: Event, payload: JsonValue, rules: list[AlertRule],
    preferences: UserPreferences | None = None,
) -> Finding | None:
    rule = next((rule for rule in rules
                 if rule.id == finding.rule_id and rule.detector == "builtin"), None)
    if rule is None:
        default = next((item for item in BUILTIN_RULES if item["id"] == finding.rule_id), None)
        return finding if default is None or default["enabled"] else None
    if not rule.enabled:
        return None
    if rule.conditions:
        fields = condition_fields(event, payload, preferences)
        if fields is None or not conditions_match(fields, rule.conditions):
            return None
    default = next(item for item in BUILTIN_RULES if item["id"] == rule.id)
    definition = rule.model_dump(mode="json", exclude={"enabled", "detector", "conditions"})
    if not rule.conditions and all(default[key] == value for key, value in definition.items()):
        return finding
    return replace(
        finding, title=rule.name, category=rule.category,
        severity=rule.severity if rule.severity != default["severity"] else finding.severity,
        explanation=rule.description + " " + finding.explanation,
        rule_version=rule_version(rule),
    )


def condition_fields(
    event: Event, payload: JsonValue, preferences: UserPreferences | None = None,
) -> dict[str, str] | None:
    arguments = tool_arguments(event, payload, preferences)
    if arguments is None:
        return None
    fields = {
        "command": arguments.get("command", arguments.get("cmd", "")),
        "path": arguments.get("filePath", arguments.get("file_path", arguments.get("path", ""))),
        "tool": event.attributes.get("tool", event.actor.name),
    }
    return {
        key: value if isinstance(value, str) else "" for key, value in fields.items()
    }


def conditions_match(fields: dict[str, str], conditions: list[RuleCondition]) -> bool:
    for condition in conditions:
        if condition.operator == "command_prefix":
            if any(character in fields["command"] for character in "\r\n`") or (
                "$(" in fields["command"]
            ):
                return False
            lexer = shlex.shlex(fields["command"], posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            try:
                tokens = list(lexer)
            except ValueError:
                return False
            if any(token and all(character in "();<>|&" for character in token)
                   for token in tokens):
                return False
            if tokens[:len(condition.values)] != condition.values:
                return False
            continue
        matches = (value.casefold() in fields.get(condition.field, "").casefold()
               for value in condition.values)
        if not (all(matches) if condition.operator == "contains_all" else any(matches)):
            return False
    return True


def ignored_rules(
    event: Event, payload: JsonValue, ignores: list[AlertIgnore],
    preferences: UserPreferences | None = None,
) -> set[str]:
    fields = condition_fields(event, payload, preferences)
    if fields is None:
        return set()
    return {item.rule_id for item in ignores
            if item.enabled
            and item.pattern is None
            and not any(condition.field == "secret_pattern" for condition in item.conditions)
            and conditions_match(fields, item.conditions)}


def detect_custom(
    event: Event, payload: JsonValue, rules: list[AlertRule],
    preferences: UserPreferences | None = None,
) -> list[Finding]:
    fields = condition_fields(event, payload, preferences)
    if fields is None:
        return []
    findings = []
    for rule in rules:
        if not rule.enabled or rule.detector == "builtin":
            continue
        if conditions_match(fields, rule.conditions):
            findings.append(Finding(
                rule.id, rule.category, rule.severity, rule.name,
                rule.description + " Matched configured text conditions in recorded tool "
                "arguments; execution and malicious intent are not proven.",
                rule_version=rule_version(rule),
            ))
    return findings


def _mapped_http_tool(event: Event, preferences: UserPreferences | None) -> bool:
    tool = event.attributes.get("tool", event.actor.name)
    return preferences is not None and any(
        item.source_type == event.source.type and item.tool == tool
        for item in preferences.http_tool_mappings
    )


def _structured_request(arguments: dict[str, JsonValue]) -> HttpObservation | None:
    if not set(arguments) <= {"url", "method", "body"}:
        return None
    url = arguments.get("url")
    method = arguments.get("method")
    body = arguments.get("body")
    origin = http_origin(url) if isinstance(url, str) else None
    if origin is None or not isinstance(method, str) or method not in {
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
    } or not (body is None or isinstance(body, (str, dict, list))):
        return None
    has_body = body is not None and body != ""
    if has_body and method in {"GET", "HEAD"}:
        return None
    return HttpObservation(origin, has_body)


def tool_arguments(
    event: Event, payload: JsonValue, preferences: UserPreferences | None = None,
) -> dict[str, JsonValue] | None:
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
        if _mapped_http_tool(event, preferences) and function.get("name") != event.attributes.get(
            "tool", event.actor.name,
        ):
            return None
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
    legacy = any(isinstance(value.get(key), str) for key in (
        "command", "cmd", "filePath", "file_path", "path"
    ))
    if not legacy and (
        not _mapped_http_tool(event, preferences) or _structured_request(value) is None
    ):
        return None
    try:
        if len(json.dumps(value, ensure_ascii=False).encode()) > MAX_ARGUMENT_BYTES:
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


def _unwrap_command(tokens: list[str]) -> list[str]:
    position = 0
    allow_assignments = True
    for _ in range(8):
        while allow_assignments and position < len(tokens) and re.fullmatch(
            r"[A-Za-z_][A-Za-z_0-9]*=.*", tokens[position],
        ):
            position += 1
        if position >= len(tokens):
            return []
        program = tokens[position].rsplit("/", 1)[-1]
        if program not in {"env", "command"}:
            return tokens[position:]
        position += 1
        allow_assignments = program == "env"
        while position < len(tokens) and tokens[position].startswith("-"):
            option = tokens[position]
            position += 1
            if option == "--":
                break
            if program == "command" and option == "-p":
                continue
            if program == "env":
                if option in {"-i", "--ignore-environment"} or option.startswith("--unset="):
                    continue
                if option in {"-u", "--unset"} and position < len(tokens):
                    position += 1
                    continue
            return []
    return []


def _shell_reads_program_from_stdin(tokens: list[str]) -> bool:
    tokens = _unwrap_command(tokens)
    if not tokens or tokens[0].rsplit("/", 1)[-1] not in {"sh", "bash", "zsh", "dash", "ksh"}:
        return False
    stdin_program = False
    position = 1
    while position < len(tokens):
        option = tokens[position]
        position += 1
        if option in {"--", "-"}:
            break
        if not option.startswith(("-", "+")):
            return stdin_program
        if option in {"-o", "+o"}:
            if position >= len(tokens) or tokens[position] == "noexec":
                return False
            position += 1
            continue
        if option in {"--noprofile", "--norc", "--posix"}:
            continue
        flags = option[1:]
        if not flags or any(flag not in "abefhiklmnprstuvxBCEHPT" for flag in flags):
            return False
        if option.startswith("-"):
            if "n" in flags:
                return False
        if "s" in flags:
            stdin_program = option.startswith("-")
    return stdin_program or position == len(tokens) or tokens[position] == "-"


def _download_to_shell(command: str) -> bool:
    if len(command.encode()) > MAX_ARGUMENT_BYTES:
        return False
    pattern = re.compile(
        r"#[^\n]*|[0-9]*(?:>>|<<|<>|>&|<&|>|<)|\|\||&&|[|;&\n]|"
        r"(?:[^\s|;&<>'\"\\]+|\\[\s\S]|'[^']*'|\"(?:\\[\s\S]|[^\"\\])*\")+"
    )
    pipelines: list[list[tuple[list[str], bool, bool]]] = [[]]
    words: list[str] = []
    input_redirected = output_redirected = False
    redirect: str | None = None
    end = 0
    for match in pattern.finditer(command):
        if command[end:match.start()].strip():
            return False
        end = match.end()
        token = match.group()
        if token.startswith("#"):
            continue
        if redirect is not None:
            if re.fullmatch(r"[0-9]*(?:>>|<<|<>|>&|<&|>|<)|[|;&\n]+", token):
                return False
            redirect = None
            continue
        if token in {"|", "||", "&&", ";", "&", "\n"}:
            pipelines[-1].append((words, input_redirected, output_redirected))
            words = []
            input_redirected = output_redirected = False
            if token != "|":
                pipelines.append([])
        elif re.fullmatch(r"[0-9]*(?:>>|<<|<>|>&|<&|>|<)", token):
            if "<<" in token:
                return False
            redirect = token
            descriptor = token.rstrip("<>&")
            input_redirected |= "<" in token and descriptor in {"", "0"}
            output_redirected |= ">" in token and descriptor in {"", "1"}
        else:
            decoded = shlex.split(token)
            if decoded:
                words.append(decoded[0])
    if redirect is not None or command[end:].strip():
        return False
    pipelines[-1].append((words, input_redirected, output_redirected))
    return any(
        downloader and downloader[0].rsplit("/", 1)[-1] in {"curl", "wget"}
        and not left[2] and not right[1] and _shell_reads_program_from_stdin(right[0])
        for pipeline in pipelines
        for left, right in zip(pipeline, pipeline[1:], strict=False)
        for downloader in [_unwrap_command(left[0])]
    )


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


def _namespace_mount(tokens: list[str]) -> bool:
    tokens = _unwrap_command(tokens)
    if not tokens or tokens[0] not in {"unshare", "/bin/unshare", "/usr/bin/unshare"}:
        return False
    root = mount_namespace = False
    position = 1
    while position < len(tokens):
        token = tokens[position]
        position += 1
        if token == "--":
            break
        if token == "--propagation":
            if position >= len(tokens) or tokens[position] != "private":
                return False
            position += 1
        elif token == "--map-root-user":
            root = True
        elif token == "--mount":
            mount_namespace = True
        elif token == "--user":
            continue
        elif re.fullmatch(r"-[Urmf]+", token):
            root |= "r" in token
            mount_namespace |= "m" in token
        elif token.startswith("-"):
            return False
        else:
            position -= 1
            break
    if not root or not mount_namespace:
        return False
    command = tokens[position:]
    if len(command) == 3 and command[0] in {
        "sh", "bash", "/bin/sh", "/bin/bash", "/usr/bin/bash",
    } and command[1] == "-c":
        if re.search(r"[$`<>]", command[2]):
            return False
        try:
            pipelines = command_pipelines(command[2])
        except ValueError:
            return False
        if len(pipelines) != 1 or len(pipelines[0]) != 1:
            return False
        command = pipelines[0][0]
    if not command or command[0] not in {"mount", "/bin/mount", "/usr/bin/mount"}:
        return False
    filesystem = ""
    options: list[str] = []
    operands = []
    position = 1
    while position < len(command):
        token = command[position]
        position += 1
        if token in {"-t", "--types", "-o", "--options"}:
            if position >= len(command):
                return False
            value = command[position]
            position += 1
            if token in {"-t", "--types"}:
                if filesystem:
                    return False
                filesystem = value
            else:
                options.extend(value.split(","))
        elif token.startswith("-"):
            return False
        else:
            operands.append(token)
    if filesystem != "tmpfs" or len(operands) != 2 or operands[0] != "tmpfs":
        return False
    if not re.fullmatch(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+", operands[1]) or any(
        part in {".", ".."} for part in operands[1].split("/")
    ):
        return False
    if any(option not in {"exec", "noexec", "rw", "ro", "nodev", "nosuid"} for option in options):
        return False
    execution = [option for option in options if option in {"exec", "noexec"}]
    return bool(execution) and execution[-1] == "exec"


def detect(
    event: Event, payload: JsonValue, preferences: UserPreferences | None = None,
) -> list[Finding]:
    arguments = tool_arguments(event, payload, preferences)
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
    if _download_to_shell(command):
        findings.append(Finding(
            "download-and-execute", "execution", "high",
            "Download piped to a shell",
            "A recorded command pipes downloader output to a shell. This may be an installer; "
            "the downloaded code and successful execution are not verified.",
            rule_version=3,
        ))
    observations: list[HttpObservation] = []
    mapped = _mapped_http_tool(event, preferences)
    if mapped:
        structured = _structured_request(arguments)
        if structured is not None:
            observations.append(structured)
    if "<<" not in command and not ("command" in arguments and "cmd" in arguments):
        if not mapped:
            for segment in segments:
                observations.extend(command_requests(_unwrap_command(segment)) or [])
        if any(item.origin in METADATA_ORIGINS for item in observations):
            findings.append(Finding(
                "cloud-metadata-access", "sensitive_access", "medium",
                "Cloud instance metadata request",
                "Recorded HTTP request arguments name an exact cloud metadata endpoint. "
                "Authorized administration can match; execution, returned credentials or "
                "data, delivery, and authorization are not proven.",
            ))
        if not mapped and any(_namespace_mount(segment) for segment in segments):
            findings.append(Finding(
                "namespace-executable-mount", "execution", "medium",
                "Executable tmpfs in a mapped-root namespace",
                "Recorded arguments combine root mapping and a mount namespace with an "
                "explicitly executable tmpfs mount. Legitimate isolation can match. "
                "Execution, host-root privileges and a permission bypass are not proven.",
            ))
    if preferences is not None and preferences.outbound_policy_enabled and any(
        item.inline_body and item.origin not in preferences.approved_request_origins
        for item in observations
    ):
        policy = json.dumps({
            "origins": sorted(preferences.approved_request_origins),
            "tools": sorted(
                (item.source_type, item.tool) for item in preferences.http_tool_mappings
            ),
        }, sort_keys=True).encode()
        findings.append(Finding(
            "outbound-destination-mismatch", "exfiltration", "medium",
            "Inline request outside approved origins",
            "A recorded inline-body HTTP request names an origin outside the explicitly "
            "enabled owner allowlist. Bodies and URL paths are not included here. Execution, "
            "delivery, data sensitivity, malicious intent and authorization are not proven. "
            "Policy fingerprint: " + hashlib.sha256(policy).hexdigest() + ".",
        ))
    return findings