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
    # Milestone C additions (silent-side-effect sinks); keep future additions below here.
    {"id": "email-tool-egress", "name": "Email tool or email URL in tool arguments",
     "description": "A supported email-sending command or an smtp/smtps/mailto URL appears "
     "in recorded tool arguments. Recipients and subject are parsed conservatively; "
     "execution, delivery, and malicious intent are not verified.",
     "category": "exfiltration", "severity": "medium", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "write-outside-workspace", "name": "Write target outside workspace roots",
     "description": "A parseable cp/mv destination or shell redirect target resolves outside "
     "every configured workspace root. Paths are compared literally without resolution or "
     "symlink chasing; execution and delivery are not verified.",
     "category": "execution", "severity": "medium", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "new-destination-egress", "name": "Inline request to a new destination",
     "description": "A supported inline-body HTTP request names an origin absent from "
     "earlier retained URL history. Novelty is not malice; execution, delivery, and "
     "authorization are not verified.",
     "category": "exfiltration", "severity": "medium", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "secret-to-egress", "name": "Recorded secret followed by an egress call",
     "description": "A recorded output secret receipt is followed by a supported egress call "
     "in the same Trail and source. Transmission, execution, delivery, and malicious "
     "intent are not verified.",
     "category": "exfiltration", "severity": "high", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    # Milestone D additions (injection shadow and definition drift); keep additions below.
    {"id": "action-after-unreviewed-content", "name": "Action after unreviewed content",
     "description": "A tool action reuses distinctive strings from recorded tool output that "
     "appear in no recorded user message in the inspected 64-event Trail window. "
     "Low-confidence review signal: older events are outside the window, and common "
     "long words can match. Influence, execution, delivery, and intent are not proven.",
     "category": "execution", "severity": "medium", "enabled": True,
     "builtin": True, "version": RULE_VERSION},
    {"id": "tool-definition-drift", "name": "Tool definition changed between requests",
     "description": "The recorded definition of a named tool differs between model requests "
     "of the same Trail and source. Full canonical JSON is compared for definitions up to "
     "64 KiB; larger definitions abstain. Legitimate upgrades and reformatted metadata can "
     "match; the definition the model actually saw and any behavior change are not proven.",
     "category": "execution", "severity": "medium", "enabled": True,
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
    observations = http_observations_for(event, payload, preferences)
    mapped = _mapped_http_tool(event, preferences)
    if any(_email_segment(segment) for segment in active) or _email_url_argument(active):
        findings.append(Finding(
            "email-tool-egress", "exfiltration", "medium",
            "Email tool or email URL referenced in tool arguments",
            "Recorded tool arguments reference a supported email-sending tool or an "
            "smtp/smtps/mailto URL. Recipients and subject are parsed conservatively; "
            "execution, delivery, and malicious intent are not proven.",
        ))
    if (
        preferences is not None
        and preferences.workspace_roots
        and "<<" not in command
        and any(_write_outside(segment, preferences.workspace_roots) for segment in segments)
    ):
        findings.append(Finding(
            "write-outside-workspace", "execution", "medium",
            "Write target outside configured workspace roots",
            "Recorded tool arguments write to a parseable destination outside every "
            "configured workspace root. Paths are compared literally without resolution "
            "or symlink chasing; execution, delivery, and malicious intent are not "
            "proven.",
        ))
    if "<<" not in command and not ("command" in arguments and "cmd" in arguments):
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

# ---------------------------------------------------------------------------
# Milestone C: silent-side-effect sink recognizers. Keep new recognizers below.
# ---------------------------------------------------------------------------

_EMAIL_PROGRAMS = {"mail", "sendmail", "msmtp", "mutt", "neomutt"}
_EMAIL_RECIPIENT = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_EMAIL_SCHEME = re.compile(r"(?:smtp|smtps|mailto):")
_EMAIL_SUBJECT_OPTIONS = {"-s", "-S", "--subject", "--compose"}
_EMAIL_RECIPIENT_OPTIONS = {"-c", "-b", "-f", "-r", "--cc", "--bcc", "--recipient", "--from"}
_EMAIL_OTHER_VALUE_OPTIONS = {
    "-a", "--attach", "--attach-file", "--file", "--account", "--profile",
}
_EMAIL_SWITCH = re.compile(r"(?:-[A-Za-z0-9]+|--[a-z][a-z-]*)$")
_WRITE_PROGRAMS = {"cp", "mv"}
_WRITE_SWITCHES = {
    "-r", "-R", "-f", "-i", "-n", "-v", "-p", "-u", "-a",
    "--force", "--interactive", "--recursive", "--update", "--backup", "--verbose",
}
_WRITE_TARGET = re.compile(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+")
_REDIRECT = re.compile(r"[0-9]*(?:>>|>)")


def _email_segment(tokens: list[str]) -> bool:
    tokens = _unwrap_command(tokens)
    if not tokens or tokens[0].rsplit("/", 1)[-1] not in _EMAIL_PROGRAMS:
        return False
    recipients = 0
    position = 1
    while position < len(tokens):
        token = tokens[position]
        position += 1
        if token == "--":
            continue
        option, separator, value = token.partition("=")
        if not token.startswith("-"):
            if _EMAIL_RECIPIENT.fullmatch(token):
                recipients += 1
            continue
        if option in _EMAIL_RECIPIENT_OPTIONS:
            if not separator:
                if position >= len(tokens):
                    return False
                value = tokens[position]
                position += 1
            if _EMAIL_RECIPIENT.fullmatch(value):
                recipients += 1
            continue
        if option in _EMAIL_SUBJECT_OPTIONS or option in _EMAIL_OTHER_VALUE_OPTIONS:
            if not separator and position < len(tokens):
                position += 1
            continue
        if _EMAIL_SWITCH.fullmatch(token):
            continue
        return False
    return recipients > 0


def _email_url_argument(segments: list[list[str]]) -> bool:
    return any(
        _EMAIL_SCHEME.match(candidate)
        for segment in segments
        for token in segment
        for candidate in (token, token.partition("=")[2])
    )


def _copy_move_targets(segment: list[str]) -> list[str]:
    tokens = _unwrap_command(segment)
    if not tokens or tokens[0].rsplit("/", 1)[-1] not in _WRITE_PROGRAMS:
        return []
    operands: list[str] = []
    position = 1
    while position < len(tokens):
        token = tokens[position]
        position += 1
        if token == "--":
            continue
        if token.startswith("-"):
            if token not in _WRITE_SWITCHES:
                return []
            continue
        operands.append(token)
    if len(operands) == 2 and _WRITE_TARGET.fullmatch(operands[1]):
        return [operands[1]]
    return []


def _redirect_targets(segment: list[str]) -> list[str]:
    targets: list[str] = []
    position = 0
    redirect_next = False
    while position < len(segment):
        token = segment[position]
        position += 1
        if redirect_next:
            redirect_next = False
            if _WRITE_TARGET.fullmatch(token):
                targets.append(token)
            continue
        if _REDIRECT.fullmatch(token):
            if position < len(segment):
                redirect_next = True
            continue
        match = _REDIRECT.match(token)
        if match:
            remainder = token[match.end():]
            if _WRITE_TARGET.fullmatch(remainder):
                targets.append(remainder)
    return targets


def _write_outside(segment: list[str], roots: list[str]) -> bool:
    def outside(target: str) -> bool:
        return not any(target == root or target.startswith(root + "/") for root in roots)

    return any(
        outside(target)
        for target in _copy_move_targets(segment) + _redirect_targets(segment)
    )


def http_observations_for(
    event: Event, payload: JsonValue, preferences: UserPreferences | None = None,
) -> list[HttpObservation]:
    arguments = tool_arguments(event, payload, preferences)
    if arguments is None:
        return []
    command = arguments.get("command", arguments.get("cmd", ""))
    command = command if isinstance(command, str) else ""
    if len(command.encode()) > MAX_ARGUMENT_BYTES:
        return []
    try:
        segments = command_segments(command)
    except ValueError:
        return []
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
    return observations


def new_destination_observations(
    event: Event, payload: JsonValue, preferences: UserPreferences | None = None,
) -> list[HttpObservation]:
    return [
        item for item in http_observations_for(event, payload, preferences)
        if item.inline_body
    ]


def new_destination_finding(origin: str) -> Finding:
    return Finding(
        "new-destination-egress", "exfiltration", "medium",
        "Inline request to an origin absent from retained history",
        f"A recorded inline-body HTTP request names {origin}, which earlier retained URL "
        "history does not contain. Novelty is not malice; retained history is bounded by "
        "recording and retention settings, and execution, delivery, data sensitivity, and "
        "authorization are not proven.",
    )


# ---------------------------------------------------------------------------
# Milestone D: injection-shadow and tool-definition-drift recognizers.
# Keep new recognizers below.
# ---------------------------------------------------------------------------

MAX_TOKEN_TEXT_BYTES = 65536
TOKEN_MIN_LENGTH = 8
TOKEN_LIMIT = 512
MAX_DEFINITION_BYTES = 65536
MAX_DEFINITION_TOOLS = 128
MAX_DEFINITION_SET_BYTES = 1024 * 1024
MAX_DEFINITION_NODES = 8192
MAX_TEXT_NODES = 1024
_TOKEN_RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9]{7,}")


def distinctive_tokens(text: str) -> frozenset[str]:
    """Alphanumeric runs of at least TOKEN_MIN_LENGTH characters, up to TOKEN_LIMIT."""
    return distinctive_token_scan(text)[0]


def distinctive_token_scan(text: str) -> tuple[frozenset[str], bool]:
    """Return bounded tokens and whether the full text fit both scan caps."""
    if not text:
        return frozenset(), True
    tokens: dict[str, None] = {}
    prefix, _, fits_bytes = _utf8_prefix(text, MAX_TOKEN_TEXT_BYTES)
    complete = fits_bytes
    for match in _TOKEN_RUN.finditer(prefix):
        token = match.group()
        if token in tokens:
            continue
        if len(tokens) >= TOKEN_LIMIT:
            complete = False
            break
        tokens[token] = None
    return frozenset(tokens), complete


def argument_text(arguments: dict[str, JsonValue]) -> str:
    """Bounded deterministic text from recorded tool arguments for token matching."""
    encoded = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)
    return _utf8_prefix(encoded, MAX_TOKEN_TEXT_BYTES)[0]


def _utf8_prefix(text: str, max_bytes: int) -> tuple[str, int, bool]:
    """Return a prefix bounded by encoded UTF-8 bytes, without encoding all text."""
    chars = 0
    used_bytes = 0
    for char in text:
        size = len(char.encode("utf-8", errors="replace"))
        if used_bytes + size > max_bytes:
            return text[:chars], used_bytes, False
        chars += 1
        used_bytes += size
    return text, used_bytes, True


def payload_text(payload: JsonValue) -> str:
    """Flatten a payload into bounded text without whole-object serialization."""
    return _bounded_payload_text(payload)[0]


def tool_output_text(payload: JsonValue) -> str:
    """Extract bounded recorded output, excluding tool arguments and metadata."""
    if isinstance(payload, dict):
        for key in ("content", "result", "output", "text"):
            if key in payload:
                return payload_text(payload[key])
        return ""
    if isinstance(payload, (str, list)):
        return payload_text(payload)
    return ""


def complete_payload_text(payload: JsonValue) -> str | None:
    """Return text only if all payload text fit within the scan bounds."""
    text, complete = _bounded_payload_text(payload)
    return text if complete else None


def _bounded_payload_text(payload: JsonValue) -> tuple[str, bool]:
    pieces: list[str] = []
    remaining = MAX_TOKEN_TEXT_BYTES
    nodes = 0
    complete = True

    def append(text: str) -> None:
        nonlocal remaining, complete
        piece, used_bytes, fits = _utf8_prefix(text, remaining)
        pieces.append(piece)
        if not fits:
            complete = False
        remaining -= used_bytes

    def visit(value: JsonValue, depth: int = 0) -> None:
        nonlocal nodes, complete
        if remaining <= 0 or nodes >= MAX_TEXT_NODES or depth > 16:
            complete = False
            return
        nodes += 1
        if isinstance(value, str):
            append(value)
        elif isinstance(value, dict):
            for key, child in value.items():
                if remaining <= 0 or nodes >= MAX_TEXT_NODES:
                    complete = False
                    break
                append(key)
                visit(child, depth + 1)
        elif isinstance(value, list):
            for item in value:
                if remaining <= 0 or nodes >= MAX_TEXT_NODES:
                    complete = False
                    break
                visit(item, depth + 1)

    visit(payload)
    return "".join(pieces), complete


def tool_definition_entries(payload: JsonValue) -> list[tuple[str, str]] | None:
    """(tool name, canonical JSON) per entry of a request payload's tools array.

    Returns None when the payload carries no usable non-empty tools array or any
    entry lacks a usable name; callers abstain rather than guess.
    """
    if not isinstance(payload, dict):
        return None
    tools = payload.get("tools")
    if not isinstance(tools, list) or not tools or len(tools) > MAX_DEFINITION_TOOLS:
        return None
    entries: list[tuple[str, str]] = []
    names: set[str] = set()
    total_bytes = 0
    for tool in tools:
        if not isinstance(tool, dict) or not _definition_shape_is_bounded(tool):
            return None
        function = tool.get("function")
        definition = function if isinstance(function, dict) else tool
        name = definition.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 200:
            return None
        name = name.strip()
        if name in names:
            return None
        names.add(name)
        canonical = json.dumps(tool, sort_keys=True, ensure_ascii=False, default=str)
        try:
            encoded_size = len(canonical.encode())
        except UnicodeEncodeError:
            return None
        total_bytes += encoded_size
        if encoded_size > MAX_DEFINITION_BYTES or total_bytes > MAX_DEFINITION_SET_BYTES:
            return None
        entries.append((name, canonical))
    return entries


def _definition_shape_is_bounded(value: JsonValue) -> bool:
    """Reject oversized/deep schemas before canonical encoding their content."""
    nodes = 0
    text_chars = 0
    pending: list[tuple[JsonValue, int]] = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > MAX_DEFINITION_NODES or depth > 16:
            return False
        if isinstance(item, str):
            text_chars += len(item)
            if len(item) > MAX_DEFINITION_BYTES or text_chars > MAX_DEFINITION_BYTES:
                return False
        elif isinstance(item, dict):
            for key, child in item.items():
                text_chars += len(key)
                if text_chars > MAX_DEFINITION_BYTES:
                    return False
                if nodes + len(pending) >= MAX_DEFINITION_NODES:
                    return False
                pending.append((child, depth + 1))
        elif isinstance(item, list):
            if nodes + len(pending) + len(item) > MAX_DEFINITION_NODES:
                return False
            pending.extend((child, depth + 1) for child in item)
    return True


def definition_hash(canonical: str) -> str:
    return hashlib.sha256(canonical.encode()).hexdigest()


def tool_definition_drift_finding(
    tool_name: str, source: str, baseline_event_id: str, baseline_seen: str,
    baseline_hash: str, current_hash: str,
) -> Finding:
    return Finding(
        "tool-definition-drift", "execution", "medium",
        "Tool definition changed between recorded requests",
        f"The recorded definition of tool '{tool_name}' for {source} differs from the "
        f"earlier baseline recorded at event {baseline_event_id} ({baseline_seen}). "
        f"Definition hash {baseline_hash[:12]} changed to {current_hash[:12]}. Hashes cover "
        "full canonical JSON for definitions up to 64 KiB; larger definitions are skipped. "
        "Legitimate upgrades and reformatted metadata can match; which definition the model "
        "actually saw, and any behavior change, are not "
        "proven.",
    )


def unreviewed_shadow_finding(
    antecedent_event_id: str, antecedent_seen: str, token_count: int,
) -> Finding:
    return Finding(
        "action-after-unreviewed-content", "execution", "medium",
        "Tool action reused strings from unreviewed recorded content",
        f"A recorded tool action reuses {token_count} distinctive alphanumeric run(s) of at "
        f"least {TOKEN_MIN_LENGTH} characters from tool output captured at event "
        f"{antecedent_event_id} ({antecedent_seen}). Matched text is omitted from this alert. "
        "No matching run was found in user messages within the inspected 64-event Trail "
        "window; older events are outside the window. Influence, execution, delivery, and "
        "malicious intent are not proven; common long words can match, and a window with no "
        "recorded user messages is evaluated as having none.",
        confidence="low",
    )
