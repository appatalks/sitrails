from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from uuid import uuid4

from pydantic import JsonValue, TypeAdapter

JSON: TypeAdapter[JsonValue] = TypeAdapter(JsonValue)
MARKER = "[REDACTED]"
REDACTED_VALUE = re.compile(r"\[REDACTED\][\s)\]}.,:;!?`>]*")
SENSITIVE = re.compile(
    r"(?:^|_)(?:authorization|password|passwd|secret|api_?key|access_?token|"
    r"refresh_?token|id_?token|token|cookie|set_cookie|credential|private_?key)(?:$|_)",
    re.I,
)
CREDENTIAL_FIELD = re.compile(
    r"(?:^|_)(?:authorization|password|passwd|secret|api_?key|access_?token|"
    r"refresh_?token|id_?token|token|cookie|set_cookie|credential|private_?key)$", re.I,
)
AZURE_KEY_FIELD = re.compile(r"(?:^|_)azure(?:_[a-z0-9]+)*_key$", re.I)
REASONING = {"reasoning", "reasoning_content", "chain_of_thought", "thinking", "analysis"}
SAFE_METRICS = {"time_to_first_token_ms"}
AUTHORIZATION = re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9+/_.=-]+", re.I)
PATTERNS = [
    (
        "reasoning_omitted",
        re.compile(
            r"<(?:think|thinking|analysis)>.*?(?:</(?:think|thinking|analysis)>|$)",
            re.S | re.I,
        ),
    ),
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY)-----.*?"
            r"-----END (?:[A-Z0-9 ]*PRIVATE KEY)-----",
            re.S,
        ),
    ),
    (
        "credential_format",
        re.compile(
            r"\b(?:sk-(?:[A-Za-z0-9_-]{12,})|gh[pousr]_[A-Za-z0-9_]{12,}|"
            r"github_pat_[A-Za-z0-9_]{12,}|AKIA[A-Z0-9]{16}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,})\b|"
            r"(?<![A-Za-z0-9_-])(?:ASIA[A-Z0-9]{16}|glpat-[A-Za-z0-9_-]{20}|"
            r"[sr]k_(?:live|test)_[A-Za-z0-9]{24}|npm_[A-Za-z0-9]{36})"
            r"(?![A-Za-z0-9_-])"
        ),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")),
    ("authorization", AUTHORIZATION),
]
ASSIGNMENT = re.compile(
    r"(?<![\w.-])(?P<prefix>(?P<name>[\w.-]*(?:password|passwd|secret|token|api[_-]?key|"
    r"authorization|cookie|private_?key)[\w.-]*)[ \t]*[:=][ \t]*)"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;}\r\n]+)",
    re.I,
)
CONTEXTUAL_PATTERNS = [
    ("azure_storage_key", re.compile(
        r"(?P<prefix>(?<![^\W_])account[_-]?key[ \t]*[:=][ \t]*)"
        r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;}\r\n]+)", re.I,
    )),
    ("azure_shared_key", re.compile(
        r"(?P<prefix>(?<![^\W_])shared[_-]?access[_-]?key[ \t]*[:=][ \t]*)"
        r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;}\r\n]+)", re.I,
    )),
    ("azure_api_key", re.compile(
        r"(?P<prefix>(?<![^\W_])(?:AZURE(?:_[a-z0-9]+)*_KEY|Ocp-Apim-Subscription-Key)"
        r"[ \t]*[:=][ \t]*)"
        r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;}\r\n]+)", re.I,
    )),
    ("sas_signature", re.compile(
        r"(?P<prefix>[?&]sig=)(?P<value>(?:[A-Za-z0-9+/=_-]|%[A-Fa-f0-9]{2})+)", re.I,
    )),
    ("secret_assignment", ASSIGNMENT),
]
FIELD_CATEGORIES = {
    "account_key": "azure_storage_key", "accountkey": "azure_storage_key",
    "shared_access_key": "azure_shared_key", "sharedaccesskey": "azure_shared_key",
}


def credential_category(normalized: str) -> str | None:
    for field_name, category in FIELD_CATEGORIES.items():
        if normalized == field_name or normalized.endswith("_" + field_name):
            return category
    if AZURE_KEY_FIELD.search(normalized) or normalized.endswith("subscription_key"):
        return "azure_api_key"
    if CREDENTIAL_FIELD.search(normalized):
        return "credential_field"
    return None


def parse_json(raw: bytes | str) -> JsonValue:
    def reject_constant(value: str) -> None:
        raise ValueError("Non-finite JSON numbers are not supported")

    return JSON.validate_python(json.loads(raw, parse_constant=reject_constant))


def credential_authorization(matched: str) -> bool:
    scheme, value = matched.split(None, 1)
    if scheme.casefold() == "basic":
        try:
            decoded = base64.b64decode(value.rstrip("."), validate=True)
        except (ValueError, binascii.Error):
            return False
        username, separator, password = decoded.partition(b":")
        if not separator:
            return False
        if password:
            return True
        try:
            key = username.decode("ascii")
        except UnicodeDecodeError:
            return False
        return any(pattern.fullmatch(key) for category, pattern in PATTERNS
                   if category == "credential_format")
    if re.match(r"(?:your|example|placeholder|redacted|insert|replace)(?:[_-]|$)", value, re.I):
        return False
    return len(value) >= 16 and (
        bool(re.search(r"[0-9]", value))
        or bool(re.search(r"[a-z]", value) and re.search(r"[A-Z]", value))
        or len(value) >= 24 and value.isalpha()
    )


@dataclass(frozen=True)
class Sanitized:
    value: JsonValue
    counts: dict[str, int]
    identifiers: list[dict[str, str]] = field(default_factory=list)


def sanitize(
    value: JsonValue, *, omit_reasoning: bool = True, identify: bool = False,
    on_secret: Callable[[str, str], None] | None = None,
) -> Sanitized:
    counts: Counter[str] = Counter()
    identifiers: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def identify_match(category: str, matched: str, location: str) -> None:
        if not identify or category == "reasoning_omitted" or len(identifiers) >= 16:
            return
        if matched == MARKER or (category, matched) in seen:
            return
        seen.add((category, matched))
        provider = {
            "private_key": "Private key", "jwt": "JWT (issuer not verified)",
            "authorization": "HTTP authorization (provider unknown)",
            "secret_assignment": "Secret assignment (provider unknown)",
            "credential_field": "Sensitive field (provider unknown)",
            "azure_storage_key": "Azure Storage account key (contextual match)",
            "azure_shared_key": "Azure shared access key (contextual match)",
            "azure_api_key": "Azure service key (contextual match)",
            "sas_signature": "SAS signature (provider not verified)",
        }.get(category, "API key (provider unknown)")
        if category == "credential_format":
            for prefix, label in (
                ("github_pat_", "GitHub fine-grained personal access token"),
                ("ghp_", "GitHub personal access token"), ("gho_", "GitHub OAuth token"),
                ("ghu_", "GitHub user access token"), ("ghs_", "GitHub installation token"),
                ("ghr_", "GitHub refresh token"), ("AKIA", "AWS access key ID"),
                ("ASIA", "AWS temporary access key ID"),
                ("glpat-", "GitLab personal access token"),
                ("sk_live_", "Stripe secret key"), ("sk_test_", "Stripe secret key"),
                ("rk_live_", "Stripe restricted key"), ("rk_test_", "Stripe restricted key"),
                ("npm_", "npm access token"),
                ("xox", "Slack token"), ("AIza", "Google API key"),
                ("sk-ant-", "Anthropic-style API key"),
                ("sk-", "OpenAI-compatible API key (provider not verified)"),
            ):
                if matched.startswith(prefix):
                    provider = label
                    break
        value = matched
        if category == "authorization":
            scheme, value = matched.split(None, 1)
            if scheme.casefold() == "basic":
                provider = "HTTP Basic authorization"
                value = ""
        identifier = {"provider": provider, "mask": MARKER, "location": location}
        if len(value) >= 16:
            identifier["fingerprint"] = hashlib.sha256(value.encode()).hexdigest()
            if category == "credential_format":
                identifier["mask"] = value[:4] + "..." + MARKER + "..." + value[-4:]
        if on_secret is not None and len(matched.encode()) <= 4096:
            identifier["reveal_id"] = str(uuid4())
            on_secret(identifier["reveal_id"], matched)
        identifiers.append(identifier)

    def text(raw: str, location: str = "$") -> str:
        first_identifier = len(identifiers)
        for category, pattern in PATTERNS:
            if category == "reasoning_omitted" and not omit_reasoning:
                continue
            def replace_match(match: re.Match[str], match_category: str = category) -> str:
                if match_category != "authorization" or credential_authorization(match.group()):
                    if match_category == "authorization":
                        counts["verified_authorization"] += 1
                    identify_match(match_category, match.group(), location)
                else:
                    counts["unverified_authorization"] += 1
                return MARKER

            raw, count = pattern.subn(replace_match, raw)
            counts[category] += count
        for category, pattern in CONTEXTUAL_PATTERNS:
            def replace_assignment(
                match: re.Match[str], match_category: str = category, source: str = raw,
            ) -> str:
                if (
                    match_category == "secret_assignment"
                    and location.rsplit(".", 1)[-1] in {"command", "cmd"}
                    and match.group("prefix").startswith(match.group("name") + "=")
                    and re.search(r"=[ \t]+$", match.group("prefix"))
                ):
                    return match.group()
                assigned = match.group("value")
                if assigned.startswith(('"', "'")) and assigned[-1:] == assigned[:1]:
                    assigned = assigned[1:-1]
                if not assigned.strip() or REDACTED_VALUE.fullmatch(assigned):
                    return match.group()
                counts[match_category] += 1
                if match_category == "secret_assignment":
                    name = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", match.group("name"))
                    name = name.lower().replace("-", "_").replace(".", "_")
                    fingerprint = (
                        name == "token"
                        and re.search(
                            r"(?<![\w.-])gh\.auth\.fingerprint\s*=\s*[\"']?$",
                            source[:match.start()], re.I,
                        ) is not None
                        and re.fullmatch(r"[0-9a-fA-F]{8,128}", assigned.rstrip("\"'`.)]"))
                        is not None
                    )
                    shell_example = (
                        match.group("name") == "GITHUB_TOKEN"
                        and re.fullmatch(r"GITHUB_TOKEN=[ \t]+", match.group("prefix"))
                        is not None
                        and match.group("value") == "gh"
                        and source[:match.start()].endswith("`")
                        and "`" in source[match.end():].split("\n", 1)[0]
                    )
                    if fingerprint:
                        counts["github_auth_fingerprint"] += 1
                    if shell_example:
                        counts["github_cli_example"] += 1
                    if (credential_category(name) is not None
                            and not fingerprint and not shell_example):
                        counts["verified_secret_assignment"] += 1
                        identify_match(match_category, assigned, location)
                else:
                    identify_match(match_category, assigned, location)
                return match.group("prefix") + MARKER

            raw = pattern.sub(replace_assignment, raw)
        marker = raw.find(MARKER)
        excerpt = raw[max(0, marker - 80):max(0, marker - 80) + 240]
        for identifier in identifiers[first_identifier:]:
            identifier["context"] = excerpt
        return raw

    def walk(item: JsonValue, depth: int = 0, location: str = "$") -> JsonValue:
        if depth > 64:
            raise ValueError("Payload nesting exceeds 64 levels")
        if isinstance(item, dict):
            result: dict[str, JsonValue] = {}
            for key, child in item.items():
                normalized = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", key).lower().replace("-", "_")
                if normalized in REASONING and omit_reasoning:
                    counts["reasoning_omitted"] += 1
                    continue
                clean_key = text(key)
                metric = normalized in SAFE_METRICS and isinstance(child, (int, float))
                child_location = f"{location}.{clean_key}"[:512]
                category = credential_category(normalized)
                if (SENSITIVE.search(normalized) or category is not None) and not metric:
                    first_identifier = len(identifiers)
                    sanitized_child = walk(child, depth + 1, child_location)
                    if (category and isinstance(child, str) and child.strip()
                            and not REDACTED_VALUE.fullmatch(child)):
                        authorization_matches = list(AUTHORIZATION.finditer(child))
                        ambiguous_authorization = (
                            category == "credential_field"
                            and (normalized == "authorization"
                                 or normalized.endswith("_authorization"))
                            and (bool(authorization_matches) or bool(re.match(
                                r"^\s*(?:Bearer|Basic)(?:\s|$)", child, re.I,
                            )))
                            and not any(credential_authorization(match.group())
                                        for match in authorization_matches)
                        )
                        if not ambiguous_authorization:
                            if sanitized_child == child:
                                identify_match(category, child, child_location)
                            counts[category] += 1
                    for identifier in identifiers[first_identifier:]:
                        identifier["context"] = f"{clean_key}: {MARKER}"[:240]
                        identifier["location"] = child_location
                    result[clean_key] = MARKER
                    counts["sensitive_field"] += 1
                else:
                    result[clean_key] = walk(child, depth + 1, child_location)
            return result
        if isinstance(item, list):
                return [walk(child, depth + 1, f"{location}[{index}]")
                    for index, child in enumerate(item)]
        if isinstance(item, str):
            if item.lstrip().startswith(("{", "[")):
                try:
                    nested = parse_json(item)
                except (ValueError, RecursionError):
                    return text(item, location)
                return json.dumps(
                    walk(nested, depth + 1, location), ensure_ascii=True, separators=(",", ":"),
                )
            return text(item, location)
        return item

    clean = walk(value)
    return Sanitized(clean, {key: count for key, count in counts.items() if count}, identifiers)
