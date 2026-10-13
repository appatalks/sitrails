from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass

from pydantic import JsonValue, TypeAdapter

JSON: TypeAdapter[JsonValue] = TypeAdapter(JsonValue)
MARKER = "[REDACTED]"
SENSITIVE = re.compile(
    r"(?:^|_)(?:authorization|password|passwd|secret|api_?key|access_?token|"
    r"refresh_?token|id_?token|token|cookie|set_cookie|credential|private_?key)(?:$|_)",
    re.I,
)
REASONING = {"reasoning", "reasoning_content", "chain_of_thought", "thinking", "analysis"}
SAFE_METRICS = {"time_to_first_token_ms"}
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
            r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,})\b"
        ),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")),
    ("authorization", re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9+/_.=-]+", re.I)),
]
ASSIGNMENT = re.compile(
    r"(?P<prefix>\b[\w.-]*(?:password|passwd|secret|token|api_?key|"
    r"authorization|cookie|private_?key)[\w.-]*[ \t]*[:=][ \t]*)"
    r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;}\r\n]+)",
    re.I,
)


def parse_json(raw: bytes | str) -> JsonValue:
    def reject_constant(value: str) -> None:
        raise ValueError("Non-finite JSON numbers are not supported")

    return JSON.validate_python(json.loads(raw, parse_constant=reject_constant))


@dataclass(frozen=True)
class Sanitized:
    value: JsonValue
    counts: dict[str, int]


def sanitize(value: JsonValue, *, omit_reasoning: bool = True) -> Sanitized:
    counts: Counter[str] = Counter()

    def text(raw: str) -> str:
        for category, pattern in PATTERNS:
            if category == "reasoning_omitted" and not omit_reasoning:
                continue
            raw, count = pattern.subn(MARKER, raw)
            counts[category] += count
        raw, count = ASSIGNMENT.subn(lambda m: m.group("prefix") + MARKER, raw)
        counts["secret_assignment"] += count
        return raw

    def walk(item: JsonValue, depth: int = 0) -> JsonValue:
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
                if SENSITIVE.search(normalized) and not metric:
                    result[clean_key] = MARKER
                    counts["sensitive_field"] += 1
                else:
                    result[clean_key] = walk(child, depth + 1)
            return result
        if isinstance(item, list):
            return [walk(child, depth + 1) for child in item]
        if isinstance(item, str):
            if item.lstrip().startswith(("{", "[")):
                try:
                    nested = parse_json(item)
                except (ValueError, RecursionError):
                    return text(item)
                return json.dumps(walk(nested, depth + 1), ensure_ascii=True, separators=(",", ":"))
            return text(item)
        return item

    clean = walk(value)
    return Sanitized(clean, {key: count for key, count in counts.items() if count})
