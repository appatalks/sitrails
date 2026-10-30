from __future__ import annotations

import ast
import base64
import binascii
import hashlib
import io
import json
import re
import shlex
import tokenize
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from itertools import islice
from typing import cast
from urllib.parse import parse_qsl, unquote_plus, urlsplit
from uuid import uuid4

import re2
from pydantic import JsonValue, TypeAdapter

from sitrails.models import IgnoreTextPattern

JSON: TypeAdapter[JsonValue] = TypeAdapter(JsonValue)
MARKER = "[REDACTED]"
REDACTED_VALUE = re.compile(
    r"(?:\[REDACTED\]|[A-Za-z0-9_-]{4}\.\.\.\[REDACTED\]\.\.\.[A-Za-z0-9_-]{4})"
    r'''(?:[\s)\]}.,:;!?`>"']|\\+["'])*''',
)
EMPTY_CODE_VALUE = re.compile(r"[\"'][)\]}.,;]+")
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
HTTP_URL = re.compile(r'''https?://[^\s<>"'`\\]+''', re.I)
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
QUOTED_TEXT = re.compile(r'''"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|`(?:\\.|[^`\\\r\n])*`''')
ASSIGNMENT_VALUE = (
    # Atomic grouping avoids Python 3.11's possessive-repeat lookahead bug.
    r'''(?P<value>(?P<escaped_quote>\\["'])(?>(?:\\\\.|'''
    r'''(?!(?P=escaped_quote))[^\r\n])*)(?P=escaped_quote)|'''
    r'''"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|'''
    r'''[^\s,;}\r\n]+)'''
)
ASSIGNMENT = re.compile(
    r"(?<![\w.-])(?P<prefix>(?P<name>[\w.-]*(?:password|passwd|secret|token|api[_-]?key|"
    r"authorization|cookie|private_?key)[\w.-]*)[ \t]*[:=][ \t]*)"
    + ASSIGNMENT_VALUE,
    re.I,
)
CONTEXTUAL_PATTERNS = [
    ("aws_signature", re.compile(
        r"(?P<prefix>(?:[?&]|&amp;|&#0*38;|&#x0*26;)X-Amz-Signature=)"
        r"(?P<value>[A-Za-z0-9%+/=_-]+)", re.I,
    )),
    ("aws_session_token", re.compile(
        r"(?P<prefix>(?:[?&]|&amp;|&#0*38;|&#x0*26;)X-Amz-Security-Token=)"
        r"(?P<value>[A-Za-z0-9%+/=_-]+)", re.I,
    )),
    ("azure_storage_key", re.compile(
        r"(?P<prefix>(?<![^\W_])account[_-]?key[ \t]*[:=][ \t]*)"
        + ASSIGNMENT_VALUE, re.I,
    )),
    ("azure_shared_key", re.compile(
        r"(?P<prefix>(?<![^\W_])shared[_-]?access[_-]?key[ \t]*[:=][ \t]*)"
        + ASSIGNMENT_VALUE, re.I,
    )),
    ("azure_api_key", re.compile(
        r"(?P<prefix>(?<![^\W_])(?:AZURE(?:_[a-z0-9]+)*_KEY|Ocp-Apim-Subscription-Key)"
        r"[ \t]*[:=][ \t]*)"
        + ASSIGNMENT_VALUE, re.I,
    )),
    ("sas_signature", re.compile(
        r"(?P<prefix>[?&]sig=)(?P<value>(?:[A-Za-z0-9+/=_-]|%[A-Fa-f0-9]{2})+)", re.I,
    )),
    ("secret_assignment", ASSIGNMENT),
]
FIELD_CATEGORIES = {
    "account_key": "azure_storage_key", "accountkey": "azure_storage_key",
    "shared_access_key": "azure_shared_key", "sharedaccesskey": "azure_shared_key",
    "x_amz_signature": "aws_signature", "x_amz_security_token": "aws_session_token",
}


@dataclass(frozen=True)
class AWSSignedParameters:
    spans: list[tuple[int, int]]
    expires_at: datetime | None


def utc_now() -> datetime:
    return datetime.now(UTC)


def aws_signed_parameters(value: str) -> AWSSignedParameters | None:
    if len(value) > 65536:
        return None
    decoded: list[str] = []
    offsets = [0]
    position = 0
    for entity in re.finditer(r"&(?:amp;|#0*38;|#x0*26;)", value, re.I):
        while position < entity.start():
            decoded.append(value[position])
            position += 1
            offsets.append(position)
        decoded.append("&")
        position = entity.end()
        offsets.append(position)
    while position < len(value):
        decoded.append(value[position])
        position += 1
        offsets.append(position)
    normalized = "".join(decoded)
    try:
        parts = urlsplit(normalized)
        pairs = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=100)
    except ValueError:
        return None
    parameters = dict(pairs)
    if (not parts.netloc or len(parameters) != len(pairs)
            or parameters.get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256"
            or re.fullmatch(r"(?:AKIA|ASIA)[A-Z0-9]{16}/[0-9]{8}/[a-z0-9-]+/"
                            r"[a-z0-9-]+/aws4_request",
                            parameters.get("X-Amz-Credential", "")) is None
            or re.fullmatch(r"[A-Fa-f0-9]{64}", parameters.get("X-Amz-Signature", "")) is None
            or re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", parameters.get("X-Amz-Date", "")) is None
            or re.fullmatch(r"[0-9]+", parameters.get("X-Amz-Expires", "")) is None):
        return None
    session = parameters.get("X-Amz-Security-Token", "")
    if any(pattern.search(session) for category, pattern in PATTERNS
           if category in {"credential_format", "private_key", "jwt"}):
        return None
    query_start = normalized.index("?") + 1
    spans = []
    for match in re.finditer(r"(?:^|&)([^=&]+)=([^&]*)", parts.query):
        if unquote_plus(match.group(1)) in {
            "X-Amz-Credential", "X-Amz-Signature", "X-Amz-Security-Token",
        }:
            spans.append((offsets[query_start + match.start(2)],
                          offsets[query_start + match.end(2)]))
    expires_at = None
    try:
        date = parameters["X-Amz-Date"]
        duration = parameters["X-Amz-Expires"]
        scope_date = parameters["X-Amz-Credential"].split("/")[1]
        if scope_date == date[:8] and len(duration) <= 6 and 1 <= int(duration) <= 604800:
            expires_at = datetime.strptime(date, "%Y%m%dT%H%M%SZ").replace(
                tzinfo=UTC,
            ) + timedelta(seconds=int(duration))
    except (ValueError, OverflowError):
        pass
    return AWSSignedParameters(spans, expires_at)


def graphql_variable_type(match: re.Match[str]) -> bool:
    source = match.string
    value = match.group("value")
    closing_in_value = value.endswith(")")
    scalar = value[:-1] if closing_in_value else value
    if (match.start() == 0 or source[match.start() - 1] != "$"
            or re.fullmatch(r"(?:String|ID|Int|Float|Boolean)!?", scalar) is None):
        return False
    start = max(0, match.start() - 4096)
    operations = list(re.finditer(
        r"\b(?:query|mutation|subscription)(?:\s+[_A-Za-z][_0-9A-Za-z]*)?\s*\(",
        source[start:match.start()],
    ))
    if not operations:
        return False
    declaration_start = start + operations[-1].end()
    declaration_end = (match.end("value") - 1 if closing_in_value else source.find(
        ")", match.end(), min(len(source), match.end() + 4096),
    ))
    if declaration_end < 0:
        return False
    suffix_end = min(len(source), declaration_end + 4097)
    suffix = source[declaration_end + 1:suffix_end]
    suffix_match = re.match(
        r"(?:[ \t]*(?:\r?\n|$|\{)|"
        r"[ \t]+[_A-Za-z][_0-9A-Za-z]*!?(?=[ \t]*(?:\r?\n|$|\{)))", suffix,
    )
    if suffix_match is None:
        return False
    if (suffix_end < len(source)
            and not suffix[suffix_match.end():].strip(" \t")
            and not suffix_match.group().rstrip(" \t").endswith(("\n", "{"))):
        return False
    if suffix_match.group().endswith("\n"):
        following = suffix[suffix_match.end():]
        if (suffix_end < len(source) and not following.strip()
                or re.match(r"""[ \t\r\n]*(?:[+\-*/%=,.'"`\\([]|(?:or|and)\b)""", following)):
            return False
    declaration = source[declaration_start:declaration_end]
    if declaration.count("$") > 128:
        return False
    variable = (
        r"\$[_A-Za-z][_0-9A-Za-z]*\s*:\s*"
        r"(?:[_A-Za-z][_0-9A-Za-z]*!?|\[\s*[_A-Za-z][_0-9A-Za-z]*!?\s*\]!?)"
    )
    return re.fullmatch(r"\s*" + variable + r"(?:\s*,\s*" + variable + r")*\s*", declaration) \
        is not None


def expired_signed_value(value: str, captured_at: datetime) -> bool:
    if len(value) > 65536:
        return False
    for _ in range(8):
        value = value.strip()
        if not value.startswith('"'):
            break
        try:
            decoded = parse_json(value)
        except (ValueError, RecursionError):
            return False
        if not isinstance(decoded, str):
            return False
        value = decoded
    if HTTP_URL.fullmatch(value) is None:
        return False
    signed = aws_signed_parameters(value)
    return bool(signed and signed.expires_at and signed.expires_at < captured_at)


def regex_authorization_alternative(match: re.Match[str]) -> bool:
    if match.group("name").lower() != "authorization" or match.group("value") != "|bearer":
        return False
    source = match.string
    if match.start() > 4096:
        return False
    for quoted in QUOTED_TEXT.finditer(source, 0, min(len(source), match.start() + 4097)):
        if not (quoted.start() < match.start() < match.end() < quoted.end() - 1):
            continue
        group_start = source.rfind("(?:", quoted.start() + 1, match.start())
        group_end = source.find(")", match.end(), quoted.end() - 1)
        if group_start < 0 or group_end < 0:
            return False
        return re.fullmatch(
            r"(?:[A-Za-z0-9_.\\-]+\|)*authorization:\|bearer[ \t]+",
            source[group_start + 3:group_end], re.I,
        ) is not None
    return False


def contextual_matches(source: str, pattern: re.Pattern[str]) -> Iterator[re.Match[str]]:
    quoted = [(match.start(), match.end() - 1) for match in QUOTED_TEXT.finditer(source)]
    starts = [start for start, end in quoted]
    urls = [(match.start(), match.end()) for match in HTTP_URL.finditer(source)] \
        if pattern is ASSIGNMENT else []
    url_starts = [start for start, end in urls]
    offset = 0
    while match := pattern.search(source, offset):
        index = bisect_right(starts, match.start()) - 1
        if index >= 0 and match.start() < quoted[index][1] < match.end():
            boundary = quoted[index][1]
            bounded = pattern.match(source, match.start(), boundary)
            if bounded is None:
                offset = boundary + 1
                continue
            match = bounded
        url_index = bisect_right(url_starts, match.start()) - 1
        if url_index >= 0:
            url_start, url_end = urls[url_index]
            preceding = source[max(url_start, match.start() - 32):match.start()]
            if (match.end() <= url_end and "?" in source[url_start:match.start()]
                    and re.search(r"(?:[?&]|&amp;|&#0*38;|&#x0*26;)$", preceding, re.I)):
                boundary = source.find("&", match.start("value"), match.end())
                if boundary >= 0:
                    bounded = pattern.match(source, match.start(), boundary)
                    if bounded is None:
                        offset = boundary + 1
                        continue
                    match = bounded
        yield match
        offset = match.end()


def credential_category(normalized: str) -> str | None:
    for field_name, category in FIELD_CATEGORIES.items():
        if normalized == field_name or normalized.endswith("_" + field_name):
            return category
    if AZURE_KEY_FIELD.search(normalized) or normalized.endswith("subscription_key"):
        return "azure_api_key"
    if CREDENTIAL_FIELD.search(normalized):
        return "credential_field"
    return None


def empty_shell_prompt_assignment(match: re.Match[str]) -> bool:
    source = match.string
    name = match.group("name")
    if (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is None
            or re.fullmatch(re.escape(name) + r"=[ \t]+", match.group("prefix")) is None
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", match.group("value")) is None):
        return False
    start = match.start()
    line_start = source.rfind("\n", max(0, start - 512), start)
    if line_start < 0 and start > 512:
        return False
    prompt = source[line_start + 1:start]
    if re.fullmatch(
        r"(?:\$|[A-Za-z0-9_@./:~+()\[\] -]+[:@]"
        r"[A-Za-z0-9_@./:~+()\[\] -]*[A-Za-z0-9_@./:~+()\[\]-]\$)[ \t]+",
        prompt,
    ) is None:
        return False
    end = source.find("\n", match.start("value"), match.start("value") + 4097)
    if end < 0:
        if len(source) - match.start("value") > 4096:
            return False
        end = len(source)
    command = source[match.start("value"):end].removesuffix("\r")
    if re.search(r"[\\$`|&;<>(){}]", command):
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    return len(tokens) >= 2 and tokens[0] == match.group("value")


def assignment_rhs(match: re.Match[str]) -> str | None:
    source = match.string
    start = match.start("value")
    if start > 4096:
        return None
    context_start = 0
    end = len(source)
    for quoted in QUOTED_TEXT.finditer(source, 0, min(len(source), start + 4097)):
        if quoted.start() > match.start():
            break
        if quoted.start() < match.start() < quoted.end() - 1:
            context_start = quoted.start() + 1
            end = quoted.end() - 1
            break
    pairs = {")": "(", "]": "[", "}": "{"}
    enclosing: list[str] = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(source[context_start:start]).readline):
            if token.type == tokenize.OP:
                if token.string in "([{":
                    enclosing.append(token.string)
                elif token.string in pairs:
                    if not enclosing or enclosing.pop() != pairs[token.string]:
                        return None
            elif token.type == tokenize.ERRORTOKEN and not token.string.isspace():
                return None
    except tokenize.TokenError as exc:
        if not enclosing or exc.args[0] not in {
            "EOF in multi-line statement", "unexpected EOF in multi-line statement",
        }:
            return None
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    value = source[start:min(end, start + 4097)]
    lines = value.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    nested: list[str] = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(value).readline):
            position = offsets[min(token.start[0] - 1, len(lines))] + token.start[1]
            if token.type == tokenize.ERRORTOKEN and not token.string.isspace():
                return None
            if token.type == tokenize.COMMENT:
                if position == 0 or not value[position - 1].isspace():
                    return None
                if not nested:
                    return value[:position].rstrip()
            if token.type == tokenize.OP:
                if token.string in "([{":
                    nested.append(token.string)
                elif token.string in pairs:
                    if not nested:
                        if enclosing and enclosing[-1] == pairs[token.string]:
                            return value[:position].rstrip()
                        return None
                    if nested.pop() != pairs[token.string]:
                        return None
                elif not nested and token.string == ",":
                    return None
                elif not nested and token.string == ";":
                    return value[:position].rstrip()
            if not nested:
                if token.type in {tokenize.NEWLINE, tokenize.NL} and not enclosing:
                    return value[:position].rstrip() if position <= 4096 else None
                if token.type == tokenize.NAME and position and re.match(
                    r"[A-Za-z_][\w.-]*[ \t]*[:=]", value[position:],
                ):
                    return value[:position].rstrip()
            if token.type == tokenize.ENDMARKER:
                return value.rstrip() if len(value) <= 4096 else None
    except (tokenize.TokenError, SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    return None


def assignment_expression(value: str | None) -> bool:
    if value is None or "#" in value:
        return False
    if len(value) > 4096 or not any(character in value for character in "([."):
        return False
    try:
        expression = ast.parse("(" + value + ")", mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    if sum(1 for _ in ast.walk(expression)) > 128:
        return False

    def reference(node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return True
        if isinstance(node, ast.IfExp):
            return all(reference(branch) or (
                isinstance(branch, ast.Constant) and branch.value is None
            ) for branch in (node.body, node.orelse))
        if isinstance(node, ast.Attribute):
            return reference(node.value)
        if isinstance(node, ast.Subscript):
            if ast.unparse(node.value) == "os.environ":
                return environment_name(node.slice)
            return reference(node.value) and reference(node.slice)
        if isinstance(node, ast.Call):
            if ast.unparse(node.func) in {"os.getenv", "os.environ.get"}:
                return (len(node.args) == 1 and not node.keywords
                        and environment_name(node.args[0]))
            return (reference(node.func) and all(reference(argument) for argument in node.args)
                    and all(keyword.arg is not None and (
                        reference(keyword.value)
                        or (isinstance(keyword.value, ast.Constant)
                            and isinstance(keyword.value.value, bool))
                    )
                            for keyword in node.keywords))
        return False

    def environment_name(node: ast.AST) -> bool:
        return (isinstance(node, ast.Constant) and isinstance(node.value, str)
                and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", node.value) is not None)

    def boolean(node: ast.AST) -> bool:
        if isinstance(node, ast.Compare):
            return all(reference(operand) or isinstance(operand, ast.Constant)
                       for operand in (node.left, *node.comparators))
        if isinstance(node, ast.BoolOp):
            return all(boolean(operand) for operand in node.values)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return boolean(node.operand) or reference(node.operand)
        return False

    if boolean(expression):
        return True
    supported = isinstance(expression, (ast.Call, ast.Attribute, ast.Subscript, ast.IfExp))
    return supported and reference(expression)


def parse_json(raw: bytes | str) -> JsonValue:
    def reject_constant(value: str) -> None:
        raise ValueError("Non-finite JSON numbers are not supported")

    return JSON.validate_python(json.loads(raw, parse_constant=reject_constant))


def retain_unredacted(
    value: JsonValue, *, omit_reasoning: bool = True, depth: int = 0,
) -> JsonValue:
    if depth > 64:
        raise ValueError("Payload nesting exceeds 64 levels")
    if isinstance(value, dict):
        result: dict[str, JsonValue] = {}
        for key, child in value.items():
            normalized = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", key).lower().replace("-", "_")
            if omit_reasoning and normalized in REASONING:
                continue
            result[key] = retain_unredacted(child, omit_reasoning=omit_reasoning, depth=depth + 1)
        return result
    if isinstance(value, list):
        return [retain_unredacted(child, omit_reasoning=omit_reasoning, depth=depth + 1)
                for child in value]
    if isinstance(value, str) and omit_reasoning:
        if value.lstrip().startswith(("{", "[", '"')):
            try:
                nested = parse_json(value)
            except (ValueError, RecursionError):
                pass
            else:
                return json.dumps(retain_unredacted(nested, depth=depth + 1), ensure_ascii=True,
                                  separators=(",", ":"))
        for category, pattern in PATTERNS:
            if category == "reasoning_omitted":
                return pattern.sub(MARKER, value)
    return value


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


def pattern_signature(pattern: IgnoreTextPattern) -> str:
    return hashlib.sha256(pattern.model_dump_json().encode()).hexdigest()


@lru_cache(maxsize=256)
def _compile_pattern(text: str, mode: str, case_sensitive: bool) -> re.Pattern[str]:
    options = re2.Options()
    options.case_sensitive = case_sensitive
    options.log_errors = False
    options.max_mem = 2 * 1024 * 1024
    try:
        compiled = re2.compile(re.escape(text) if mode == "literal" else text, options=options)
    except re2.error:
        raise ValueError("Invalid or unsupported regular expression (RE2 syntax)") from None
    if compiled.search("") is not None:
        raise ValueError("A pattern must not match empty text")
    return cast(re.Pattern[str], compiled)


def compile_ignore_pattern(pattern: IgnoreTextPattern) -> re.Pattern[str] | None:
    if pattern.mode == "sha256":
        return None
    return _compile_pattern(pattern.text, pattern.mode, pattern.case_sensitive)


def validate_ignore_pattern(pattern: IgnoreTextPattern) -> re.Pattern[str] | None:
    compiled = compile_ignore_pattern(pattern)
    if pattern.mode == "literal":
        return compiled
    classified = sanitize(pattern.text)
    if any(classified.counts.get(category, 0) for category in (
        "credential_format", "private_key", "jwt", "verified_authorization",
        "azure_storage_key", "azure_shared_key", "azure_api_key", "sas_signature",
        "aws_signed_url", "expired_aws_signed_url", "aws_signature", "aws_session_token",
    )):
        raise ValueError("Matched text must not contain recognized credentials")
    return compiled


def sanitize(
    value: JsonValue, *, omit_reasoning: bool = True, identify: bool = False,
    include_originals: bool = False,
    on_secret: Callable[[str, str], None] | None = None,
    ignore_patterns: list[IgnoreTextPattern] | None = None,
) -> Sanitized:
    captured_at = utc_now()
    counts: Counter[str] = Counter()
    identifiers: list[dict[str, str]] = []
    candidate_frames: list[list[tuple[str, str, list[str]]]] = []
    seen: dict[tuple[str, str], dict[str, str]] = {}
    fingerprint_patterns = {
        pattern_signature(pattern): pattern.text
        for pattern in ignore_patterns or [] if pattern.mode == "sha256"
    }
    compiled_patterns = {
        pattern_signature(pattern): compiled
        for pattern in ignore_patterns or []
        if (compiled := compile_ignore_pattern(pattern)) is not None
    }
    span_source: str | None = None
    pattern_spans: dict[str, list[tuple[int, int]]] = {}

    def record_pattern_matches(
        category: str, source: str, start: int, end: int, matched: str | None = None,
        inherited: list[str] | None = None,
    ) -> list[str]:
        nonlocal span_source, pattern_spans
        if not compiled_patterns and not fingerprint_patterns:
            return []
        if source != span_source:
            span_source = source
            pattern_spans = {
                signature: [(match.start(), match.end()) for match in islice(
                    pattern.finditer(source), 256,
                ) if match.end() > match.start()]
                for signature, pattern in compiled_patterns.items()
            }
        digest = hashlib.sha256((matched if matched is not None else source[start:end]).encode(
            "utf-8"
        )).hexdigest() if fingerprint_patterns else ""
        signatures = sorted(set(
            [signature for signature, spans in pattern_spans.items()
             if any(left <= start and end <= right for left, right in spans)]
            + [signature for signature, fingerprint in fingerprint_patterns.items()
               if fingerprint == digest]
            + (inherited or [])
        ))
        if signatures:
            key = f"literal_ignore.{'+'.join(signatures)}.{category}"
            if key in counts or sum(key.startswith("literal_ignore.") for key in counts) < 256:
                counts[key] += 1
                return signatures
        return []

    def merge_coverage(identifier: dict[str, str], coverage: list[str]) -> None:
        groups = json.loads(identifier["ignore_coverage"])
        if coverage not in groups:
            groups.append(coverage)
        identifier["ignore_coverage"] = json.dumps(groups if len(groups) <= 256 else [[]])

    def identify_match(
        category: str, matched: str, location: str, coverage: list[str],
    ) -> dict[str, str] | None:
        if category == "reasoning_omitted" or matched == MARKER:
            return None
        for frame in candidate_frames:
            frame.append((category, matched, coverage))
        if not identify:
            return None
        existing = seen.get((category, matched))
        if existing is not None:
            merge_coverage(existing, coverage)
            return existing
        if len(identifiers) >= 16:
            return None
        provider = {
            "private_key": "Private key", "jwt": "JWT (issuer not verified)",
            "authorization": "HTTP authorization (provider unknown)",
            "secret_assignment": "Possible secret assignment (provider unknown)",
            "credential_field": "Sensitive field (provider unknown)",
            "azure_storage_key": "Azure Storage account key (contextual match)",
            "azure_shared_key": "Azure shared access key (contextual match)",
            "azure_api_key": "Azure service key (contextual match)",
            "sas_signature": "SAS signature (provider not verified)",
            "aws_signed_url": "AWS SigV4 signed URL (not validated)",
            "aws_signature": "AWS signing signature (not validated)",
            "aws_session_token": "AWS session token (not validated)",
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
        identifier = {
            "provider": provider, "mask": MARKER, "location": location,
            "ignore_coverage": json.dumps([coverage]),
        }
        if include_originals and len(matched.encode()) <= 4096:
            identifier["secret_value"] = matched
        seen[category, matched] = identifier
        if len(value) >= 16:
            identifier["fingerprint"] = hashlib.sha256(value.encode()).hexdigest()
            if category == "credential_format":
                identifier["mask"] = value[:4] + "..." + MARKER + "..." + value[-4:]
        if on_secret is not None and len(matched.encode()) <= 4096:
            identifier["reveal_id"] = str(uuid4())
            on_secret(identifier["reveal_id"], matched)
        identifiers.append(identifier)
        return identifier

    def text(raw: str, location: str = "$") -> str:
        original = raw
        anchors: dict[int, tuple[dict[str, str], int]] = {}
        edits: list[tuple[int, int]] = []
        pending: list[tuple[int, int]] = []
        working_starts: list[int] = []
        working_ends: list[int] = []
        deltas: list[int] = []

        def original_position(position: int, *, end: bool = False) -> int:
            index = bisect_right(working_starts, position) - 1
            if index < 0:
                return position
            if position == working_starts[index]:
                return edits[index][0]
            if position < working_ends[index]:
                return edits[index][1 if end else 0]
            return position - deltas[index]

        def record_match(
            category: str, start: int, end: int, matched: str | None = None,
        ) -> list[str]:
            return record_pattern_matches(
                category, original, original_position(start), original_position(end, end=True),
                matched,
            )

        def queue_edit(start: int, end: int) -> None:
            if identify or compiled_patterns or fingerprint_patterns:
                pending.append((original_position(start), original_position(end, end=True)))

        def record_identifier(
            category: str, matched: str, start: int, coverage: list[str],
        ) -> None:
            identifier = identify_match(category, matched, location, coverage)
            if identifier is not None and "context" not in identifier:
                anchors.setdefault(id(identifier), (identifier, original_position(start)))

        def finish_pass() -> None:
            nonlocal edits
            if not pending:
                return
            combined = sorted([*edits, *pending])
            edits = []
            for start, end in combined:
                if edits and start < edits[-1][1]:
                    edits[-1] = (edits[-1][0], max(end, edits[-1][1]))
                else:
                    edits.append((start, end))
            pending.clear()
            working_starts.clear()
            working_ends.clear()
            deltas.clear()
            delta = 0
            for start, end in edits:
                working_starts.append(start + delta)
                working_ends.append(start + delta + len(MARKER))
                delta += len(MARKER) - (end - start)
                deltas.append(delta)

        def replace_signed_url(match: re.Match[str]) -> str:
            signed = aws_signed_parameters(match.group())
            if not signed or not signed.spans:
                return match.group()
            expired = signed.expires_at is not None and signed.expires_at < captured_at
            category = "expired_aws_signed_url" if expired else "aws_signed_url"
            coverage = record_match(category, match.start(), match.end(), match.group())
            if not expired:
                record_identifier(
                    category, match.group(), match.start() + signed.spans[0][0], coverage,
                )
            counts[category] += 1
            pieces: list[str] = []
            offset = 0
            for start, end in signed.spans:
                pieces.extend((match.group()[offset:start], MARKER))
                queue_edit(match.start() + start, match.start() + end)
                offset = end
            pieces.append(match.group()[offset:])
            return "".join(pieces)

        raw = HTTP_URL.sub(replace_signed_url, raw)
        finish_pass()
        for category, pattern in PATTERNS:
            if category == "reasoning_omitted" and not omit_reasoning:
                continue
            def replace_match(
                match: re.Match[str], match_category: str = category, source: str = raw,
            ) -> str:
                coverage = record_match(match_category, match.start(), match.end())
                if match_category != "authorization" or credential_authorization(match.group()):
                    if match_category == "authorization":
                        counts["verified_authorization"] += 1
                        coverage = record_match(
                            "verified_authorization", match.start(), match.end(),
                        )
                    record_identifier(match_category, match.group(), match.start(), coverage)
                else:
                    counts["unverified_authorization"] += 1
                queue_edit(match.start(), match.end())
                return MARKER

            raw, count = pattern.subn(replace_match, raw)
            finish_pass()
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
                value_start, value_end = match.span("value")
                if EMPTY_CODE_VALUE.fullmatch(assigned):
                    return match.group()
                if assigned.startswith(('\\"', "\\'")) and assigned[-2:] == assigned[:2]:
                    assigned = assigned[2:-2]
                    value_start += 2
                    value_end -= 2
                elif assigned.startswith(('"', "'")) and assigned[-1:] == assigned[:1]:
                    assigned = assigned[1:-1]
                    value_start += 1
                    value_end -= 1
                if not assigned.strip() or REDACTED_VALUE.fullmatch(assigned):
                    return match.group()
                counts[match_category] += 1
                matched_end = match.end()
                while matched_end > match.start() and source[matched_end - 1] in "\"'`.)]":
                    matched_end -= 1
                coverage = record_match(match_category, value_start, value_end, assigned)
                graphql_type = False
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
                        record_match("github_auth_fingerprint", match.start(), matched_end)
                    if shell_example:
                        counts["github_cli_example"] += 1
                        record_match("github_cli_example", match.start(), matched_end)
                    complete_value = assignment_rhs(match)
                    masked_value = (
                        (re.fullmatch(r"[A-Za-z0-9_]{4}\*{8,}", assigned)
                         or match.group("value") == "***")
                        and complete_value == match.group("value")
                    )
                    graphql_type = graphql_variable_type(match)
                    if (credential_category(name) is not None
                            and not fingerprint and not shell_example and not masked_value
                            and not graphql_type
                            and not empty_shell_prompt_assignment(match)
                            and not regex_authorization_alternative(match)
                            and not assignment_expression(complete_value)):
                        counts["verified_secret_assignment"] += 1
                        coverage = record_match(
                            "verified_secret_assignment", value_start, value_end, assigned,
                        )
                        record_identifier(match_category, assigned, value_start, coverage)
                else:
                    record_identifier(match_category, assigned, value_start, coverage)
                graphql_close = graphql_type and match.group("value").endswith(")")
                queue_edit(match.start("value"), match.end("value") - int(graphql_close))
                return match.group("prefix") + MARKER + (")" if graphql_close else "")

            pieces: list[str] = []
            offset = 0
            for match in contextual_matches(raw, pattern):
                pieces.extend((raw[offset:match.start()], replace_assignment(match)))
                offset = match.end()
            pieces.append(raw[offset:])
            raw = "".join(pieces)
            finish_pass()
        edit_starts = [start for start, end in edits]
        for identifier, position in anchors.values():
            if include_originals:
                beginning = max(0, position - 80)
                identifier["secret_context"] = original[beginning:beginning + 240]
            index = bisect_right(edit_starts, position) - 1
            if index >= 0:
                position = (working_starts[index] if position < edits[index][1]
                            else position + deltas[index])
            beginning = max(0, position - 80)
            identifier["context"] = raw[beginning:beginning + 240]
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
                    candidates: list[tuple[str, str, list[str]]] = []
                    candidate_frames.append(candidates)
                    sanitized_child = walk(child, depth + 1, child_location)
                    candidate_frames.pop()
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
                        expired_only = not candidates and expired_signed_value(child, captured_at)
                        if not ambiguous_authorization and not expired_only:
                            if candidates:
                                header = (
                                    bool(authorization_matches)
                                    and not AUTHORIZATION.sub("", child).strip(" \t\r\n,")
                                    and all(credential_authorization(match.group())
                                            for match in authorization_matches)
                                )
                                for candidate_category, candidate_value, coverage in candidates:
                                    coverage = record_pattern_matches(
                                        category, child, 0, len(child), candidate_value,
                                        inherited=coverage if header else None,
                                    )
                                    identifier = seen.get((candidate_category, candidate_value))
                                    if identifier is not None:
                                        merge_coverage(identifier, coverage)
                                counts[category] += len(candidates)
                            else:
                                coverage = record_pattern_matches(category, child, 0, len(child))
                                if sanitized_child == child:
                                    identify_match(category, child, child_location, coverage)
                                counts[category] += 1
                    for identifier in identifiers[first_identifier:]:
                        identifier["context"] = f"{clean_key}: {MARKER}"[:240]
                        identifier["location"] = child_location
                        if include_originals:
                            original = child if isinstance(child, str) else json.dumps(child)
                            identifier["secret_context"] = f"{key}: {original}"[:240]
                    result[clean_key] = MARKER
                    counts["sensitive_field"] += 1
                else:
                    result[clean_key] = walk(child, depth + 1, child_location)
            return result
        if isinstance(item, list):
                return [walk(child, depth + 1, f"{location}[{index}]")
                    for index, child in enumerate(item)]
        if isinstance(item, str):
            if item.lstrip().startswith(("{", "[", '"')):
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
