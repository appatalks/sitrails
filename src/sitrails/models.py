from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

Status = Literal["active", "ok", "error", "cancelled"]
EvidenceType = Literal["observed", "reported", "correlated", "inferred", "interpreted"]
RelationshipKind = Literal[
    "caused_by",
    "derived_from",
    "retrieved_from",
    "created_by",
    "modified_by",
    "observed_by",
    "influenced_by",
    "parent_of",
    "branch_of",
    "references",
    "followed_by",
]


def now() -> datetime:
    return datetime.now(UTC)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Evidence(StrictModel):
    type: EvidenceType = "observed"
    confidence: float = Field(default=1, ge=0, le=1, allow_inf_nan=False)
    rationale: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def require_rationale(self) -> Evidence:
        if self.type in {"correlated", "inferred", "interpreted"} and not self.rationale:
            raise ValueError("Derived evidence requires a rationale")
        return self


class Source(StrictModel):
    type: str = Field(max_length=100)
    name: str = Field(max_length=200)
    instance: str = Field(max_length=1000)


class Actor(StrictModel):
    type: Literal["agent", "model", "human", "tool", "process", "system"]
    name: str = Field(max_length=200)
    id: str | None = Field(default=None, max_length=200)


class Event(StrictModel):
    schema_version: Literal[1] = 1
    event_id: UUID = Field(default_factory=uuid4)
    trail_id: UUID
    timestamp: datetime = Field(default_factory=now)
    source: Source
    actor: Actor
    kind: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,99}$")
    subject: str = Field(max_length=1000)
    evidence: Evidence = Field(default_factory=Evidence)
    trace_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    span_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")
    parent_span_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")
    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    payload_ref: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    redactions: dict[str, int] = Field(default_factory=dict)
    duration_ms: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    status: Status = "ok"

    @field_validator("timestamp")
    @classmethod
    def utc_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("Timestamp must include a timezone")
        return value.astimezone(UTC)


class Relationship(StrictModel):
    relationship_id: UUID = Field(default_factory=uuid4)
    source_event_id: UUID
    target_event_id: UUID
    kind: RelationshipKind
    evidence: Evidence = Field(default_factory=Evidence)

    @model_validator(mode="after")
    def no_self_edge(self) -> Relationship:
        if self.source_event_id == self.target_event_id:
            raise ValueError("Relationship endpoints must differ")
        return self


@dataclass
class TrailImport:
    trail_id: UUID
    events: list[tuple[Event, JsonValue]]
    relationships: list[Relationship]
    status: Status
    request_count: int
    model: str
    started_at: datetime
    last_activity: datetime
    tokens: int | None = None
    truncated: bool = False


class ModelInspectionRequest(StrictModel):
    path: str = Field(min_length=1, max_length=4096)
    link_trail_id: UUID | None = None
    parallelism: int = Field(default=4, ge=1, le=64, strict=True)


class TrailQuery(StrictModel):
    sort: Literal["recent", "started", "name", "events", "duration"] = "recent"
    order: Literal["asc", "desc"] = "desc"
    source: str = Field(default="", max_length=100)
    status: Literal["", "active", "ok", "error", "cancelled"] = ""
    trail_type: Literal["", "activity", "memory", "issues"] = ""
    model: str = Field(default="", max_length=200)
    agent: str = Field(default="", max_length=200)
    after: str = Field(default="", max_length=100)
    before: str = Field(default="", max_length=100)


class EventQuery(StrictModel):
    q: str = Field(default="", max_length=500)
    lane: Literal["", "input", "model", "tool", "memory", "other"] = ""
    status: Literal["", "active", "ok", "error", "cancelled"] = ""
    after: str = Field(default="", max_length=100)
    before: str = Field(default="", max_length=100)
    at: str = Field(default="", max_length=100)
    order: Literal["recorded", "time"] = "recorded"
    turn: str = Field(default="", max_length=400)
    include_details: bool = True
    locate: UUID | None = None


class HttpToolMapping(StrictModel):
    source_type: Literal["openai_proxy", "copilot_session", "copilot_otel", "pi_session", "pi_live"]
    tool: str = Field(pattern=r"^[A-Za-z0-9_.:/-]{1,100}$")


class UserPreferences(StrictModel):
    audit_trails_enabled: bool = Field(default=True, strict=True)
    temporary_retention_mib: int = Field(default=256, ge=1, le=4096, strict=True)
    redaction_enabled: bool = Field(default=True, strict=True)
    experimental_secret_detection_enabled: bool = Field(default=False, strict=True)
    outbound_policy_enabled: bool = Field(default=False, strict=True)
    approved_request_origins: list[str] = Field(default_factory=list, max_length=20)
    workspace_roots: list[str] = Field(default_factory=list, max_length=20)
    http_tool_mappings: list[HttpToolMapping] = Field(default_factory=list, max_length=10)
    retention_days: Literal[0, 1, 3, 7, 14, 30, 90] = 0
    capture_content: bool = Field(default=True, strict=True)
    copilot_enabled: bool = Field(default=True, strict=True)
    pi_enabled: bool = Field(default=True, strict=True)
    claude_code_enabled: bool = Field(default=True, strict=True)
    codex_enabled: bool = Field(default=True, strict=True)
    gemini_cli_enabled: bool = Field(default=True, strict=True)
    mcp_inventory_enabled: bool = Field(default=True, strict=True)
    capture_pi_reasoning: bool = Field(default=False, strict=True)
    vscode_usage_enabled: bool = Field(default=False, strict=True)
    capture_copilot_reasoning: bool = Field(default=False, strict=True)
    eva_enabled: bool = Field(default=True, strict=True)
    lmstudio_enabled: bool = Field(default=True, strict=True)
    refresh_seconds: Literal[0, 5, 10, 30] = 5
    event_page_size: Literal[25, 50, 100] = 25
    timezone: Literal["local", "utc"] = "local"
    theme: Literal["system", "light", "dark"] = "system"
    default_view: Literal["timeline", "graph"] = "timeline"
    show_details: bool = Field(default=False, strict=True)
    alert_notifications_enabled: bool = Field(default=True, strict=True)
    default_window: str = Field(default="", max_length=20)

    @model_validator(mode="after")
    def reasoning_requires_content(self) -> UserPreferences:
        if self.capture_copilot_reasoning and not self.capture_content:
            raise ValueError("Visible Copilot reasoning capture requires payload capture")
        if self.capture_pi_reasoning and not self.capture_content:
            raise ValueError("Pi reasoning capture requires payload capture")
        if self.outbound_policy_enabled and not self.approved_request_origins:
            raise ValueError("Outbound policy requires at least one approved HTTP origin")
        mappings = [(item.source_type, item.tool) for item in self.http_tool_mappings]
        if len(set(mappings)) != len(mappings):
            raise ValueError("HTTP tool mappings must have unique source/tool identities")
        return self

    @field_validator("approved_request_origins")
    @classmethod
    def valid_origins(cls, values: list[str]) -> list[str]:
        from sitrails.http_observations import http_origin

        origins = []
        for value in values:
            origin = http_origin(value, origin_only=True)
            if len(value) > 255 or origin is None or len(origin) > 255:
                raise ValueError(
                    "Use exact HTTP(S) origins without credentials, paths or wildcards"
                )
            origins.append(origin)
        if len(set(origins)) != len(origins):
            raise ValueError("Approved HTTP origins must be unique")
        return origins

    @field_validator("workspace_roots")
    @classmethod
    def valid_workspace_roots(cls, values: list[str]) -> list[str]:
        roots: list[str] = []
        for value in values:
            if (
                not value
                or len(value) > 1024
                or not value.startswith("/")
                or value.startswith("//")
                or re.search(r"[\x00-\x1f\x7f]", value)
                or any(part in {".", ".."} for part in value.split("/"))
            ):
                raise ValueError(
                    "Workspace roots must be absolute directory paths without dots"
                )
            root = value.rstrip("/")
            if root in roots:
                raise ValueError("Workspace roots must be unique")
            roots.append(root)
        return roots

    @field_validator("default_window")
    @classmethod
    def valid_default_window(cls, value: str) -> str:
        from sitrails.timewindow import RELATIVE, time_bound

        if value and RELATIVE.fullmatch(value) is None:
            raise ValueError("Default window must be empty or a relative range")
        time_bound(value)
        return value


class AlertQuery(StrictModel):
    severity: Literal["", "medium", "high"] = ""
    min_confidence: Literal["", "low", "medium", "high"] = "medium"
    category: Literal["", "sensitive_access", "exfiltration", "execution"] = ""
    status: Literal["", "open", "acknowledged", "resolved", "suppressed"] = ""
    source: str = Field(default="", max_length=100)
    after: str = Field(default="", max_length=100)
    before: str = Field(default="", max_length=100)
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=1000000)
    include_sources: bool = True


class AlertReview(StrictModel):
    action: Literal["open", "acknowledged", "resolved", "suppress", "unsuppress"]


class RuleCondition(StrictModel):
    field: Literal["command", "path", "tool", "secret_pattern"]
    operator: Literal["contains_any", "contains_all", "command_prefix"] = "contains_any"
    values: list[str] = Field(min_length=1, max_length=20)

    @field_validator("values")
    @classmethod
    def valid_values(cls, values: list[str]) -> list[str]:
        if any(not value.strip() or len(value) > 200 for value in values):
            raise ValueError("Each match value must contain 1-200 nonblank characters")
        return values

    @model_validator(mode="after")
    def command_prefix_field(self) -> RuleCondition:
        if self.operator == "command_prefix" and self.field != "command":
            raise ValueError("Command prefix matching requires the command field")
        if self.field == "secret_pattern" and (
            self.operator != "contains_any"
            or any(value not in {"github_cli_example", "github_auth_fingerprint"}
                   for value in self.values)
        ):
            raise ValueError("Select supported secret patterns using contains_any")
        return self


class AlertRule(StrictModel):
    id: str = Field(pattern=(
        r"^(?:custom-[a-z0-9][a-z0-9-]{0,63}|secret-in-context|secret-in-output|"
        r"sensitive-file-access|potential-exfiltration|download-and-execute|"
        r"staged-sensitive-upload|downloaded-persistence-placement|cloud-metadata-access|"
        r"outbound-destination-mismatch|namespace-executable-mount|email-tool-egress|"
        r"write-outside-workspace|new-destination-egress|secret-to-egress|"
        r"action-after-unreviewed-content|tool-definition-drift)$"
    ))
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(min_length=1, max_length=1000)
    category: Literal["sensitive_access", "exfiltration", "execution"] = "execution"
    severity: Literal["medium", "high"] = "medium"
    enabled: bool = Field(default=True, strict=True)
    detector: Literal["conditions", "builtin"] = "conditions"
    conditions: list[RuleCondition] = Field(default_factory=list, max_length=10)

    @model_validator(mode="after")
    def detection_definition(self) -> AlertRule:
        if self.id.startswith("custom-"):
            if self.detector != "conditions" or not self.conditions:
                raise ValueError("Custom rules need text conditions")
        elif self.detector != "builtin":
            raise ValueError("Built-in rule IDs require the builtin detector")
        return self

    @field_validator("conditions")
    @classmethod
    def tool_conditions(cls, conditions: list[RuleCondition]) -> list[RuleCondition]:
        if any(condition.field == "secret_pattern" for condition in conditions):
            raise ValueError("Secret-pattern conditions are only supported by ignore entries")
        return conditions

    @field_validator("name", "description")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Rule text must not be blank")
        return value


class IgnoreTextPattern(StrictModel):
    text: str = Field(min_length=3, max_length=200)
    mode: Literal["literal", "regex", "sha256"] = "literal"
    case_sensitive: bool = Field(default=True, strict=True)

    @model_validator(mode="after")
    def fingerprint_definition(self) -> IgnoreTextPattern:
        if self.mode == "sha256" and (
            len(self.text) != 64
            or any(character not in "0123456789abcdef" for character in self.text)
            or not self.case_sensitive
        ):
            raise ValueError("Fingerprint patterns require a lowercase SHA-256 and exact case")
        return self

    @field_validator("text")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Matched text must not be blank")
        value.encode("utf-8")
        return value


class AlertIgnore(StrictModel):
    id: str = Field(pattern=r"^ignore-[a-z0-9][a-z0-9-]{0,63}$")
    name: str = Field(min_length=1, max_length=120)
    rule_id: str = Field(default="secret-in-both", pattern=r"^[a-z][a-z0-9-]{0,70}$")
    enabled: bool = Field(default=True, strict=True)
    conditions: list[RuleCondition] = Field(default_factory=list, max_length=10)
    pattern: IgnoreTextPattern | None = None

    @model_validator(mode="after")
    def match_definition(self) -> AlertIgnore:
        if self.pattern is None and not self.conditions:
            raise ValueError("An ignore entry needs matched text or tool conditions")
        if self.rule_id == "secret-in-both" and self.pattern is None:
            raise ValueError("The combined scope requires a text pattern")
        if self.pattern is not None and (
            self.rule_id not in {"secret-in-context", "secret-in-output", "secret-in-both"}
            or self.conditions
        ):
            raise ValueError("Text patterns need a context/output scope without tool conditions")
        return self

    def applies_to(self, rule_id: str) -> bool:
        return self.rule_id == rule_id or (
            self.rule_id == "secret-in-both"
            and rule_id in {"secret-in-context", "secret-in-output"}
        )

    @field_validator("name")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Ignore name must not be blank")
        return value


class AlertPatternPreview(StrictModel):
    entry: AlertIgnore
    sample: str = Field(min_length=1, max_length=8192)

    @field_validator("sample")
    @classmethod
    def valid_sample(cls, value: str) -> str:
        value.encode("utf-8")
        return value


class AlertRuleBundle(StrictModel):
    schema_version: Literal[1] = 1
    rules: list[AlertRule] = Field(max_length=120)
    ignores: list[AlertIgnore] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def unique_rule_ids(self) -> AlertRuleBundle:
        if sum(rule.detector == "conditions" for rule in self.rules) > 100:
            raise ValueError("The library supports at most 100 custom rules")
        if len({rule.id for rule in self.rules}) != len(self.rules):
            raise ValueError("Rule IDs must be unique")
        if len({item.id for item in self.ignores}) != len(self.ignores):
            raise ValueError("Ignore IDs must be unique")
        return self


class MonitoringQuery(StrictModel):
    after: str = Field(default="", max_length=100)
    before: str = Field(default="", max_length=100)
    source: str = Field(default="", max_length=100)
    model: str = Field(default="", max_length=200)
    bucket: Literal["auto", "hour", "day", "week", "month"] = "auto"


class MonitoringUrlQuery(MonitoringQuery):
    offset: int = Field(default=0, ge=0, le=1000000000)


class PriceOverride(StrictModel):
    provider: Literal["*", "openai", "anthropic", "google", "copilot", "local", "unknown"]
    model: str = Field(min_length=1, max_length=200)
    input: Decimal = Field(ge=0, le=1000000, allow_inf_nan=False)
    output: Decimal = Field(ge=0, le=1000000, allow_inf_nan=False)
    cached_input: Decimal | None = Field(default=None, ge=0, le=1000000, allow_inf_nan=False)


class PricingOverrides(StrictModel):
    rates: list[PriceOverride] = Field(default_factory=list, max_length=200)

    @model_validator(mode="after")
    def unique_rates(self) -> PricingOverrides:
        keys = {(rate.provider, rate.model) for rate in self.rates}
        if len(keys) != len(self.rates):
            raise ValueError("Each provider/model may have only one override")
        return self
