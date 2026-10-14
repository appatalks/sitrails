from __future__ import annotations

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


class UserPreferences(StrictModel):
    capture_content: bool = Field(default=True, strict=True)
    copilot_enabled: bool = Field(default=True, strict=True)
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
    default_window: str = Field(default="", max_length=20)

    @model_validator(mode="after")
    def reasoning_requires_content(self) -> UserPreferences:
        if self.capture_copilot_reasoning and not self.capture_content:
            raise ValueError("Visible Copilot reasoning capture requires payload capture")
        return self

    @field_validator("default_window")
    @classmethod
    def valid_default_window(cls, value: str) -> str:
        from sitrails.timewindow import RELATIVE, time_bound

        if value and RELATIVE.fullmatch(value) is None:
            raise ValueError("Default window must be empty or a relative range")
        time_bound(value)
        return value


class MonitoringQuery(StrictModel):
    after: str = Field(default="", max_length=100)
    before: str = Field(default="", max_length=100)
    source: str = Field(default="", max_length=100)
    model: str = Field(default="", max_length=200)
    bucket: Literal["auto", "hour", "day", "week", "month"] = "auto"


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
