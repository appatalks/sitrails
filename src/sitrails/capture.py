from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from uuid import uuid5

from pydantic import JsonValue

from sitrails.models import Event, Evidence, Relationship, RelationshipKind
from sitrails.redaction import sanitize
from sitrails.storage import canonical


class CaptureFormatError(ValueError):
    """A payload-free diagnosis safe to show in the local UI."""


# Providers may append opaque signatures to tool call identifiers, making them
# far longer than typical labels; keep a bounded but generous ceiling.
MAX_TOOL_ID_CHARS = 4096


def object_value(value: JsonValue) -> dict[str, JsonValue]:
    if not isinstance(value, dict):
        raise CaptureFormatError("Expected a JSON object")
    return value


def string_value(value: JsonValue, limit: int = 200) -> str:
    if not isinstance(value, str) or not value or len(value) > limit:
        raise CaptureFormatError("Missing or invalid source identifier or label")
    return value


def timestamp(value: JsonValue) -> datetime:
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            result = datetime.fromtimestamp(value / 1000, UTC)
        elif isinstance(value, str):
            result = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if result.tzinfo is None:
                raise ValueError("Timezone required")
            result = result.astimezone(UTC)
        else:
            raise ValueError("Timestamp required")
        if not 2000 <= result.year <= 2200:
            raise ValueError("Timestamp out of range")
        return result
    except (ValueError, OSError, OverflowError):
        raise CaptureFormatError("Invalid source timestamp") from None


def bounded_payload(
    event: Event,
    payload: JsonValue,
    capture_content: bool,
    max_body_bytes: int,
    *,
    preserve_reasoning: bool = False,
) -> tuple[Event, JsonValue]:
    if not capture_content:
        return event.model_copy(
            update={
                "attributes": {**event.attributes, "capture": "metadata_only"},
            }
        ), None
    clean_payload = sanitize(payload, omit_reasoning=not preserve_reasoning).value
    if len(canonical(clean_payload)) > max_body_bytes:
        return event.model_copy(
            update={
                "attributes": {**event.attributes, "capture": "oversized"},
            }
        ), None
    return event, payload


def identified(
    event: Event,
    payload: JsonValue,
    key: str,
    *,
    preserve_reasoning: bool = False,
) -> Event:
    clean = sanitize(
        event.model_dump(mode="json", exclude={"event_id"}),
        omit_reasoning=not preserve_reasoning,
    ).value
    digest = hashlib.sha256(
        canonical(
            {
                "event": clean,
                "payload": sanitize(payload, omit_reasoning=not preserve_reasoning).value,
            }
        )
    ).hexdigest()
    return event.model_copy(update={"event_id": uuid5(event.trail_id, key + ":" + digest)})


def relation(
    source: Event,
    target: Event,
    kind: RelationshipKind = "references",
) -> Relationship:
    return Relationship(
        relationship_id=uuid5(source.trail_id, f"{source.event_id}:{kind}:{target.event_id}"),
        source_event_id=source.event_id,
        target_event_id=target.event_id,
        kind=kind,
        evidence=Evidence(type="reported"),
    )
