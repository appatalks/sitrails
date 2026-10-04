from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from sitrails.models import now

RELATIVE = re.compile(r"^-([1-9][0-9]{0,4})([mhdwy])$")


def time_bound(value: str, anchor: datetime | None = None) -> datetime | None:
    if not value:
        return None
    anchor = (anchor or now()).astimezone(UTC)
    if value == "now":
        return anchor
    match = RELATIVE.fullmatch(value)
    try:
        if match:
            amount = int(match[1])
            unit = match[2]
            if unit == "y":
                year = anchor.year - amount
                try:
                    return anchor.replace(year=year)
                except ValueError:
                    if anchor.month == 2 and anchor.day == 29 and year >= 1:
                        return anchor.replace(year=year, day=28)
                    raise
            seconds = {"m": 60, "h": 3600, "d": 86400, "w": 604800}[unit] * amount
            return anchor - timedelta(seconds=seconds)
        if value.startswith("-"):
            raise ValueError("Invalid relative time")
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return date.replace(tzinfo=UTC) if date.tzinfo is None else date.astimezone(UTC)
    except (ValueError, OverflowError):
        raise ValueError(
            "Time must be ISO-8601, now, or a relative range such as -15m, -24h, -5d, -36w, -1y"
        ) from None


def time_window(
    after: str, before: str, anchor: datetime | None = None
) -> tuple[str | None, str | None]:
    anchor = anchor or now()
    start, end = time_bound(after, anchor), time_bound(before, anchor)
    if start is not None and end is not None and start >= end:
        raise ValueError("Time-window start must be before its end")
    return start.isoformat() if start else None, end.isoformat() if end else None
