"""Normalize CrowdSec's alert and decision listing output."""

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


# CrowdSec emits remaining durations in Go's format, rounded to seconds.
_DURATION = re.compile(
    r"(-)?(?:(\d{1,10})h)?(?:(\d{1,2})m)?(?:(\d{1,2}(?:\.\d{1,9})?)s)?"
)
_EARLIEST = datetime.min.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Detection:
    alert_id: int | None
    reason: str
    occurred_at: datetime | None


@dataclass(frozen=True)
class Ban:
    detection: Detection
    expires_at: float | None


@dataclass(frozen=True)
class Bans:
    entries: tuple[Ban, ...]
    limit_reached: bool


def alert_rows(output: Any) -> list[dict]:
    if not isinstance(output, str):
        raise ValueError("Expected JSON text from cscli.")
    rows = json.loads(output)
    if rows is None:
        return []
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError("Expected a JSON list of CrowdSec alerts.")
    return rows


def _alert_id(row: dict) -> int | None:
    value = row.get("id")
    return (
        value
        if isinstance(value, int) and not isinstance(value, bool) and value > 0
        else None
    )


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else None


def _detection(row: dict, *reasons: Any) -> Detection:
    reason = next(
        (
            value
            for value in (*reasons, row.get("scenario"), row.get("reason"))
            if isinstance(value, str) and value.strip()
        ),
        "Unknown scenario",
    )
    occurred_at = _timestamp(row.get("created_at")) or _timestamp(row.get("stop_at"))
    return Detection(_alert_id(row), " ".join(reason.split())[:120], occurred_at)


def detection_order(item: Detection) -> tuple[datetime, int]:
    return item.occurred_at or _EARLIEST, item.alert_id or 0


def detections(rows: list[dict]) -> tuple[Detection, ...]:
    return tuple(sorted(map(_detection, rows), key=detection_order, reverse=True))


def _duration_seconds(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    match = _DURATION.fullmatch(value)
    if not match:
        return None
    sign, hours, minutes, seconds = match.groups()
    if hours is None and minutes is None and seconds is None:
        return None
    total = int(hours or 0) * 3600 + int(minutes or 0) * 60 + float(seconds or 0)
    return -total if sign else total


def bans(rows: list[dict], read_at: float, limit: int) -> Bans:
    entries = []
    for row in rows:
        decisions = row.get("decisions")
        if decisions is None:
            continue
        if not isinstance(decisions, list) or any(
            not isinstance(item, dict) for item in decisions
        ):
            raise ValueError("Expected a JSON list of CrowdSec decisions.")
        for decision in decisions:
            if (
                decision.get("type") != "ban"
                or decision.get("simulated")
                or row.get("simulated")
            ):
                continue
            duration = _duration_seconds(decision.get("duration"))
            if duration is None or duration > 0:
                expires_at = read_at + duration if duration is not None else None
                detection = _detection(
                    row, decision.get("scenario"), decision.get("reason")
                )
                entries.append(Ban(detection, expires_at))
    return Bans(tuple(entries), len(rows) >= limit)
