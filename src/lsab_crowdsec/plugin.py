"""Telegram summary backed by approved CrowdSec broker operations."""

from collections import defaultdict
from collections.abc import Callable
from importlib.metadata import version
from math import ceil
from threading import Lock
from time import monotonic
from typing import Generic, TypeVar

from lsab_api import Block, BlockView, PluginContext, PluginMetadata, escape_markdown

from lsab_crowdsec.data import (
    Ban,
    Bans,
    Detection,
    alert_rows,
    bans,
    detection_order,
    detections,
)


DECISIONS = "crowdsec.decisions.list"
ALERTS = "crowdsec.alerts.list"
# Keep the CLI limits in plugin.toml aligned with this limit and HISTORY_SIZE + 1.
DECISION_QUERY_LIMIT = 100
HISTORY_SIZE = 10
CACHE_SECONDS = 15

_T = TypeVar("_T")


class _CachedRead(Generic[_T]):
    def __init__(self) -> None:
        self._lock = Lock()
        self._valid_until = 0.0
        self._result: tuple[_T | None, str | None] = (None, None)

    def get(
        self, load: Callable[[], tuple[_T | None, str | None]]
    ) -> tuple[_T | None, str | None]:
        with self._lock:
            if monotonic() >= self._valid_until:
                self._result = load()
                self._valid_until = monotonic() + CACHE_SECONDS
            return self._result


class CrowdSecBlock(Block):
    metadata = PluginMetadata(
        id="crowdsec",
        name="CrowdSec",
        description="Active bans and recent detections",
        version=version("lsab-plugin-crowdsec"),
        icon="🛡️",
        api_version="1.1",
        permissions=(DECISIONS, ALERTS),
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        self._ban_cache = _CachedRead[Bans]()
        self._history_cache = _CachedRead[tuple[Detection, ...]]()

    def _read(
        self, action: str, parse: Callable[[list[dict], float], _T]
    ) -> tuple[_T | None, str | None]:
        result = self.execute_privileged_sync(action)
        read_at = monotonic()
        if not result.success:
            if action == ALERTS and result.code == "PERMISSION_DENIED":
                return None, None
            return None, f"{action}: {result.message} ({result.code})"
        try:
            return parse(alert_rows(result.data), read_at), None
        except (ValueError, RecursionError) as exc:
            return None, f"{action}: Invalid cscli response. {exc}"

    def _bans(self) -> tuple[Bans | None, str | None]:
        return self._ban_cache.get(
            lambda: self._read(
                DECISIONS,
                lambda rows, read_at: bans(rows, read_at, DECISION_QUERY_LIMIT),
            )
        )

    def _history(self) -> tuple[tuple[Detection, ...] | None, str | None]:
        return self._history_cache.get(
            lambda: self._read(ALERTS, lambda rows, _: detections(rows))
        )

    def dependency_issue(self) -> str | None:
        _, ban_issue = self._bans()
        if ban_issue is not None:
            return ban_issue
        _, history_issue = self._history()
        return history_issue

    def summary(self) -> str:
        snapshot, _ = self._bans()
        return _ban_line(snapshot, _active_bans(snapshot, monotonic()))

    def render(self) -> BlockView:
        snapshot, _ = self._bans()
        history, history_issue = self._history()
        now = monotonic()
        active = _active_bans(snapshot, now)
        lines = ["Summary", "", _ban_line(snapshot, active), ""]

        if history is None:
            lines.append("Recent detections unavailable.")
            if history_issue is None:
                lines.append(f"Full history requires broker approval for {ALERTS}.")
            if active:
                lines.extend(("", "Active ban details"))
                latest = sorted(
                    active, key=lambda ban: detection_order(ban.detection), reverse=True
                )
                lines.extend(
                    _detection_line(ban.detection, ban.expires_at, now)
                    for ban in latest[:HISTORY_SIZE]
                )
                if len(active) > HISTORY_SIZE:
                    lines.append("More active bans are available.")
        elif not history:
            lines.append("Recent detections")
            lines.append("No recent detections.")
        else:
            lines.append("Recent detections")
            by_alert = defaultdict[int, list[Ban]](list)
            for ban in active:
                if ban.detection.alert_id is not None:
                    by_alert[ban.detection.alert_id].append(ban)
            for detection in history[:HISTORY_SIZE]:
                linked = (
                    by_alert.get(detection.alert_id, [])
                    if detection.alert_id is not None
                    else []
                )
                expires_at = linked[0].expires_at if len(linked) == 1 else None
                lines.append(_detection_line(detection, expires_at, now))
            if len(history) > HISTORY_SIZE:
                lines.append("More detections are available.")

        return self.view(escape_markdown("\n".join(lines)))


def _active_bans(snapshot: Bans | None, now: float) -> tuple[Ban, ...]:
    if snapshot is None:
        return ()
    return tuple(
        ban
        for ban in snapshot.entries
        if ban.expires_at is None or ban.expires_at > now
    )


def _ban_line(snapshot: Bans | None, active: tuple[Ban, ...]) -> str:
    if snapshot is None:
        return "Active bans: unavailable"
    if snapshot.limit_reached:
        return f"Active bans: at least {len(active)}"
    return f"Active bans: {len(active)}"


def _detection_line(detection: Detection, expires_at: float | None, now: float) -> str:
    parts = [f"• {detection.reason}"]
    if detection.occurred_at is not None:
        parts.append(detection.occurred_at.strftime("%Y-%m-%d %H:%M %z"))
    if expires_at is not None:
        seconds = ceil(expires_at - now)
        hours, remainder = divmod(seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        if hours:
            remaining = f"{hours}h {minutes}m"
        elif minutes:
            remaining = f"{minutes}m"
        else:
            remaining = f"{seconds}s"
        parts.append(f"{remaining} remaining")
    return " · ".join(parts)
