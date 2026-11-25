import asyncio
import json
import logging
import tomllib
from importlib.resources import files
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from lsab_api import PluginContext
from lsab_api.broker import BrokerResult

from lsab_crowdsec import plugin
from lsab_crowdsec.plugin import ALERTS, DECISIONS, CrowdSecBlock


class FakeBroker:
    def __init__(self, decisions=None, alerts=None):
        self.responses = {DECISIONS: decisions, ALERTS: alerts}
        self.calls = []

    def execute_sync(self, action, params):
        self.calls.append((action, params))
        response = self.responses[action]
        if isinstance(response, BrokerResult):
            return response
        return BrokerResult(True, "OK", data=json.dumps(response))


def make_block(broker):
    return CrowdSecBlock(
        PluginContext("crowdsec", {}, logging.getLogger(__name__), None, None, broker)
    )


def make_alert(index):
    return {
        "id": index,
        "scenario": f"scenario-{index:02}",
        "created_at": f"2026-11-25T08:{index:02}:00Z",
    }


@pytest.mark.parametrize("total", [0, 1, 10, 11, 13])
def test_history_limit_and_notice(total):
    alerts = [make_alert(index) for index in range(1, total + 1)]
    view = make_block(FakeBroker(alerts=alerts)).render()
    assert view.text.count("•") == min(total, 10)
    assert ("More detections are available" in view.text) == (total > 10)
    assert ("No recent detections" in view.text) == (total == 0)
    if total:
        assert f"scenario\\-{total:02}" in view.text
    if total > 1:
        assert view.text.index(f"scenario\\-{total:02}") < view.text.index(
            f"scenario\\-{total - 1:02}"
        )
    if total > 10:
        assert "scenario\\-01" not in view.text


def test_counts_bans_and_reuses_cache_while_time_advances(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(plugin, "monotonic", lambda: clock[0])
    broker = FakeBroker(
        decisions=[
            {"id": 1, "decisions": [{"type": "ban", "duration": "65s"}]},
            {
                "id": 2,
                "decisions": [
                    {"type": "ban", "duration": "1h2m3s"},
                    {"type": "ban"},
                    {"type": "captcha"},
                    {"type": "ban", "simulated": True},
                    {"type": "ban", "duration": "-1s"},
                ],
            },
        ],
        alerts=[make_alert(1), make_alert(2)],
    )
    block = make_block(broker)
    assert block.summary() == "Active bans: 3"
    assert "1m remaining" in block.render().text
    clock[0] += 10
    view = block.render().text
    assert "55s remaining" in view
    assert view.count("remaining") == 1
    assert broker.calls == [(DECISIONS, {}), (ALERTS, {})]
    clock[0] += 6
    block.summary()
    assert broker.calls[-1] == (DECISIONS, {})
    assert len(broker.calls) == 3


def test_cached_expiration_updates_active_count(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(plugin, "monotonic", lambda: clock[0])
    broker = FakeBroker(
        decisions=[{"id": 1, "decisions": [{"type": "ban", "duration": "2s"}]}]
    )
    block = make_block(broker)
    assert block.summary() == "Active bans: 1"
    clock[0] += 3
    assert block.summary() == "Active bans: 0"
    assert len(broker.calls) == 1


def test_marks_count_as_lower_bound_when_decision_query_is_capped():
    decisions = [{"decisions": [{"type": "ban"}]}] * plugin.DECISION_QUERY_LIMIT
    assert (
        make_block(FakeBroker(decisions=decisions)).summary()
        == "Active bans: at least 100"
    )


def test_diagnostics_and_screen_when_decisions_fail():
    broker = FakeBroker(
        decisions=BrokerResult(False, "System operation timed out.", "TIMEOUT"),
        alerts=[make_alert(1)],
    )
    block = make_block(broker)
    assert "TIMEOUT" in block.dependency_issue()
    assert "Active bans: unavailable" in block.render().text
    assert "scenario\\-01" in block.render().text


def test_missing_optional_permission_allows_summary_and_doctor():
    block = make_block(
        FakeBroker(
            alerts=BrokerResult(False, "Approval required.", "PERMISSION_DENIED")
        )
    )
    assert block.dependency_issue() is None
    view = block.render().text
    assert "Active bans: 0" in view
    assert "Recent detections unavailable" in view


@pytest.mark.parametrize("code", ["PERMISSION_DENIED", "TIMEOUT"])
def test_unavailable_history_shows_ban_reason_and_remaining_time(code):
    decision = {
        "type": "ban",
        "scenario": "crowdsecurity/ssh-bf",
        "duration": "1h23m44s",
        "value": "192.0.2.10",
    }
    block = make_block(
        FakeBroker(
            decisions=[
                {
                    "id": 67,
                    "created_at": "2026-11-25T08:32:00Z",
                    "decisions": [decision],
                }
            ],
            alerts=BrokerResult(False, "History query failed.", code),
        )
    )

    view = block.render().text
    assert "Active bans: 1" in view
    assert "Recent detections unavailable" in view
    assert "Active ban details" in view
    assert "crowdsecurity/ssh\\-bf" in view
    assert "08:32" in view
    assert "1h 23m remaining" in view
    assert "192.0.2.10" not in view
    assert ("Full history requires broker approval" in view) == (
        code == "PERMISSION_DENIED"
    )


def test_fallback_shows_at_most_ten_active_bans():
    decisions = [
        make_alert(index) | {"decisions": [{"type": "ban", "duration": "1h"}]}
        for index in range(1, 12)
    ]
    view = (
        make_block(
            FakeBroker(
                decisions=decisions, alerts=BrokerResult(False, "Timed out.", "TIMEOUT")
            )
        )
        .render()
        .text
    )

    assert "Active bans: 11" in view
    assert view.count("•") == 10
    assert "scenario\\-11" in view
    assert "scenario\\-01" not in view
    assert "More active bans are available" in view


def test_bad_json_is_diagnosed_without_a_false_zero():
    block = make_block(FakeBroker(decisions=BrokerResult(True, "OK", data="not JSON")))
    assert "Invalid cscli response" in block.dependency_issue()
    assert block.summary() == "Active bans: unavailable"


def test_uses_timestamp_order_and_hides_source_data():
    newer = {"id": 1, "scenario": "probe_*", "stop_at": "2026-11-25T08:32:00+03:00"}
    older = {
        "id": 9,
        "source": {"ip": "192.0.2.10"},
        "created_at": "2026-11-25T05:31:00Z",
    }
    view = make_block(FakeBroker(alerts=[older, newer])).render().text
    assert view.index("probe\\_\\*") < view.index("Unknown scenario")
    assert "192" not in view


def test_command_and_menu_button_show_same_summary(monkeypatch):
    async def run_inline(callback):
        return callback()

    monkeypatch.setattr(asyncio, "to_thread", run_inline)
    block = make_block(FakeBroker())
    message = SimpleNamespace(reply_text=AsyncMock())
    query = SimpleNamespace(
        data="cmd_crowdsec",
        message=SimpleNamespace(photo=None),
        edit_message_text=AsyncMock(),
    )

    asyncio.run(block.command(SimpleNamespace(effective_message=message), None))
    asyncio.run(block.callback(query, None))

    assert (
        message.reply_text.await_args.args[0]
        == query.edit_message_text.await_args.args[0]
    )
    assert (
        query.edit_message_text.await_args.kwargs["reply_markup"]
        .inline_keyboard[0][0]
        .callback_data
        == "menu_main"
    )


def test_manifest_agrees_with_runtime_and_query_limits():
    manifest = tomllib.loads(files("lsab_crowdsec").joinpath("plugin.toml").read_text())
    permissions = manifest["permissions"]
    assert (
        tuple(permissions["required"] + permissions["optional"])
        == CrowdSecBlock.metadata.permissions
    )
    assert (
        manifest["plugin"]["sends_alerts"]
        is CrowdSecBlock.metadata.sends_alerts
        is False
    )
    operations = manifest["broker"]["operations"]
    for action, limit in (
        (DECISIONS, plugin.DECISION_QUERY_LIMIT),
        (ALERTS, plugin.HISTORY_SIZE + 1),
    ):
        argv = operations[action]["argv"]
        assert argv[argv.index("--limit") + 1] == str(limit)
