# SPDX-License-Identifier: Apache-2.0
"""Service updates use an existing local collector, never a fleet update."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_cli as cli
import passbook_collector as collector


@pytest.fixture
def local(monkeypatch):
    calls = []
    state = {"started": 10, "busy": False}
    monkeypatch.setattr(collector, "_job", lambda: (101, 8787))
    monkeypatch.setattr(collector.passbook_lineage, "table", lambda: {101: 1, 102: 101})
    monkeypatch.setattr(collector.time, "sleep", lambda _: None)
    monkeypatch.setattr(collector.os, "getuid", lambda: 501, raising=False)

    def request(port, path, method="GET", token=""):
        assert port == 8787
        if path == "/health":
            return {"collectorStartedAtMs": state["started"], "process": {"pid": 102}}
        assert path == "/maintenance/reserve-update"
        calls.append(method)
        if method == "POST":
            if state["busy"]:
                return {}
            return {"reservationToken": "sample", "activeChatRunCount": 0, "updateStarting": True}
        assert method == "DELETE" and token == "sample"
        return {}

    def relaunch(argv, **kwargs):
        assert argv == ["/bin/launchctl", "kickstart", "-k", "gui/501/com.agent-control-room.telemetry"]
        calls.append("restart")
        state["started"] = 30

    monkeypatch.setattr(collector, "_request", request)
    monkeypatch.setattr(collector.subprocess, "run", relaunch)
    return state, calls


def test_refresh_waits_for_chat_then_restarts_once_and_verifies(local):
    state, calls = local
    state["busy"] = True
    assert collector.refresh(20) == "busy"
    assert calls == ["POST"]
    state["busy"] = False
    assert collector.refresh(20) == "refreshed"
    assert collector.refresh(20) == "current"
    assert calls == ["POST", "POST", "restart", "DELETE"]


def test_refresh_never_starts_a_disabled_job_or_restarts_another_listener(local, monkeypatch):
    _, calls = local
    monkeypatch.setattr(collector, "_job", lambda: None)
    assert collector.refresh(20) == "off"
    monkeypatch.setattr(collector, "_job", lambda: (999, 8787))
    assert collector.refresh(20) == "unverified"
    assert not calls


def test_only_the_local_broker_child_can_reserve_the_switch(local, monkeypatch):
    state, calls = local
    assert collector.managed_child(200) is None
    assert collector.managed_child(101) == 8787
    state["busy"] = True
    stub = SimpleNamespace(vault_status=dict, stop=lambda **kw: pytest.fail("must not stop"))
    monkeypatch.setattr(cli, "_broker", lambda: stub)
    monkeypatch.setattr(cli, "_maintenance_status", lambda _: {"pid": 101, "idle": True, "collector": 8787})
    assert cli.main(["broker", "restart", "--when-idle", "101"]) == 0
    assert calls == ["POST"]


@pytest.mark.parametrize(("active", "pending", "grants", "idle"), [
    (0, [], [{"pid": None}], True),
    (0, [], [{"pid": 43}], False),
    (0, [], [{}], False),
    (0, [], None, False),
    (1, [], [], False),
    (0, [{}], [], False),
    (0, [], [], True),
])
def test_maintenance_distinguishes_finished_commands_from_live_work(active, pending, grants, idle, monkeypatch):
    monkeypatch.setattr(collector, "managed_child", lambda _: None)
    replies = {"ping": {"ok": True, "pid": 8, "version": "1.2.3"},
               "status": {"ok": True, "pending": pending, "activeCalls": active},
               "grants": {"ok": True, "grants": grants}}
    module = SimpleNamespace(_ask=lambda payload, **kw: replies[payload["op"]])
    assert cli._maintenance_status(module)["idle"] is idle


def test_the_queue_the_window_reads_says_whether_calls_are_open(monkeypatch, tmp_path, capsys):
    """The window tries a waiting update when this is 0. It used to look once a minute, and on a Mac whose agents
    leave the service quiet for seconds at a time a published release waited nearly half an hour (2026-12-26)."""
    import passbook_broker as broker

    def queue():
        assert cli.main(["approve", "--json", "--with-sync"]) == 0
        return json.loads(capsys.readouterr().out)

    monkeypatch.setattr(broker, "_ask", lambda payload, **kw: broker._handle(payload, tmp_path, None))
    before = queue()["activeCalls"]
    with broker.active_call():
        assert queue()["activeCalls"] == before + 1
    assert queue()["activeCalls"] == before
    # An older service does not say, and that is never read as quiet.
    monkeypatch.setattr(broker, "_ask", lambda payload, **kw: {"ok": True, "pending": []})
    assert "activeCalls" not in queue()


def test_failure_to_stop_is_not_reported_as_a_restart(monkeypatch, capsys):
    module = SimpleNamespace(vault_status=dict, _listener_pid=lambda _: 100,
                             stop=lambda: {"ok": False, "detail": "still stopping"},
                             start=lambda: pytest.fail("must not start a duplicate"))
    monkeypatch.setattr(collector, "managed_child", lambda _: None)
    monkeypatch.setattr(cli, "_broker", lambda: module)
    assert cli.main(["broker", "restart"]) == 1
    assert "still stopping" in capsys.readouterr().err


def test_reconnect_after_launchd_started_while_vault_closed(local, monkeypatch):
    state, calls = local
    # During restart, launchd runs a healthy standalone collector. It must
    # switch exactly once after the replacement broker restores the vault.
    monkeypatch.setattr(collector.passbook_lineage, "table",
                        lambda: {101: 1, 102: 200 if state["started"] == 30 else 101})
    assert collector.refresh(20, broker_pid=0) == "locked"
    state["busy"] = True
    assert collector.refresh(20, broker_pid=200) == "busy"
    state["busy"] = False
    assert collector.refresh(20, broker_pid=200) == "refreshed"
    assert collector.refresh(40, broker_pid=200) == "current"
    assert calls == ["POST", "POST", "restart", "DELETE"]


def test_healthy_without_a_grant_is_not_connected(local):
    _, calls = local
    assert collector.refresh(20, broker_pid=200) == "standalone"
    assert collector.refresh(20, broker_pid=200) == "standalone"
    assert calls == ["POST", "restart", "DELETE"]


def test_wait_for_launchd_between_processes(local, monkeypatch):
    _, calls = local
    monkeypatch.setattr(collector, "_job", lambda: (0, 8787))
    monkeypatch.setattr(collector.time, "time", lambda: 10)
    assert collector.refresh(20, broker_pid=200) == "unavailable"
    assert not calls


def test_maintenance_checks_connection_even_with_other_active_calls(local, monkeypatch, capsys):
    _, calls = local
    responses = {"ping": {"ok": True, "pid": 101}, "vault": {"unlocked": True}}
    monkeypatch.setattr(cli, "_broker", lambda: SimpleNamespace(_ask=lambda req, **kw: responses[req["op"]]))
    assert cli.main(["broker", "maintenance", "--refresh-since", "20"]) == 0
    assert '"current"' in capsys.readouterr().out
    assert not calls
