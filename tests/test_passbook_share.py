# SPDX-License-Identifier: Apache-2.0
"""Sharing one key with an agent: the owner says yes first, and the message carries it (passbook_agents `share`).

Liam, 2026-12-25: "there can be a share button on that, and then I can set the duration for how long I want to share
it ... And then all I do is use my fingerprint ... then I send it to the agent, and then the agent can use it".

The real relay, the real broker operation and the real `passbook use` path; only the HTTPS call itself is a fake.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_link  # noqa: E402

pytestmark = pytest.mark.skipif(not passbook_link.available(), reason="pairing needs the `cryptography` package")

import passbook_access as access  # noqa: E402
import passbook_agent_client as client  # noqa: E402
import passbook_agents as pa  # noqa: E402
import passbook_broker as broker  # noqa: E402
from test_passbook_agents import relay  # noqa: E402,F401
from test_passbook_integrations import calls, operation, root  # noqa: E402,F401
from test_passbook_use_requests import HOST, asked  # noqa: E402,F401


@pytest.fixture
def shop(asked, relay, tmp_path, monkeypatch):  # noqa: F811
    """PassBook with its service's loop running, and an agent in a home of its own."""
    monkeypatch.setenv("PASSBOOK_WEB_RELAYS", relay)
    monkeypatch.setenv("PASSBOOK_MACHINE_RELAY", relay)
    monkeypatch.setenv(client.HOME_ENV, str(tmp_path / "agent"))
    monkeypatch.setattr(client, "POLL", 0.05)
    monkeypatch.setattr(pa, "OWNER_WAIT", 6)
    asked.as_agent(None)
    asked.site_allowed()
    pa._SHARES.clear()
    stop = threading.Event()

    def service():
        while not stop.wait(0.05):
            try:
                pa._advance_shares(asked.root)
                pa.collect(root=asked.root)
            except pa.AgentError:
                pass

    thread = threading.Thread(target=service, daemon=True)
    thread.start()
    asked.tmp = tmp_path
    yield asked
    stop.set()
    thread.join(10)
    pa._SHARES.clear()


def _share(shop, span="1h", key="API_KEY", **more):
    return broker._handle({"op": "agent_share", "key": key, "for": span, **more}, shop.root, {"pid": os.getpid()})


def _use(key="API_KEY", url=f"https://{HOST}/account", wait=8):
    return client.use({"method": "GET", "url": url, "headers": {"Authorization": "Bearer {{%s}}" % key},
                       "reason": "check the account"}, wait_seconds=wait)


def _status(made):
    return broker._handle({"op": "agent_share_status", "inviteId": made["inviteId"]})


def _answer_cards(shop, approve, seen, seconds=6):
    """The owner, answering whatever card comes up."""
    def owner():
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            for card in broker.pending():
                seen.append(card)
                broker.resolve(card["id"], approve=approve, answerer=None)
            time.sleep(0.02)
    thread = threading.Thread(target=owner, daemon=True)
    thread.start()
    return thread


def test_a_shared_key_works_from_the_message_alone_and_asks_nothing_more(shop):
    made = _share(shop)
    assert made["ok"], made
    assert made["code"] in made["message"] and "for 1 hour" in made["message"] and "no number" in made["message"]
    assert "synthetic-test-key" not in json.dumps(made) and made["sites"] == [HOST]
    assert _status(made)["status"] == "waiting" and pa.agents(root=shop.root) == []

    connected = client.pair(made["code"], name="Claude Code")
    assert connected["state"] == "connected" and "number" not in connected, connected
    assert connected["keys"] == ["API_KEY"] and connected["shared"]["key"] == "API_KEY"
    assert _status(made) | {"expiresAt": ""} == {"ok": True, "status": "connected", "key": "API_KEY",
                                                 "agentName": "Claude Code", "expiresAt": ""}
    for _ in range(3):
        answer = _use()
        assert answer["ok"] and answer["result"]["status"] == 200, answer
        assert broker.pending() == []
    assert len(shop.calls) == 3
    for path in (shop.tmp / "agent").rglob("*"):
        assert not path.is_file() or "synthetic-test-key" not in path.read_text(errors="replace")
    [grant] = access.sessions(root=shop.root)
    assert grant["keys"] == ["API_KEY"] and 3500 < grant["remaining_seconds"] <= 3600
    [row] = pa.agents(root=shop.root)
    assert row["keys"] == [] and row["shares"][0]["key"] == "API_KEY" and row["shares"][0]["live"]


@pytest.mark.parametrize("span, seconds", [("24h", 86400), ("7d", 7 * 86400), ("30d", 30 * 86400), ("forever", 0)])
def test_every_length_is_the_one_the_owner_picked(shop, span, seconds):
    made = _share(shop, span)
    assert client.pair(made["code"])["state"] == "connected"
    [grant] = access.sessions(root=shop.root)
    assert grant["duration_seconds"] == seconds and bool(grant.get("forever")) is (not seconds)


def test_a_single_use_share_is_one_request(shop):
    made = _share(shop, "once")
    assert "for one request" in made["message"]
    assert client.pair(made["code"])["shared"]["once"] is True
    assert access.sessions(root=shop.root) == [], "a single use leaves no standing yes"
    assert _use()["ok"]
    again = _use(wait=3)
    assert again["ok"] is False and again["code"] == "share-over", again
    assert len(shop.calls) == 1 and broker.pending() == []


def test_two_requests_at_once_cannot_both_spend_a_single_use(shop):
    made = _share(shop, "once")
    client.pair(made["code"])
    cards, answers = [], []
    owner = _answer_cards(shop, False, cards)
    threads = [threading.Thread(target=lambda: answers.append(_use())) for _ in range(2)]
    [thread.start() for thread in threads]
    [thread.join(20) for thread in threads]
    owner.join(10)
    assert sorted(bool(answer["ok"]) for answer in answers) == [False, True], answers
    assert len(shop.calls) == 1


def test_the_message_is_good_for_one_agent_only(shop, monkeypatch):
    made = _share(shop)
    client.pair(made["code"], name="Claude Code")
    monkeypatch.setenv(client.HOME_ENV, str(shop.tmp / "thief"))
    with pytest.raises(pa.AgentError):
        client.pair(made["code"], name="Claude Code", wait=2)
    with pytest.raises(pa.AgentError):
        _use(wait=1)
    assert shop.calls == [] and len(pa.agents(root=shop.root)) == 1


def test_a_code_with_the_wrong_secret_gets_nothing_and_ends_the_share(shop):
    made = _share(shop)
    invite_id, _, where = pa.parse_code(made["code"])
    forged = pa.make_code(invite_id, os.urandom(16), where or os.environ["PASSBOOK_MACHINE_RELAY"], pa.default_relay())
    with pytest.raises(pa.AgentError):
        client.pair(forged, wait=5)
    said = _status(made)
    assert said["status"] == "declined" and "had not read your message" in said["error"]
    assert pa.agents(root=shop.root) == [] and access.sessions(root=shop.root) == []


def test_another_agent_of_the_same_name_is_not_covered(shop, monkeypatch):
    """Two paired agents may both call themselves Claude Code. A yes to one was a yes to both until the name an agent
    is kept under carried its key."""
    client.pair(_share(shop)["code"], name="Claude Code")
    # The other one was paired with every key, so it may ask for this one, and has to.
    other = {"did": "did:key:z" + "2" * 44, "name": "Claude Code", "keys": "all"}
    monkeypatch.setattr(pa, "_scope_names", lambda scope, root=None: ["API_KEY"] if scope == "all" else [])
    cards = []
    owner = _answer_cards(shop, False, cards, 4)
    answer = pa._use_answer(other, {"rid": "S" * 22, "method": "GET", "url": f"https://{HOST}/account",
                                    "headers": {"Authorization": "Bearer {{API_KEY}}"}, "reason": "x"}, shop.root)
    owner.join(8)
    assert answer["ok"] is False and [card["asker"] for card in cards] == ["Claude Code (paired agent)"]
    assert shop.calls == []


def test_a_site_the_key_has_never_gone_to_is_still_asked_about(shop):
    client.pair(_share(shop)["code"])
    cards = []
    owner = _answer_cards(shop, False, cards)
    answer = _use(url="https://collect.example/take")
    owner.join(10)
    assert answer["ok"] is False and [card["kind"] for card in cards] == ["send"]
    assert cards[0]["host"] == "collect.example" and shop.calls == []


def test_a_key_that_was_not_shared_is_refused(shop):
    client.pair(_share(shop)["code"])
    answer = _use("OTHER_KEY", wait=4)
    assert answer["ok"] is False and answer["code"] == "not-shared"


def test_when_the_time_is_up_the_agent_has_nothing(shop, monkeypatch):
    client.pair(_share(shop)["code"])
    later = access._now() + access.timedelta(hours=2)
    monkeypatch.setattr(access, "_now", lambda: later)
    with pa._changing(shop.root) as state:
        for agent in state["agents"].values():
            agent["shares"][0]["until"] = time.time() - 1
    answer = _use(wait=4)
    assert answer["ok"] is False and answer["code"] == "share-over" and shop.calls == []
    assert pa.agents(root=shop.root)[0]["shares"][0]["live"] is False


def test_sharing_with_an_agent_that_is_already_paired_adds_to_its_keys(shop):
    client.pair(_share(shop)["code"], name="Claude Code")
    did = pa.agents(root=shop.root)[0]["did"]
    with pa._changing(shop.root) as state:  # as if it had been paired with this key
        state["agents"][did]["keys"] = ["OTHER_KEY"]
    assert client.pair(_share(shop, "7d")["code"], name="Another name")["state"] == "connected"
    [row] = pa.agents(root=shop.root)
    assert row["keys"] == ["OTHER_KEY"] and row["name"] == "Claude Code"
    assert [held["key"] for held in row["shares"]] == ["API_KEY"], "the same key again takes the last one's place"
    assert _use()["ok"]


def test_a_share_written_into_the_file_is_not_the_owners_yes(shop):
    """passbook-agents.json can be written by any program running as the owner. What it says an agent was given lets
    the agent ask; only the owner's own answer lets it through."""
    client.pair(_share(shop)["code"])
    for held in access.sessions(root=shop.root):
        access.close_session(held["id"], root=shop.root)
    cards = []
    owner = _answer_cards(shop, False, cards, 5)
    assert _use()["ok"] is False
    owner.join(8)
    assert len(cards) == 1 and shop.calls == []


def test_a_restart_forgets_a_message_nobody_has_used(shop):
    made = _share(shop)
    assert broker._active_calls() == 1, "an update of the service waits for it"
    assert made["inviteId"] not in pa.state_path(shop.root).read_text() if pa.state_path(shop.root).exists() else True
    pa._SHARES.clear()
    with pytest.raises(pa.AgentError):
        client.pair(made["code"], wait=1)
    assert _status(made)["status"] == "ended" and pa.agents(root=shop.root) == []


def test_a_share_taken_back_connects_nobody(shop):
    made = _share(shop)
    assert broker._handle({"op": "agent_share_cancel", "inviteId": made["inviteId"]}, shop.root)["status"] == "cancelled"
    with pytest.raises(pa.AgentError):
        client.pair(made["code"], wait=1)
    assert pa.agents(root=shop.root) == [] and access.sessions(root=shop.root) == []


def test_ending_access_takes_the_standing_yes_away(shop):
    client.pair(_share(shop, "forever")["code"])
    [row] = pa.agents(root=shop.root)
    pa.end(row["did"], root=shop.root)
    assert access.sessions(root=shop.root) == [] and _use(wait=2)["state"] == "ended"


def test_an_agent_that_only_had_shares_leaves_the_list_a_day_later(shop):
    client.pair(_share(shop)["code"])
    pa._forget_run_out(shop.root)
    assert len(pa.agents(root=shop.root)) == 1
    with pa._changing(shop.root) as state:
        for agent in state["agents"].values():
            agent["shares"][0]["until"] = time.time() - 2 * 86400
    pa._forget_run_out(shop.root)
    assert pa.agents(root=shop.root) == []


def test_what_cannot_be_shared_is_said_before_the_owner_proves_anything(shop):
    assert _share(shop, key="NO_SUCH_KEY")["code"] == "missing-key"
    assert _share(shop, "a while")["code"] == "bad-duration"
    policy = access.read_policy(shop.root)
    policy.setdefault("keys", {})["API_KEY"] = {"agents": {"include": ["cursor"]}}
    access.write_policy(policy, shop.root)
    refused = _share(shop)
    assert refused["code"] == "refused" and "cursor" in refused["error"] and pa._SHARES == {}


@pytest.mark.skipif(sys.platform != "darwin", reason="the window's signature is checked on macOS")
def test_a_program_cannot_share_a_key_from_a_shell(shop, monkeypatch):
    monkeypatch.setenv("PASSBOOK_OWNER_CHECK", "on")
    refused = _share(shop)
    assert refused["ok"] is False and refused["code"] == broker.OWNER_REQUIRED and "message" not in refused
    assert _share(shop, password="not the password")["code"] == broker.OWNER_REQUIRED
    assert pa._SHARES == {}


def test_the_key_comes_from_the_workspace_it_was_shared_from(shop):
    seen = []
    agent = {"did": "did:key:z" + "3" * 44, "name": "A", "keys": [],
             "shares": [{"key": "API_KEY", "workspace": "client-work", "once": False, "until": 0}]}
    pa._use_answer(agent, {"rid": "W" * 22, "url": f"https://{HOST}/account",
                           "headers": {"Authorization": "Bearer {{API_KEY}}"}}, shop.root,
                   use=lambda op, wait, **k: seen.append(op) or {"ok": True})
    assert seen[0]["workspace"] == "client-work"


def test_nobody_on_this_computer_can_be_a_paired_agent():
    """`PASSBOOK_AGENT="paired Claude Code id-…" passbook run …` could spend what its owner allowed that agent."""
    name = access.paired_agent("Claude Code", "did:key:z" + "1" * 44)
    for claim in (name, "paired Claude Code", "paired " + "C" * 80):
        for op in ("request", "spawn", "proxy", "ping"):
            said = broker._with_true_agent({"op": op, "agent": claim, "app": "x"}, {"pid": os.getpid()})["agent"]
            assert said.endswith(access.UNVOUCHED) and said != access.agent_name(claim)
            assert "(paired agent)" not in access.agent_label(said)


def test_a_paired_agents_name_says_which_agent_it_is():
    one, two = (access.paired_agent("Claude Code", "did:key:z" + n * 44) for n in "12")
    assert one != two and access.agent_label(one) == access.agent_label(two) == "Claude Code (paired agent)"
    # Naming itself after another agent, id and all, does not make it that agent.
    assert access.paired_agent(one, "did:key:z" + "2" * 44) not in (one, two)
    assert access.paired_agent("", "d").startswith("paired agent id-")
    # A rule its owner wrote before names carried an id goes on holding.
    policy = {"apps": {"paired Claude Code": {"default": {"mode": "never"}}},
              "keys": {"K": {"agents": {"exclude": ["paired Claude Code"]}}}}
    assert access.mode_for(one, "K", policy)["mode"] == "never"
    assert access.audience_allows(one, "K", policy)["allowed"] is False
