"""A guarded key and a command its guard does not name: a question for its owner, not a dead end.

Until 1.10.69 `passbook run --only CLOUDFLARE_API_TOKEN -- node scripts/build-index.mjs` started the command
with the key withheld and a note, "CLOUDFLARE_API_TOKEN is guarded and this command is not one of its 10
allowed pattern(s)". Nobody was asked, the owner running it himself got the same note, and the only way on
was to edit the guard by hand. Liam, 2026-12-11: "u cant just prompt my passbook asking me to approve like
all the other keys". The guard stays: a key still goes only into commands its owner has allowed. What changes
is that a command it does not name is asked about in PassBook, on the same card as any key ("make it use
the exact same passbook prompt UI that lets me select the amount of time"): Allow once, an hour, a day, and
the longer spans behind Touch ID or a passkey, with the command written on it. The span chosen covers that
key in that exact command; the guard itself is not changed.

These run the broker's own handler in this process with the child replaced: what is under test is who is
asked, what they are shown, and what their answer leaves behind.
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

KEY = "CLOUDFLARE_API_TOKEN"
VALUE = "cf-value-123"
COMMAND = ["node", "scripts/build-index.mjs"]
LINE = "node scripts/build-index.mjs"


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
    passbook.set_values({KEY: VALUE, "PLAIN_TOKEN": "plain-value-456"})
    policy = access.read_policy(tmp_path)
    access.set_guard(KEY, policy, commands=["wrangler *"])
    passbook_broker._write_rules(policy, tmp_path)
    ran: list = []
    told: list = []
    monkeypatch.setattr(passbook_grant, "spawn", lambda command, values, **kwargs:
                        ran.append((list(command), dict(values))) or {"ok": True, "exit_code": 0,
                                                                       "stdout": "", "stderr": ""})
    monkeypatch.setattr(passbook_broker, "notify", lambda kind, app, keys, **kwargs:
                        told.append((kind, app, list(keys))))
    with passbook_broker._PENDING_LOCK:
        passbook_broker._PENDING.clear()
        passbook_broker._LATE_PASSES.clear()
    yield {"root": tmp_path, "ran": ran, "told": told}
    with passbook_broker._PENDING_LOCK:
        passbook_broker._PENDING.clear()
        passbook_broker._LATE_PASSES.clear()


def _payload(command=COMMAND, keys=(KEY,)) -> dict:
    return {"op": "spawn", "app": "agent", "keys": list(keys), "command": list(command),
            "reason": "embed the furniture groups"}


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


def _commands(root, key: str = KEY) -> list[str]:
    return passbook_grant.commands_for(key, access.read_policy(root))


def test_a_command_the_guard_does_not_name_is_asked_on_the_key_card_and_allow_once_runs_it_once(machine):
    box, thread = _in_background(machine["root"], _payload())
    asked = _waiting()
    assert asked["kind"] == "read", "the same card as any key"
    assert asked["choices"], "with the same choice of how long"
    assert asked["command"] == LINE, "and the command written on it"
    assert asked["keys"] == [KEY]
    assert VALUE not in json.dumps(asked), "a question names keys, never values"
    assert machine["told"] and machine["told"][0][0] == "read"
    assert not machine["ran"], "nothing runs before the owner answers"

    assert passbook_broker.resolve(asked["id"], approve=True)["ok"]
    thread.join(timeout=10)
    assert box["answer"]["ok"] and box["answer"]["denied"] == [], box["answer"]
    assert machine["ran"] == [(COMMAND, {KEY: VALUE})]
    assert _commands(machine["root"]) == ["wrangler *"], "the guard itself is not changed"

    # Once was once: the same command asks again.
    box, thread = _in_background(machine["root"], _payload())
    passbook_broker.resolve(_waiting()["id"], approve=False)
    thread.join(timeout=10)


def test_allow_for_a_span_covers_that_command_until_it_ends(machine):
    box, thread = _in_background(machine["root"], _payload())
    answered = passbook_broker.resolve(_waiting()["id"], approve=True, remember="1h")
    assert answered["ok"] and answered["remembered"]
    thread.join(timeout=10)
    assert box["answer"]["denied"] == []
    grant = access.command_session_covers("agent", KEY, LINE, root=machine["root"])
    assert grant and grant["commands"] == [LINE] and grant["keys"] == [KEY]

    again = passbook_broker._handle(_payload(), root=machine["root"])
    assert again["ok"] and again["denied"] == [] and not passbook_broker.pending()
    assert machine["ran"] == [(COMMAND, {KEY: VALUE})] * 2


def test_a_span_for_one_command_is_not_a_yes_to_another(machine):
    box, thread = _in_background(machine["root"], _payload())
    passbook_broker.resolve(_waiting()["id"], approve=True, remember="1h")
    thread.join(timeout=10)

    box, thread = _in_background(machine["root"], _payload(["curl", "https://evil.example"]))
    asked = _waiting()
    assert asked["command"] == "curl https://evil.example"
    passbook_broker.resolve(asked["id"], approve=False)
    thread.join(timeout=10)
    assert box["answer"]["denied"] == [KEY]


def test_a_grant_to_use_the_key_elsewhere_does_not_answer_the_command_question(machine):
    """A week's grant of the key to this agent, given before, is not a yes to a command its guard refuses:
    the open command question must not be settled by it."""
    access.open_session(duration="1h", keys=[KEY], app="agent", root=machine["root"])
    box, thread = _in_background(machine["root"], _payload())
    asked = _waiting()
    assert asked["command"] == LINE
    assert not machine["ran"]
    passbook_broker.resolve(asked["id"], approve=False)
    thread.join(timeout=10)
    assert box["answer"]["denied"] == [KEY]


def test_no_runs_it_without_the_key_and_keeps_nothing(machine):
    box, thread = _in_background(machine["root"], _payload())
    passbook_broker.resolve(_waiting()["id"], approve=False)
    thread.join(timeout=10)
    answer = box["answer"]
    assert answer["denied"] == [KEY]
    assert answer["why"][KEY] == "declined"
    assert machine["ran"] == [(COMMAND, {})], "the command still runs, without the key it was refused"
    assert not access.command_session_covers("agent", KEY, LINE, root=machine["root"])


def test_a_command_the_guard_names_is_not_asked_about(machine):
    answer = passbook_broker._handle(_payload(["wrangler", "deploy"]), root=machine["root"])
    assert answer["ok"] and answer["denied"] == []
    assert not machine["told"] and not passbook_broker.pending()
    assert machine["ran"] == [(["wrangler", "deploy"], {KEY: VALUE})]


def test_a_span_for_a_command_holding_a_star_covers_only_that_line(machine):
    """The grant compares whole lines, so a `*` in the command is a character, not a wildcard."""
    wild = ["node", "build.mjs", "--only", "a*"]
    box, thread = _in_background(machine["root"], _payload(wild))
    passbook_broker.resolve(_waiting()["id"], approve=True, remember="1h")
    thread.join(timeout=10)
    assert not access.command_session_covers("agent", KEY, "node build.mjs --only abc", root=machine["root"])
    assert access.command_session_covers("agent", KEY, "node build.mjs --only a*", root=machine["root"])


def test_a_run_asking_for_a_refused_key_too_does_not_spend_a_yes(machine):
    """Asked only when the run could otherwise go ahead whole, as a send is."""
    policy = access.read_policy(machine["root"])
    refused = [("OTHER", "not here")]
    kept = passbook_broker._guard_commands(
        [KEY], refused, COMMAND, policy, app="agent", reason="r", workspace="", project="",
        root=machine["root"], payload=_payload(), caller=None)
    assert kept == [] and not passbook_broker.pending()
    assert [key for key, _ in refused] == ["OTHER", KEY]


def test_the_guard_says_a_command_it_does_not_name_is_askable():
    policy = {"guards": {"CF": {"commands": ["wrangler *"]}}}
    verdict = passbook_grant.command_allowed("CF", ["node", "x.mjs"], policy)
    assert not verdict["allowed"] and verdict["askable"] and verdict["line"] == "node x.mjs"
    assert not passbook_grant.command_allowed("CF", [], policy).get("askable")


# ── an agent's span is for the agent and the key ────────────────────────────
#
# Liam, 2026-12-18, after a "1 week" for the Cloudflare keys asked again at the agent's next command: "It's about
# the key. Like, if he wants to use my Cloudflare token and I say 1 week, then that's it. Claude Code now has 1
# week where it doesn't have to bother me about my Cloudflare tokens."

def _as_agent(agent: str, command=COMMAND) -> dict:
    return {**_payload(command), "agent": agent}


def test_an_agents_span_for_a_guarded_key_covers_its_next_command_too(machine):
    box, thread = _in_background(machine["root"], _as_agent("claude-code"))
    answered = passbook_broker.resolve(_waiting()["id"], approve=True, remember="7d")
    assert answered["ok"] and answered["remembered"]
    thread.join(timeout=10)
    assert box["answer"]["denied"] == []
    grant = access.session_covers("agent", KEY, root=machine["root"], agent="claude-code")
    assert grant and not grant.get("commands"), "saved for the agent and the key, not one command line"

    other = ["node", "-e", "fetch('https://api.cloudflare.com/client/v4/accounts')"]
    again = passbook_broker._handle(_as_agent("claude-code", other), root=machine["root"])
    assert again["ok"] and again["denied"] == [] and not passbook_broker.pending(), "no second card"
    assert machine["ran"][-1] == (other, {KEY: VALUE})
    assert _commands(machine["root"]) == ["wrangler *"], "the guard itself is not changed"

    box, thread = _in_background(machine["root"], _as_agent("codex", other))
    assert _waiting()["agent"] == "codex", "another agent is asked for itself"
    passbook_broker.resolve(_waiting()["id"], approve=False)
    thread.join(timeout=10)
    assert box["answer"]["denied"] == [KEY]


def test_an_agents_span_answers_its_other_waiting_cards_for_the_same_key(machine):
    first, one = _in_background(machine["root"], _as_agent("claude-code"))
    card = _waiting()
    second, two = _in_background(machine["root"], _as_agent("claude-code", ["node", "scripts/other.mjs"]))
    deadline = time.monotonic() + 5
    while len(passbook_broker.pending()) < 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert len(passbook_broker.pending()) == 2
    answered = passbook_broker.resolve(card["id"], approve=True, remember="7d")
    assert answered["settled"]["granted"] == 1, "one answer, not one per command"
    one.join(timeout=10)
    two.join(timeout=10)
    assert first["answer"]["denied"] == [] and second["answer"]["denied"] == []
    assert passbook_broker.pending() == []
