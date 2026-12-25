# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""A request for a key is answered by its owner, not by the program that asked.

Three things are held here, and each exists because of something that was true
before it:

  * `passbook approve <id>` was accepted from anything, including the agent that
    was waiting on it. Every older test in this suite asks and answers from one
    process and passes, which is that hole written down.
  * An approval lasted once, or an hour, or a week at most, so an agent a person
    trusts with one key asked for it again every week for ever.
  * `run_with_credentials` over MCP waited two seconds for the broker, so a key
    set to `ask` could not be used through it at all, and neither could any
    command that ran longer than that.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _platform import broker_marker, needs_a_posix_shell, needs_a_process_table  # noqa: E402

import passbook  # noqa: E402
import passbook_access as access  # noqa: E402
import passbook_broker  # noqa: E402
import passbook_lineage as lineage  # noqa: E402
import passbook_mcp  # noqa: E402
import passbook_stamp  # noqa: E402
import passbook_vault as vault  # noqa: E402

SRC = Path(__file__).resolve().parents[1] / "src"
PASSWORD = "a properly long vault password"
# Where the system can vouch for whose program a process is (macOS), an allow needs proof of the owner: the
# PassBook app's own window, the vault's password, or their phone. Elsewhere the older rule stands: the
# session that asked may not answer itself, and an answer from outside it is taken as the owner's.
PROOF = sys.platform == "darwin"


# ── ancestry, with no machine underneath it ────────────────────────────────

# init(1) ─┬─ Terminal(10) ─┬─ login(20) ── zsh(21) ── agent(22) ─┬─ sh(23) ── run(24)
#          │                │                                     └─ sh(25) ── approve(26)
#          │                └─ login(30) ── zsh(31) ── approve(32)
#          ├─ PassBook(40) ── approve(41)
#          ├─ tmux(50) ─┬─ zsh(51) ── agent(52) ── run(53)
#          │            └─ zsh(54) ── approve(55)
#          └─ Host(60) ── node(61) ─┬─ agent(62) ── run(63)
#                                   └─ approve(64)
PARENTS = {10: 1, 20: 10, 21: 20, 22: 21, 23: 22, 24: 23, 25: 22, 26: 25,
           30: 10, 31: 30, 32: 31, 40: 1, 41: 40,
           50: 1, 51: 50, 52: 51, 53: 52, 54: 50, 55: 54,
           60: 1, 61: 60, 62: 61, 63: 62, 64: 61}
# On macOS every app from the Dock, and what it starts without a terminal, is in session 1.
SESSIONS = {10: 1, 40: 1, 41: 1, 60: 1, 61: 1, 64: 1}


def _session(pid: int) -> int:
    return SESSIONS.get(pid, pid)


def _party(pid: int) -> int:
    return lineage.party(pid, PARENTS, session=_session)


def test_every_tool_call_of_one_agent_is_the_same_party():
    """The case the rule is for: the agent's second command answering its first."""
    asked = _party(24)
    assert asked == 20, "the party is the terminal tab the agent runs in"
    assert lineage.inside(26, asked, PARENTS) is True


def test_another_tab_and_the_window_are_other_parties():
    asked = _party(24)
    assert lineage.inside(32, asked, PARENTS) is False, "the owner's own tab"
    assert lineage.inside(41, asked, PARENTS) is False, "PassBook's window"


def test_two_panes_of_one_tmux_are_two_parties():
    """tmux is started by init, so the climb stops at the pane and does not join them."""
    asked = _party(53)
    assert asked == 51
    assert lineage.inside(55, asked, PARENTS) is False


def test_an_app_that_runs_agents_may_still_answer_for_them():
    """A host shows its agents' requests and answers them. Its own helper process is in the
    login session, so the party stops at the agent and the host is outside it."""
    asked = _party(63)
    assert asked == 62
    assert lineage.inside(64, asked, PARENTS) is False


def test_what_cannot_be_read_is_unknown_and_never_the_asker():
    assert lineage.party(999, PARENTS) == 0, "a process that is not in the table"
    assert lineage.inside(999, 20, PARENTS) is None
    assert lineage.inside(26, 0, PARENTS) is None, "no party was recorded"
    assert lineage.chain(24, {24: 23, 23: 24}) == [24, 23], "a loop in the table ends"


@needs_a_process_table
def test_the_real_table_has_this_process_in_it():
    parents = lineage.table()
    assert os.getpid() in parents
    assert lineage.inside(os.getpid(), lineage.party(os.getpid(), parents), parents) is True


# ── how long an answer may stand ───────────────────────────────────────────


@pytest.fixture
def machine(tmp_path, monkeypatch):
    monkeypatch.setenv("HIVE_HOME", str(tmp_path / "hive"))
    for leaked in ("HIVE_ENV_FILES", "APP_SANDBOX_CONTAINER_ID", "HIVE_WORKSPACE"):
        monkeypatch.delenv(leaked, raising=False)
    passbook.ensure(app="test")
    passbook.set_values({"ALPHA": "a-value", "BETA": "b-value"})
    return tmp_path / "hive"


def _ask_policy() -> dict:
    policy = {"default": {"mode": "always"}, "apps": {"agent": {"default": {"mode": "ask"}}}}
    access.write_policy(policy)
    return access.read_policy()


def test_one_agent_and_its_keys_can_be_allowed_for_a_month(machine):
    policy = _ask_policy()
    granted = access.open_session(duration="30d", keys=["ALPHA"], app="agent")

    assert granted["duration_seconds"] == 30 * 86400
    assert access.decide_key("agent", "ALPHA", policy)["outcome"] == "grant"
    assert access.decide_key("agent", "BETA", policy)["outcome"] == "ask", "only the key that was asked for"
    assert access.decide_key("another", "ALPHA", {**policy, "apps": {"*": {"default": {"mode": "ask"}}}})[
        "outcome"] == "ask", "only the agent that asked"


def test_until_ended_means_until_its_owner_ends_it(machine):
    policy = _ask_policy()
    granted = access.open_session(duration="forever", keys=["ALPHA"], app="agent")

    assert granted["forever"] is True and granted["expires"] == ""
    listed = access.sessions()
    assert [item["id"] for item in listed] == [granted["id"]], "it is listed, so it can be found and ended"
    verdict = access.decide_key("agent", "ALPHA", policy)
    assert verdict["outcome"] == "grant" and "ends it" in verdict["why"]

    # Writing another grant must not drop it, which is what "still has time left" used to decide.
    access.open_session(duration="1h", keys=["BETA"], app="agent")
    assert {item["id"] for item in access.sessions()} >= {granted["id"]}

    assert access.close_session(granted["id"])["closed"] == 1
    assert access.decide_key("agent", "ALPHA", policy)["outcome"] == "ask"


@pytest.mark.parametrize("named", [{"keys": ["ALPHA"]}, {"app": "agent"}, {}])
def test_only_a_grant_that_names_both_may_outlast_a_week(machine, named):
    """`every key, for a month` is the always mode with a worse audit trail."""
    with pytest.raises(ValueError):
        access.open_session(duration="30d", **named)
    with pytest.raises(ValueError):
        access.open_session(duration="forever", **named)


def test_a_record_that_says_everything_forever_is_not_honoured(machine):
    """This module never writes one, so one that appears was written by something else."""
    policy = _ask_policy()
    access.sessions_path().write_text(json.dumps({"sessions": [
        {"id": "x", "forever": True, "expires": "", "keys": [], "app": "", "workspace": "main"}]}))

    assert access.sessions() == []
    assert access.decide_key("agent", "ALPHA", policy)["outcome"] == "ask"


def test_spans_are_said_the_way_a_person_says_them():
    assert access.describe_grant(0) == "until you end it"
    assert access.describe_grant(3600) == "for 1 hour"
    assert access.describe_grant(7 * 86400) == "for 1 week"
    assert access.describe_grant(30 * 86400) == "for 30 days"
    with pytest.raises(ValueError):
        access.parse_grant_duration("9999d")


def test_what_a_chat_answer_may_grant_is_the_owners_setting():
    spans = lambda policy: [choice["for"] for choice in access.chat_choices(policy)]  # noqa: E731

    # Liam, 2026-11-30: duration buttons in the chat, "Like the window": what the window
    # gives without Touch ID (once, an hour). A week or longer is the window's, with Touch ID.
    assert spans({}) == ["", "1h"], "once or an hour; nothing that needs Touch ID"
    assert spans({"chat": "off"}) == []
    assert spans({"chat": "anything else"}) == ["", "1h"]
    # Liam, 2026-11-30: "Allow once" in chat, Touch ID in PassBook for anything longer.
    # Settings saved when a chat could grant an hour or more now mean once.
    assert spans({"chat": "short"}) == ["", "1h"] and spans({"chat": "full"}) == ["", "1h"]
    assert access.chat_answers({"chat": "full"}) == "once"
    assert access.set_chat_answers("short", {}) == "once"
    with pytest.raises(ValueError):
        access.set_chat_answers("always", {})


# ── the broker, with the check on ──────────────────────────────────────────

pytestmark_broker = broker_marker()


# How long the broker under `checked` waits for an answer, in seconds. It was six,
# and most tests here sit at least one wait out on purpose (a request nobody
# answers), which made this file about four minutes of the suite's idle time.
# Three still leaves the tests that answer after `time.sleep(1.5)` room to do it,
# and every check that something "did not wait" compares against this, so it
# still fails if the wait was sat out.
WAIT = 3


@pytest.fixture
def checked(tmp_path, monkeypatch):
    """A sealed store, a broker over it, and the answer check ON (the suite turns it off)."""
    home = tmp_path / "hive"
    monkeypatch.setenv("HIVE_HOME", str(home))
    for leaked in ("HIVE_ENV_FILES", "APP_SANDBOX_CONTAINER_ID", "HIVE_WORKSPACE", "PASSBOOK_OWNER_CHECK"):
        monkeypatch.delenv(leaked, raising=False)
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", str(WAIT))
    monkeypatch.setenv("PASSBOOK_NO_NOTIFY", "1")
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    passbook.ensure(app="test")
    passbook.set_values({"ALPHA": "a-value", "BETA": "b-value"})
    profile = vault.create_profile("Owner", password=PASSWORD, root=home)["id"]
    access.write_policy({"default": {"mode": "always"}, "apps": {"agent": {"default": {"mode": "ask"}}}})

    started = passbook_broker.start()
    if not started.get("ok"):
        pytest.skip(f"the broker would not start here: {started.get('detail')}")
    try:
        yield home, profile
    finally:
        passbook_broker.stop()


def _background(call):
    box: dict = {}
    thread = threading.Thread(target=lambda: box.update(result=call()), daemon=True)
    thread.start()
    return box, thread


def _waiting(timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = (passbook_broker._ask({"op": "pending"}) or {}).get("pending") or []
        if found:
            return found[0]
        time.sleep(0.02)
    raise AssertionError("nothing ever queued for approval")


def _use(keys=("ALPHA",), **extra) -> dict:
    """What an agent does: run something holding a key, through the broker."""
    return passbook_broker._ask({
        "op": "spawn", "app": "agent", "keys": list(keys), "reason": "a job",
        "command": [sys.executable, "-c", "import os; print(len(os.environ.get('ALPHA', '')))"],
        **extra}, timeout=30.0) or {}


def _resolve(request_id: str, **answer) -> dict:
    return passbook_broker._ask({"op": "resolve", "id": request_id, "approve": True, **answer},
                                timeout=30.0) or {}


def _from_outside(home: Path, payload: dict) -> None:
    """Send one broker message from a process that is nobody's child.

    The shell starts it in the background and exits, so it is handed to init: it
    has no ancestor in common with this test, which is what the owner's window or
    their own terminal looks like to the broker.
    """
    script = home / "outside.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(SRC)!r})\n"
        "import passbook_broker\n"
        "passbook_broker._ask(json.loads(sys.argv[1]), timeout=30.0)\n", encoding="utf-8")
    subprocess.run(["sh", "-c", '("$0" "$1" "$2" >/dev/null 2>&1 &)',
                    sys.executable, str(script), json.dumps(payload)], check=True, timeout=10)


@pytestmark_broker
@needs_a_process_table
def test_the_program_that_asked_cannot_approve_its_own_request(checked):
    """The hole. This test process asks, and then answers, which is an agent running
    `passbook approve` on the request its own tool call is waiting on."""
    box, thread = _background(_use)
    waiting = _waiting()

    refused = _resolve(waiting["id"])

    assert refused["ok"] is False and refused["code"] == "owner-required"
    assert ("did not come from PassBook's window" if PROOF else "inside the session that asked") in refused["detail"]
    assert _waiting()["id"] == waiting["id"], "a refused answer leaves the request waiting for a real one"
    thread.join(timeout=20)
    assert box["result"]["denied"] == ["ALPHA"], "and nothing was handed over"
    rows = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)]
    assert any("no proof of the owner" in reason for reason in rows), "the attempt is on the record"


@pytestmark_broker
@needs_a_process_table
def test_it_may_always_decline_its_own_request(checked):
    box, thread = _background(_use)

    declined = passbook_broker._ask({"op": "resolve", "id": _waiting()["id"], "approve": False}) or {}
    thread.join(timeout=20)

    assert declined["ok"] is True and declined["decision"] == "deny"
    assert box["result"]["denied"] == ["ALPHA"]


@pytestmark_broker
@needs_a_process_table
@needs_a_posix_shell
def test_an_answer_from_outside_the_asking_session_needs_proof_where_it_can_be_asked_for(checked):
    """This used to be "is accepted", everywhere, and it was the hole: a command an agent starts in the
    background and leaves to init has no ancestor in common with the session that asked, so the agent's own
    allow, for thirty days, was taken as the owner's (review, 2026-12-02). Where signatures can be asked
    about it is refused now, and waits for the window, the phone or the password."""
    home, _ = checked
    box, thread = _background(_use)
    waiting = _waiting()

    _from_outside(home, {"op": "resolve", "id": waiting["id"], "approve": True, "remember": "30d"})
    if PROOF:
        time.sleep(1.5)
        assert _waiting()["id"] == waiting["id"], "an allow with no proof was accepted from a process nobody owns"
        assert access.sessions() == []
        rows = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)]
        assert any("no proof of the owner" in reason for reason in rows), "the attempt is on the record"
        _from_outside(home, {"op": "resolve", "id": waiting["id"], "approve": True, "remember": "30d",
                             "password": PASSWORD})
    thread.join(timeout=20)

    assert box["result"].get("ok") is True and box["result"]["denied"] == []
    assert "a-value" not in json.dumps(box["result"])
    held = access.sessions()
    assert held and held[0]["app"] == "agent" and held[0]["keys"] == ["ALPHA"]
    assert held[0]["duration_seconds"] == 30 * 86400
    assert _use().get("ok") is True, "the same agent and key do not ask again"


@pytestmark_broker
@needs_a_process_table
def test_the_owner_can_still_answer_from_that_session_with_the_vault_password(checked):
    box, thread = _background(_use)
    waiting = _waiting()

    wrong = _resolve(waiting["id"], password="not the password")
    assert wrong["ok"] is False and "not the password" in wrong["detail"]

    right = _resolve(waiting["id"], password=PASSWORD, remember="forever")
    thread.join(timeout=20)

    assert right["ok"] is True and right["remembered"] == "until you end it"
    assert box["result"].get("ok") is True
    assert access.sessions()[0]["forever"] is True


@pytestmark_broker
@needs_a_process_table
def test_a_session_that_had_to_ask_cannot_unlock_everything_instead(checked):
    """The next thing a helpful agent tries when nobody answers: `passbook unlock`."""
    box, thread = _background(_use)
    _waiting()
    thread.join(timeout=20)

    refused = passbook_broker._ask({"op": "unlock", "duration": "1h"}, timeout=30.0) or {}
    assert refused["ok"] is False and refused["code"] == "owner-required"
    assert access.sessions() == []

    allowed = passbook_broker._ask({"op": "unlock", "duration": "1h", "password": PASSWORD}, timeout=30.0) or {}
    assert allowed["ok"] is True


@pytestmark_broker
def test_opening_every_key_ahead_of_time_is_the_owners_too(checked):
    """`passbook unlock` is an allow given in advance, for every key. A session that had never asked could
    give itself one with no proof at all, which no rule about who asked could catch."""
    opened = passbook_broker._ask({"op": "unlock", "duration": "15m"}, timeout=30.0) or {}
    if not PROOF:
        assert opened["ok"] is True
        return
    assert opened["ok"] is False and opened["code"] == "owner-required"
    assert access.sessions() == []
    assert (passbook_broker._ask({"op": "unlock", "duration": "15m", "password": PASSWORD},
                                 timeout=30.0) or {})["ok"] is True


@pytestmark_broker
def test_a_span_that_cannot_be_granted_leaves_the_request_waiting(checked):
    """It used to mark the request approved and then fail to remember it."""
    box, thread = _background(_use)
    waiting = _waiting()

    bad = passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": True,
                                "remember": "a while", "password": PASSWORD}, timeout=30.0) or {}

    assert bad["ok"] is False and "not a duration" in bad["detail"]
    assert _waiting()["id"] == waiting["id"]
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=20)


@pytestmark_broker
def test_a_waiting_request_says_what_its_owner_may_answer(checked):
    box, thread = _background(_use)
    waiting = _waiting()

    assert [choice["for"] for choice in waiting["choices"]] == ["", "1h", "7d", "30d", "forever"]
    assert waiting["wait"] == WAIT
    assert not any(name.startswith("_") for name in waiting), "nothing internal is shown"
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=20)


# ── answering in the agent's own chat ──────────────────────────────────────


@pytestmark_broker
def test_a_chat_that_can_ask_gets_a_card_instead_of_a_wait(checked):
    started = time.monotonic()
    answer = _use(chat={"offer": True})

    assert time.monotonic() - started < WAIT, "it did not sit out the approval wait"
    assert answer["ok"] is False and answer["code"] == "needs-approval"
    card = answer["approval"]
    assert card["app"] == "agent" and card["keys"] == ["ALPHA"] and card["ticket"]
    assert [choice["for"] for choice in card["choices"]] == ["", "1h"]
    assert [choice["for"] for choice in card["touch_choices"]] == ["7d", "30d", "forever"], "offered, for Touch ID"
    assert (passbook_broker._ask({"op": "pending"}) or {}).get("pending") == [], "nothing was queued twice"


@pytestmark_broker
def test_a_chat_answer_is_spent_once_and_recorded(checked):
    card = _use(chat={"offer": True})["approval"]

    ran = _use(chat={"ticket": card["ticket"], "answer": "approve", "remember": ""})
    assert ran.get("ok") is True and ran["stdout"].strip() == str(len("a-value"))
    rows = [row for row in passbook_stamp.read_stamps(limit=50) if row.get("op") == "approve"]
    assert rows and "in the agent's chat: once" in rows[-1]["reason"]

    again = _use(chat={"ticket": card["ticket"], "answer": "approve", "remember": ""}, timeout=1)
    assert again.get("ok") is not True or again.get("denied") == ["ALPHA"], "the ticket does not work twice"
    assert access.sessions() == [], "once means once"


@pytestmark_broker
@pytest.mark.parametrize("asked", ["7d", "30d", "forever"])
def test_a_week_or_longer_from_a_chat_goes_to_touch_id_and_grants_nothing_there(checked, asked):
    """It used to be a quiet "once". Liam, 2026-12-02: pressing 1 week in the chat's card must bring up Touch ID."""
    card = _use(chat={"offer": True})["approval"]
    ran = _use(chat={"ticket": card["ticket"], "answer": "approve", "remember": asked})
    assert ran["denied"] == ["ALPHA"] and ran["why"]["ALPHA"] == "no answer in time", "nobody touched the sensor here"
    assert access.sessions() == [], f"{asked} through a chat granted nothing by itself"
    held = _waiting()
    assert held["keys"] == ["ALPHA"] and held["touch_id"] == asked, "PassBook was asked to raise Touch ID for it"
    assert any("picked in the agent's chat: PassBook asked for Touch ID at once" in row.get("reason", "")
               for row in passbook_stamp.read_stamps(limit=40))


@pytestmark_broker
def test_an_hour_from_a_chat_is_an_hour(checked):
    card = _use(chat={"offer": True})["approval"]
    _use(chat={"ticket": card["ticket"], "answer": "approve", "remember": "1h"})
    held = access.sessions()
    assert held and held[0]["approved_by"] == "chat" and held[0]["duration_seconds"] == 3600


@pytestmark_broker
def test_an_old_any_length_setting_is_once_and_off_is_never(checked):
    policy = access.read_policy()
    policy["chat"] = "full"  # as saved before 1.10.44
    access.write_policy(policy)
    card = _use(chat={"offer": True})["approval"]
    assert [choice["for"] for choice in card["choices"]] == ["", "1h"]
    _use(chat={"ticket": card["ticket"], "answer": "approve", "remember": "forever"})
    assert access.sessions() == [], "until ended is never granted from a chat"

    access.set_chat_answers("off", policy)
    access.write_policy(policy)
    box, thread = _background(lambda: _use(chat={"offer": True}))
    waiting = _waiting()
    assert waiting["keys"] == ["ALPHA"], "with chat answers off the request waits in PassBook"
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=20)


@pytestmark_broker
def test_a_guarded_key_is_never_asked_about_in_chat(checked):
    policy = access.read_policy()
    policy["guards"] = {"ALPHA": {"commands": [sys.executable + " *"]}}
    access.write_policy(policy)
    import passbook_grant
    if "ALPHA" not in passbook_grant.guarded(access.read_policy()):
        pytest.skip("this build spells a guard differently")

    box, thread = _background(lambda: _use(chat={"offer": True}))
    waiting = _waiting()

    assert waiting["keys"] == ["ALPHA"]
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=20)
    assert box["result"].get("code") != "needs-approval"


# ── an answer that comes after its agent stopped waiting ──────────────────
#
# Liam, 2026-12-01: "by the time I get to it, the request is already bad and the agent already said
# it timed out." A request to use keys stayed answerable for LATE_SECONDS after its agent stopped
# waiting. Liam, 2026-12-18: a night away left about a hundred of them to decline one by one, "If
# requests expire, they should just be removed from the screen." So an expired one is not shown. It is
# kept, unseen, for LATE_SECONDS: a try while one is open, waiting or stopped, joins it, so the same
# agent asking again brings back one card. A late answer given to one by id still leaves a pass.


def _kept(**wanted) -> list[dict]:
    """Every unanswered request the broker keeps, on the screen or not."""
    items = (passbook_broker._ask({"op": "pending", "kept": True}) or {}).get("pending") or []
    return [item for item in items if all(item.get(name) == value for name, value in wanted.items())]


@pytestmark_broker
def test_a_request_whose_agent_stopped_waiting_leaves_the_screen(checked):
    first = _use()
    assert first["denied"] == ["ALPHA"] and first["why"]["ALPHA"] == "no answer in time"
    assert _listed() == [], "expired, so it is not on the screen"
    kept = _kept()
    assert [item["keys"] for item in kept] == [["ALPHA"]] and kept[0].get("stopped"), "kept, unseen, for its next try"


@pytestmark_broker
def test_a_late_allow_lets_the_next_try_through_once(checked):
    first = _use()
    assert first["denied"] == ["ALPHA"] and first["why"]["ALPHA"] == "no answer in time"
    stopped = _kept()[0]
    assert stopped["keys"] == ["ALPHA"] and stopped.get("stopped")

    late = _resolve(stopped["id"], password=PASSWORD)
    assert late["ok"] is True and late["late"] is True
    assert not (passbook_broker._ask({"op": "pending"}) or {}).get("pending"), "answered, so gone from the list"

    started = time.monotonic()
    second = _use()
    assert second.get("ok") is True and not second.get("denied"), "the next try goes through"
    assert time.monotonic() - started < WAIT, "without waiting for anybody"
    reasons = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=80)]
    assert any("stopped waiting: its next try, once" in reason for reason in reasons), "the late Allow is recorded"
    assert any("after it had stopped waiting: this try, once" in reason for reason in reasons), "and so is its use"

    box, thread = _background(_use)
    assert _waiting()["keys"] == ["ALPHA"], "the pass was for one try: the one after asks again"
    passbook_broker._ask({"op": "resolve", "id": _waiting()["id"], "approve": False})
    thread.join(timeout=20)
    assert box["result"]["denied"] == ["ALPHA"]


@pytestmark_broker
def test_a_try_while_one_is_open_joins_it_instead_of_asking_again(checked):
    box_one, one = _background(_use)
    first = _waiting()
    box_two, two = _background(_use)
    time.sleep(1.5)
    listed = (passbook_broker._ask({"op": "pending"}) or {}).get("pending") or []
    assert [item["id"] for item in listed] == [first["id"]], "one request on screen, not two"

    _resolve(first["id"], password=PASSWORD)
    one.join(timeout=20)
    two.join(timeout=20)
    assert box_one["result"].get("ok") is True and box_two["result"].get("ok") is True, "one answer serves both"


@pytestmark_broker
def test_a_try_after_it_stopped_waiting_brings_the_same_request_back(checked):
    _use()
    stopped = _kept()[0]
    box, thread = _background(_use)
    again = _waiting()
    assert again["id"] == stopped["id"] and not again.get("stopped"), "the same card, back on the screen"
    assert len((passbook_broker._ask({"op": "pending"}) or {}).get("pending") or []) == 1
    passbook_broker._ask({"op": "resolve", "id": again["id"], "approve": False})
    thread.join(timeout=20)
    assert box["result"]["denied"] == ["ALPHA"]


def test_a_stopped_request_and_its_pass_are_forgotten_after_half_an_hour(monkeypatch):
    old = time.time() - passbook_broker.LATE_SECONDS - 1
    monkeypatch.setattr(passbook_broker, "_PENDING", {"x": {
        "id": "x", "kind": "read", "decision": "", "_stopped_at": old, "_waiters": 0, "event": threading.Event()}})
    monkeypatch.setattr(passbook_broker, "_LATE_PASSES", [{"expires": time.time() - 1}])
    assert passbook_broker.pending() == []
    assert passbook_broker._LATE_PASSES == []


def test_a_change_that_ran_out_of_time_is_not_kept(monkeypatch):
    """Adding, changing or removing a key is answered while its command waits, or not at all."""
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", "1")
    change, read = threading.Event(), threading.Event()
    monkeypatch.setattr(passbook_broker, "_PENDING", {
        "c": {"id": "c", "kind": "delete", "decision": "", "_waiters": 1, "event": change},
        "r": {"id": "r", "kind": "read", "decision": "", "_waiters": 1, "event": read}})
    assert passbook_broker._await_decision("c", change) == "timeout"
    assert "c" not in passbook_broker._PENDING
    assert passbook_broker._await_decision("r", read) == "timeout"
    assert passbook_broker._PENDING["r"]["stopped"], "a request to use keys is kept, marked as stopped"


# ── a standing answer settles the requests it covers ──────────────────────
#
# Liam, 2026-12-01: "if I've given an agent the permission to use a key or a set of keys for 1 month,
# and there are previous requests for that same key or same set of keys, then those should clear from
# the request screen. And if it's the same agent, then they should be granted."


def _listed() -> list[dict]:
    return (passbook_broker._ask({"op": "pending"}) or {}).get("pending") or []


def _card(count: int = 0, timeout: float = 8.0, **wanted) -> dict:
    """The waiting card that matches, once `count` are on the screen."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        listed = _listed()
        for item in listed:
            if len(listed) >= count and all(item.get(name) == value for name, value in wanted.items()):
                return item
        time.sleep(0.02)
    raise AssertionError(f"no such card: {wanted} in {[(i['app'], i['agent'], i['keys']) for i in _listed()]}")


def _agents_ask() -> None:
    access.write_policy({"default": {"mode": "always"}, "apps": {}, "agents": {"mode": "ask"}})


@pytest.fixture
def agents(checked):
    _agents_ask()
    return checked


def _reasons() -> list[str]:
    return [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=120)]


@pytestmark_broker
def test_a_month_grants_the_same_agents_other_requests_for_those_keys(agents):
    """Two projects and two ways of asking made three cards. One answer is for the agent and its keys."""
    one = _background(lambda: _use(app="passbook-run", agent="claude-code", project="one"))
    two = _background(lambda: _use(app="passbook-run", agent="claude-code", project="two"))
    three = _background(lambda: _use(app="hive-brain", agent="claude-code", project="one"))
    target = _card(3, app="passbook-run", project="one")

    answer = _resolve(target["id"], remember="30d", password=PASSWORD)

    assert answer["ok"] is True and answer["settled"]["granted"] == 2
    assert _listed() == [], "nothing is left to answer twice"
    for box, thread in (one, two, three):
        thread.join(timeout=20)
        assert box["result"].get("ok") is True and not box["result"]["denied"]
    assert len(access.sessions()) == 1, "the month already set, not another one"
    assert any("covered by the permission" in reason for reason in _reasons()), "and the record says why"


@pytestmark_broker
def test_a_month_clears_a_stopped_request_and_its_agent_gets_in_next_time(agents):
    stopped = _use(app="hive-brain", agent="claude-code", project="one")
    assert stopped["denied"] == ["ALPHA"]
    assert _kept(app="hive-brain")[0]["stopped"] and _listed() == []
    asking = _background(lambda: _use(app="passbook-run", agent="claude-code", project="two"))

    _resolve(_card(app="passbook-run")["id"], remember="30d", password=PASSWORD)

    assert _listed() == []
    asking[1].join(timeout=20)
    started = time.monotonic()
    for _ in range(2):
        assert _use(app="hive-brain", agent="claude-code", project="one").get("ok") is True
    assert time.monotonic() - started < WAIT, "for the month, not one try"


@pytestmark_broker
def test_a_set_of_keys_settles_requests_for_any_of_them(agents):
    part = _background(lambda: _use(("ALPHA",), app="hive-brain", agent="claude-code"))
    whole = _background(lambda: _use(("ALPHA", "BETA"), app="passbook-run", agent="claude-code"))
    _resolve(_card(2, app="passbook-run")["id"], remember="30d", password=PASSWORD)
    assert _listed() == []
    for box, thread in (part, whole):
        thread.join(timeout=20)
        assert box["result"].get("ok") is True and not box["result"]["denied"]


@pytestmark_broker
def test_a_request_for_more_than_was_granted_asks_only_for_the_rest(agents):
    wide = _background(lambda: _use(("ALPHA", "BETA"), app="hive-brain", agent="claude-code"))
    narrow = _background(lambda: _use(("ALPHA",), app="passbook-run", agent="claude-code"))
    _resolve(_card(2, app="passbook-run")["id"], remember="30d", password=PASSWORD)

    left = _listed()
    assert [item["keys"] for item in left] == [["BETA"]], "ALPHA is already allowed, so it is not asked again"
    narrow[1].join(timeout=20)
    _resolve(left[0]["id"], password=PASSWORD)
    wide[1].join(timeout=20)
    assert wide[0]["result"].get("ok") is True and not wide[0]["result"]["denied"], "and it gets both"


@pytestmark_broker
def test_another_agents_waiting_request_is_still_the_owners_to_answer(agents):
    other = _background(lambda: _use(app="passbook-run", agent="codex"))
    mine = _background(lambda: _use(app="passbook-run", agent="claude-code"))
    _resolve(_card(2, agent="claude-code")["id"], remember="30d", password=PASSWORD)
    mine[1].join(timeout=20)

    assert [item["agent"] for item in _listed()] == ["codex"], "a command is waiting on it right now"
    other[1].join(timeout=20)
    assert other[0]["result"]["denied"] == ["ALPHA"], "a yes to one agent is never a yes to another"


@pytestmark_broker
def test_another_agents_stopped_request_is_cleared_and_not_granted(agents):
    assert _use(app="passbook-run", agent="codex")["denied"] == ["ALPHA"]
    mine = _background(lambda: _use(app="passbook-run", agent="claude-code"))
    answer = _resolve(_card(agent="claude-code")["id"], remember="30d", password=PASSWORD)
    mine[1].join(timeout=20)

    assert answer["settled"]["cleared"] == 1 and _listed() == [], "off the screen"
    assert any("cleared" in reason and "asks again" in reason for reason in _reasons())
    again = _background(lambda: _use(app="passbook-run", agent="codex"))
    assert _card(agent="codex")["keys"] == ["ALPHA"], "and it was given nothing: it has to ask"
    again[1].join(timeout=20)
    assert again[0]["result"]["denied"] == ["ALPHA"]


@pytestmark_broker
def test_just_once_settles_nothing_else(agents):
    one = _background(lambda: _use(app="passbook-run", agent="claude-code", project="one"))
    two = _background(lambda: _use(app="passbook-run", agent="claude-code", project="two"))
    _resolve(_card(2, project="one")["id"], password=PASSWORD)
    one[1].join(timeout=20)
    assert [item["project"] for item in _listed()] == ["two"]
    two[1].join(timeout=20)
    assert two[0]["result"]["denied"] == ["ALPHA"]


@pytestmark_broker
def test_an_unlock_settles_the_requests_it_covers(checked):
    waiting = _background(_use)
    _waiting()
    opened = passbook_broker._ask({"op": "unlock", "duration": "30d", "app": "agent", "keys": ["ALPHA"],
                                   "password": PASSWORD}, timeout=30.0) or {}
    waiting[1].join(timeout=20)
    assert opened["ok"] is True and opened["settled"]["granted"] == 1
    assert waiting[0]["result"].get("ok") is True and not waiting[0]["result"]["denied"] and _listed() == []


@pytestmark_broker
def test_a_key_set_to_never_is_not_let_through_by_a_grant(agents):
    """Settling uses the decision the next try would get, not the list of keys on the card."""
    one = _background(lambda: _use(("ALPHA",), app="passbook-run", agent="claude-code"))
    two = _background(lambda: _use(("ALPHA",), app="hive-brain", agent="claude-code"))
    target = _card(2, app="passbook-run")
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"},
                         "apps": {"hive-brain": {"keys": {"ALPHA": {"mode": "never"}}}}})
    _resolve(target["id"], remember="30d", password=PASSWORD)
    one[1].join(timeout=20)
    two[1].join(timeout=20)
    assert two[0]["result"]["denied"] == ["ALPHA"]


def test_codex_over_mcp_and_codex_in_a_shell_are_one_agent(machine):
    """Codex's MCP client calls itself `codex-mcp-client`; its shell commands are `codex`."""
    assert access.agent_name("codex-mcp-client") == "codex"
    assert access.agent_label("codex-mcp-client") == "Codex"
    policy = {"default": {"mode": "always"}, "apps": {}, "agents": {"mode": "ask"}}
    access.open_session(duration="30d", keys=["ALPHA"], app="codex-mcp-client", agent="codex-mcp-client")
    for said in ("codex", "codex-mcp-client"):
        assert access.decide_key("passbook-run", "ALPHA", policy, agent=said)["outcome"] == "grant"
    assert access.decide_key("passbook-run", "ALPHA", policy, agent="claude-code")["outcome"] == "ask"


def test_a_month_given_to_codex_before_the_names_were_joined_still_counts(machine):
    """Grants already on disk name `codex-mcp-client`, sealed: they are matched, never rewritten."""
    made = access.open_session(duration="30d", keys=["ALPHA"], app="codex-mcp-client", agent="codex")
    path = access.sessions_path()
    saved = json.loads(path.read_text())
    saved["sessions"] = [{**made, "agent": "codex-mcp-client"}]
    path.write_text(json.dumps(saved))
    policy = {"default": {"mode": "always"}, "apps": {}, "agents": {"mode": "ask"}}
    assert access.decide_key("passbook-run", "ALPHA", policy, agent="codex")["outcome"] == "grant"
    assert json.loads(path.read_text())["sessions"][0]["agent"] == "codex-mcp-client"


# ── many keys at once ─────────────────────────────────────────────────────
#
# Liam, 2026-12-01: past ten keys the owner ticks that this is not ordinary and
# proves it is them (Touch ID, or the password). Both live in PassBook's window, so
# a request that wide is never offered to the agent's own chat.

MANY = [f"KEY_{n:02d}" for n in range(access.WIDE_REQUEST + 1)]


def _use_many(keys, **extra) -> dict:
    return passbook_broker._ask({
        "op": "spawn", "app": "agent", "keys": list(keys), "reason": "a job",
        "command": [sys.executable, "-c", "print('ran')"], **extra}, timeout=30.0) or {}


@pytestmark_broker
def test_a_request_for_many_keys_is_never_asked_about_in_chat(checked):
    passbook.set_values({name: f"{name.lower()}-value" for name in MANY})

    box, thread = _background(lambda: _use_many(MANY, chat={"offer": True}))
    waiting = _waiting()

    assert sorted(waiting["keys"]) == sorted(MANY), "it waits in PassBook's window instead"
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=20)
    assert box["result"].get("code") != "needs-approval"


@pytestmark_broker
def test_ten_keys_are_still_asked_about_in_chat(checked):
    ten = MANY[:access.WIDE_REQUEST]
    passbook.set_values({name: f"{name.lower()}-value" for name in ten})

    card = _use_many(ten, chat={"offer": True})

    assert card.get("code") == "needs-approval"
    assert sorted(card["approval"]["keys"]) == sorted(ten)


@pytestmark_broker
@needs_a_process_table
@needs_a_posix_shell
def test_a_wrong_password_with_an_answer_is_refused_whoever_sent_it(checked):
    """The window sends the vault's password with a yes to many keys where it has no Touch ID.
    Before 1.10.49 a password was only read when the answer came from inside the asking
    session; from anywhere else (the window, a terminal) a wrong one was passed over and the
    answer taken."""
    home, _profile = checked
    box, thread = _background(_use)
    waiting = _waiting()

    _from_outside(home, {"op": "resolve", "id": waiting["id"], "approve": True, "password": "not the password"})
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not any(
            "wrong vault password" in row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)):
        time.sleep(0.05)
    assert any("wrong vault password" in row.get("reason", "")
               for row in passbook_stamp.read_stamps(limit=50)), "the attempt is refused, and on the record"
    assert _waiting()["id"] == waiting["id"], "a refused answer leaves the request waiting"

    _from_outside(home, {"op": "resolve", "id": waiting["id"], "approve": True, "password": PASSWORD})
    thread.join(timeout=20)
    assert box["result"].get("ok") is True, "the right one is the owner's yes"


@pytestmark_broker
def test_declining_in_chat_is_a_no_and_is_recorded(checked):
    card = _use(chat={"offer": True})["approval"]

    ran = _use(chat={"ticket": card["ticket"], "answer": "deny"})

    assert ran["denied"] == ["ALPHA"] and ran["why"]["ALPHA"] == "declined"
    assert any("declined in the agent's chat" in row.get("reason", "")
               for row in passbook_stamp.read_stamps(limit=50))


# ── the MCP server, talking to a chat that can draw the card ───────────────


class _Chat:
    """A chat program at the other end of `passbook mcp`: it sends lines, reads lines, and
    answers the server's own questions with whatever the test says its person chose."""

    def __init__(self, *, elicitation: bool, person=None):
        self.lines: "queue.Queue[str | None]" = queue.Queue()
        self.seen: list[dict] = []
        self.cards: list[dict] = []
        self.person = person
        self.elicitation = elicitation
        self.thread = threading.Thread(target=lambda: passbook_mcp.serve(stdin=self, stdout=self), daemon=True)
        self.thread.start()
        self.send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "clientInfo": {"name": "agent"},
            "capabilities": {"elicitation": {}} if elicitation else {}}})
        self.reply(0)

    def __iter__(self):
        return iter(self.lines.get, None)

    def write(self, text: str) -> None:
        for line in text.splitlines():
            if not line.strip():
                continue
            message = json.loads(line)
            if message.get("method") == "elicitation/create":
                self.cards.append(message["params"])
                if self.person is not None:
                    self.send({"jsonrpc": "2.0", "id": message["id"], "result": self.person(message["params"])})
            else:
                self.seen.append(message)

    def flush(self) -> None:
        pass

    def send(self, message: dict) -> None:
        self.lines.put(json.dumps(message) + "\n")

    def reply(self, request_id, timeout: float = 30.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for message in self.seen:
                if message.get("id") == request_id:
                    return message
            time.sleep(0.02)
        raise AssertionError(f"the server never answered {request_id}")

    def call(self, tool: str, arguments: dict, request_id: int = 1) -> dict:
        self.send({"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                   "params": {"name": tool, "arguments": arguments}})
        return self.reply(request_id)["result"]["structuredContent"]

    def close(self) -> None:
        self.lines.put(None)
        self.thread.join(timeout=5)


def _picks(label: str):
    return lambda card: {"action": "accept", "content": {"answer": label}}


@pytest.fixture(autouse=True)
def _people_answer_instantly_here(monkeypatch):
    """The stand-in person in these tests answers at once, which a real one cannot do.
    The test that is about that turns the real limit back on."""
    monkeypatch.setattr(passbook_mcp, "PERSON_SECONDS", 0.0)


RUN = {"command": [sys.executable, "-c", "import os; print(len(os.environ.get('ALPHA', '')))"],
       "keys": ["ALPHA"], "reason": "deploy the site"}


@pytestmark_broker
def test_the_question_is_drawn_in_the_chat_and_the_answer_runs_the_command(checked):
    chat = _Chat(elicitation=True, person=_picks("Allow once"))
    try:
        answer = chat.call("run_with_credentials", RUN)
    finally:
        chat.close()

    assert answer.get("ok") is True and answer["stdout"].strip() == str(len("a-value"))
    card = chat.cards[0]
    assert "agent is asking to use this key" in card["message"]
    assert "ALPHA" in card["message"] and "deploy the site" in card["message"]
    assert "a-value" not in json.dumps(card)
    assert card["requestedSchema"]["properties"]["answer"]["enum"] == [
        "Allow once", "Allow for 1 hour", "Allow for 1 week (Touch ID)", "Allow for 1 month (Touch ID)",
        "Allow until I end it (Touch ID)", "Don't allow"]
    assert access.sessions() == [], "once leaves nothing open"


@pytestmark_broker
def test_1_week_in_the_chats_card_raises_touch_id_and_the_call_runs_once_it_is_given(checked):
    """Liam, 2026-12-02: "the MCP card that appears in the chat, if I press 1 week, it also surfaces the Touch ID".
    The card's answer grants nothing; PassBook is asked to raise Touch ID for this request and span, and the
    agent's call waits for it. Here the owner's proof is the vault password, as the app's own answer would be."""
    chat = _Chat(elicitation=True, person=_picks("Allow for 1 week (Touch ID)"))
    try:
        box, thread = _background(lambda: chat.call("run_with_credentials", RUN, request_id=7))
        held = _waiting()
        assert held["keys"] == ["ALPHA"] and held["touch_id"] == "7d"
        assert access.sessions() == [], "nothing was granted by the card itself"
        assert _resolve(held["id"], remember="7d", password=PASSWORD)["ok"] is True
        thread.join(timeout=30)
    finally:
        chat.close()
    assert box["result"].get("ok") is True and box["result"]["stdout"].strip() == str(len("a-value"))
    granted = access.sessions()
    assert granted and granted[0]["duration_seconds"] == 7 * 86400 and granted[0]["keys"] == ["ALPHA"]


@pytestmark_broker
@pytest.mark.parametrize("person, why", [
    (_picks("Don't allow"), "declined"),
    (lambda card: {"action": "decline"}, "declined"),
])
def test_saying_no_in_the_chat_runs_nothing(checked, person, why):
    chat = _Chat(elicitation=True, person=person)
    try:
        answer = chat.call("run_with_credentials", RUN)
    finally:
        chat.close()

    assert answer.get("ok") is not True or answer.get("denied") == ["ALPHA"]
    assert answer["why"]["ALPHA"] == why


@pytestmark_broker
def test_closing_the_card_is_not_an_answer_and_nothing_waits(checked):
    chat = _Chat(elicitation=True, person=lambda card: {"action": "cancel"})
    try:
        started = time.monotonic()
        answer = chat.call("run_with_credentials", RUN)
    finally:
        chat.close()

    assert answer["code"] == "not-answered" and time.monotonic() - started < WAIT
    assert (passbook_broker._ask({"op": "pending"}) or {}).get("pending") == []


@pytestmark_broker
def test_a_chat_that_cannot_ask_leaves_the_request_waiting_in_passbook(checked):
    chat = _Chat(elicitation=False)
    try:
        chat.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "run_with_credentials", "arguments": RUN}})
        waiting = _waiting()
        assert waiting["app"] == "agent" and chat.cards == []
        passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
        answer = chat.reply(1)["result"]["structuredContent"]
    finally:
        chat.close()

    assert answer["denied"] == ["ALPHA"]


@pytestmark_broker
def test_a_command_longer_than_two_seconds_comes_back_through_mcp(checked):
    """It answered "the broker did not answer" while the command was still running."""
    chat = _Chat(elicitation=False)
    try:
        answer = chat.call("run_with_credentials", {
            "command": [sys.executable, "-c", "import time; time.sleep(3); print('done')"],
            "keys": [], "reason": "a slow build"})
    finally:
        chat.close()

    assert answer.get("ok") is True and answer["stdout"].strip() == "done"


# ── agents ask; the owner's own programs do not ────────────────────────────


def test_the_agents_rule_reaches_agents_and_nothing_else():
    policy = {"default": {"mode": "always"}, "agents": {"mode": "ask"}}

    assert access.mode_for("passbook-run", "ALPHA", policy, agent=True)["mode"] == "ask"
    assert access.mode_for("passbook-run", "ALPHA", policy)["mode"] == "always", "a nightly job is not asked"


def test_a_rule_written_for_one_app_or_one_key_still_wins():
    policy = {"default": {"mode": "always"}, "agents": {"mode": "ask"}, "apps": {
        "trusted": {"default": {"mode": "always"}},
        "*": {"keys": {"BETA": {"mode": "never"}}}}}

    assert access.mode_for("trusted", "ALPHA", policy, agent=True)["mode"] == "always"
    assert access.mode_for("anything", "BETA", policy, agent=True)["mode"] == "never"
    assert access.mode_for("anything", "ALPHA", policy, agent=True)["mode"] == "ask"


def test_always_removes_the_rule_instead_of_pinning_it():
    policy: dict = {}
    assert access.set_agents_mode("ask", policy) == "ask" and access.agents_mode(policy) == "ask"
    assert access.set_agents_mode("always", policy) == "" and "agents" not in policy
    with pytest.raises(ValueError):
        access.set_agents_mode("window", policy)


def test_an_agent_is_known_by_what_its_runtime_sets():
    assert access.agent_runtime({}) == ""
    assert access.agent_runtime({"CLAUDECODE": "1"}) == "claude-code"
    assert access.agent_runtime({"GEMINI_CLI": "1"}) == "gemini-cli"
    assert access.agent_runtime({"PASSBOOK_AGENT": "Hermes\n(night)", "CLAUDECODE": "1"}) == "Hermes night"
    assert access.agent_runtime({"CODEX_HOME": "/Users/me/.codex"}) == "", \
        "a folder exported in a shell profile does not make every command an agent"
    assert access.agent_label("claude-code") == "Claude Code" and access.agent_label("mine") == "mine"


def test_a_grant_to_an_agent_follows_the_agent_not_the_command_name(machine):
    """Its shell command is `passbook-run` and its MCP server is `claude-code`. One yes covers both,
    and does not cover another agent that also runs `passbook-run`."""
    policy = {"default": {"mode": "always"}, "agents": {"mode": "ask"}}
    access.open_session(duration="7d", keys=["ALPHA"], app="passbook-run", agent="claude-code")

    assert access.decide_key("passbook-run", "ALPHA", policy, agent="claude-code")["outcome"] == "grant"
    assert access.decide_key("claude-code", "ALPHA", policy, agent="claude-code")["outcome"] == "grant"
    assert access.decide_key("passbook-run", "ALPHA", policy, agent="codex")["outcome"] == "ask"
    assert access.decide_key("passbook-run", "BETA", policy, agent="claude-code")["outcome"] == "ask"


@pytestmark_broker
def test_only_an_agent_is_made_to_ask_and_the_request_names_it(checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    ours = {"op": "spawn", "app": "passbook-run", "keys": ["ALPHA"], "reason": "a nightly job",
            "command": [sys.executable, "-c", "print('ran')"]}

    assert (passbook_broker._ask(ours, timeout=30.0) or {}).get("ok") is True, "the owner's own job runs"

    box, thread = _background(lambda: passbook_broker._ask({**ours, "agent": "claude-code"}, timeout=30.0))
    waiting = _waiting()
    assert waiting["asker"] == "Claude Code" and waiting["agent"] == "claude-code"
    assert waiting["app"] == "passbook-run"
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=20)


@pytestmark_broker
def test_a_command_that_was_allowed_is_not_asked_again_for_each_key_it_reads(checked):
    """The command was approved holding ALPHA. When it then reads ALPHA through the library,
    that is the same use, and it used to wait for a second answer nobody knew to give."""
    reads = ("import sys; sys.path.insert(0, %r); import passbook; "
             "print(sorted(passbook.request(['ALPHA'], app='agent')))" % str(SRC))
    card = _use(chat={"offer": True})["approval"]

    started = time.monotonic()
    ran = passbook_broker._ask({
        "op": "spawn", "app": "agent", "keys": ["ALPHA"], "reason": "a job",
        "command": [sys.executable, "-c", reads],
        "chat": {"ticket": card["ticket"], "answer": "approve"}}, timeout=30.0) or {}

    assert ran.get("ok") is True and "ALPHA" in ran["stdout"], ran
    assert time.monotonic() - started < WAIT, "it did not wait for a second approval"


# ── the commands a person types ────────────────────────────────────────────


def _cli(*argv: str) -> int:
    import passbook_cli
    return passbook_cli.main(list(argv))


def test_one_command_makes_agents_ask(machine, capsys):
    assert _cli("policy", "--app", "@agents", "--mode", "ask") == 0
    assert access.agents_mode(access.read_policy()) == "ask"
    assert "Agents now ask" in capsys.readouterr().out

    assert _cli("policy", "--app", "@agents", "--mode", "always") == 0
    assert access.agents_mode(access.read_policy()) == ""
    assert _cli("policy", "--app", "@agents", "--key", "ALPHA", "--mode", "ask") != 0


def test_the_chat_setting_is_one_switch_and_is_shown(machine, capsys):
    assert _cli("policy", "--chat", "full") == 0, "an older name is still taken"
    assert access.chat_answers(access.read_policy()) == "once"
    assert _cli("policy", "--chat", "off", "--app", "agent") != 0, "it cannot be narrowed to one app"
    capsys.readouterr()

    assert _cli("policy") == 0
    shown = capsys.readouterr().out
    assert "answering in an agent's chat: once" in shown and "agents: the same as the default" in shown


@pytestmark_broker
@needs_a_process_table
def test_a_surface_can_read_what_is_waiting_and_answer_it_as_json(checked, capsys):
    box, thread = _background(_use)
    waiting = _waiting()

    assert _cli("approve", "--json") == 0
    listed = json.loads(capsys.readouterr().out)["pending"]
    assert listed[0]["id"] == waiting["id"] and listed[0]["choices"]

    # This test process is the asker, so its own answer is refused, and says so as data.
    assert _cli("approve", waiting["id"], "--for", "30d", "--by", "a host app", "--json") == 1
    assert json.loads(capsys.readouterr().out)["code"] == "owner-required"

    assert _cli("approve", waiting["id"], "--deny", "--json") == 0
    thread.join(timeout=20)


# ── `passbook run`, on a store that is not encrypted ───────────────────────

_RUN = ("import sys; sys.path.insert(0, %r); import passbook_cli; "
        "sys.exit(passbook_cli.main(sys.argv[1:]))" % str(SRC))
_SHOWS = "import os; print('held', len(os.environ.get('ALPHA', '')))"


def _run_as(agent: str, timeout: float = 40.0) -> subprocess.CompletedProcess:
    env = {name: value for name, value in os.environ.items() if name != "PASSBOOK_AGENT"}
    env["PASSBOOK_NO_BRIEF"] = "1"
    if agent:
        env["PASSBOOK_AGENT"] = agent
    return subprocess.run(
        [sys.executable, "-c", _RUN, "run", "--only", "ALPHA", "--reason", "a job", "--",
         sys.executable, "-c", _SHOWS], env=env, capture_output=True, text=True, timeout=timeout)


@pytestmark_broker
def test_a_run_asks_about_a_key_it_could_have_read_off_the_file(checked):
    """The store is not sealed here, so nothing was asking: `run` read the value from the
    file and the broker never heard of it. Found by running it, 2026-11-29."""
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})

    box, thread = _background(lambda: _run_as("claude-code"))
    waiting = _waiting(timeout=20)
    assert waiting["asker"] == "Claude Code" and waiting["keys"] == ["ALPHA"]
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=40)

    ran = box["result"]
    assert ran.stdout.strip() == "held 0", "the command ran without the key"
    assert "waiting for the owner to allow ALPHA" in ran.stderr
    assert "Not allowed: ALPHA" in ran.stderr and "Sign in" not in ran.stderr


@pytestmark_broker
def test_the_owners_own_run_is_not_asked(checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})

    ran = _run_as("")

    assert ran.stdout.strip() == f"held {len('a-value')}" and "waiting" not in ran.stderr


def test_a_key_that_needs_an_answer_is_withheld_when_nothing_can_ask(machine):
    """No broker is running. The setting was switched on by somebody who meant it, so the key
    stays out of the command instead of the question being skipped."""
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})

    ran = _run_as("claude-code")

    assert ran.stdout.strip() == "held 0"
    assert "nothing is running to ask them" in ran.stderr


# ── an agent that says it is one ───────────────────────────────────────────
#
# Ancestry ties an answer to the session that asked. It has nothing to hold when the asking
# command was started in the background and left with no parent, which is how agents start
# anything slow. On 2026-11-29, minutes after the ancestry check was switched on for real, a
# request started as `( passbook run … & )` was approved by the same agent's next command.


def _cli_as(agent: str, *argv: str) -> subprocess.CompletedProcess:
    env = {name: value for name, value in os.environ.items() if name != "PASSBOOK_AGENT"}
    env["PASSBOOK_NO_BRIEF"] = "1"
    if agent:
        env["PASSBOOK_AGENT"] = agent
    return subprocess.run([sys.executable, "-c", _RUN, *argv], env=env, capture_output=True,
                          text=True, timeout=40, stdin=subprocess.DEVNULL)


@pytestmark_broker
@needs_a_process_table
@needs_a_posix_shell
def test_an_agent_cannot_approve_a_request_its_background_command_made(checked):
    home, _ = checked
    # The asker has no ancestry: it is started the way an agent backgrounds a command.
    _from_outside(home, {"op": "spawn", "app": "agent", "keys": ["ALPHA"], "reason": "a job",
                         "agent": "claude-code", "command": [sys.executable, "-c", "print(1)"]})
    waiting = _waiting(timeout=20)

    tried = _cli_as("claude-code", "approve", waiting["id"], "--for", "30d")

    assert tried.returncode == 1
    assert ("did not come from PassBook's window" if PROOF else "a coding agent's own session") in tried.stderr + tried.stdout
    assert _waiting()["id"] == waiting["id"] and access.sessions() == []
    assert _cli_as("claude-code", "unlock", "--for", "1h").returncode == 1
    assert access.sessions() == []
    assert _cli_as("claude-code", "approve", waiting["id"], "--deny").returncode == 0, "it may still decline"


@pytestmark_broker
def test_what_the_agent_says_is_refused_by_the_broker_not_only_by_the_command(checked):
    box, thread = _background(_use)
    waiting = _waiting()

    refused = passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": True,
                                    "agent": "codex"}, timeout=30.0) or {}

    assert refused["ok"] is False and refused["code"] == "owner-required"
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=20)
    rows = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)]
    assert any("codex's own session" in reason for reason in rows)


def test_an_agent_cannot_switch_the_asking_off(machine):
    """The one command that undoes all of it, run by the program whose request went unanswered."""
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}, "chat": "off"})

    for argv in (("policy", "--app", "@agents", "--mode", "always"),
                 ("policy", "--mode", "always"),
                 ("policy", "--chat", "once"),
                 ("policy", "--chat", "full"),
                 ("approved", "--add", "claude-code")):
        tried = _cli_as("claude-code", *argv)
        assert tried.returncode != 0 and "the owner's to do" in tried.stderr, argv
    policy = access.read_policy()
    assert access.agents_mode(policy) == "ask" and access.chat_answers(policy) == "off"
    assert access.approved_agents(policy) == []

    # Tightening is never refused, and the owner's own terminal is not an agent.
    assert _cli_as("claude-code", "policy", "--chat", "off").returncode == 0
    assert _cli_as("", "policy", "--app", "@agents", "--mode", "always").returncode == 0
    assert access.agents_mode(access.read_policy()) == ""


# ── a sealed key its owner said no to ──────────────────────────────────────


@pytest.fixture
def sealed_checked(tmp_path, monkeypatch):
    """A fully sealed store, signed in, with agents made to ask."""
    home = tmp_path / "hive"
    monkeypatch.setenv("HIVE_HOME", str(home))
    for leaked in ("HIVE_ENV_FILES", "APP_SANDBOX_CONTAINER_ID", "HIVE_WORKSPACE", "PASSBOOK_OWNER_CHECK"):
        monkeypatch.delenv(leaked, raising=False)
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", "4")
    monkeypatch.setenv("PASSBOOK_NO_NOTIFY", "1")
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    passbook.ensure(app="test")
    passbook.set_values({"ALPHA": "a-value", "BETA": "b-value"})
    profile = vault.create_profile("Owner", password=PASSWORD, root=home)["id"]
    vault.seal_store(vault.unlock_with_password(profile, PASSWORD, root=home), profile_id=profile, root=home)
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    started = passbook_broker.start()
    if not started.get("ok"):
        pytest.skip(f"the broker would not start here: {started.get('detail')}")
    try:
        assert passbook_broker.signin(password=PASSWORD).get("ok")
        yield home
    finally:
        passbook_broker.stop()


@pytestmark_broker
def test_a_declined_key_is_not_reported_as_a_locked_vault(sealed_checked):
    """Seen on Liam's Mac, 2026-11-29: he declined, and the run said "In the store but
    encrypted, and not readable here. Sign in to read them". Agents repeat that to their
    owner as a request to sign in to a vault that is open."""
    box, thread = _background(lambda: _run_as("claude-code"))
    waiting = _waiting(timeout=20)
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=40)

    ran = box["result"]
    assert ran.stdout.strip() == "held 0"
    assert "Not allowed: ALPHA: its owner did not allow it" in ran.stderr
    assert "Sign in" not in ran.stderr and "encrypted" not in ran.stderr


@pytestmark_broker
def test_an_unanswered_key_says_nobody_answered(sealed_checked):
    ran = _run_as("claude-code")

    assert ran.stdout.strip() == "held 0"
    assert "Not allowed: ALPHA: its owner did not answer while it waited" in ran.stderr
    assert "run the same command again when they are there" in ran.stderr, "not yet is not a no"
    assert "Sign in" not in ran.stderr and "encrypted" not in ran.stderr


@pytestmark_broker
def test_an_allowed_sealed_key_still_arrives(sealed_checked):
    box, thread = _background(lambda: _run_as("claude-code"))
    waiting = _waiting(timeout=20)
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": True, "password": PASSWORD},
                         timeout=30.0)
    thread.join(timeout=40)

    assert box["result"].stdout.strip() == f"held {len('a-value')}"
    assert "Not allowed" not in box["result"].stderr



@pytestmark_broker
@pytest.mark.parametrize("instant", [
    lambda card: {"action": "decline"},
    _picks("Don't allow"),
    _picks("Allow once"),
    lambda card: {"action": "cancel"},
], ids=["declines", "picks-no", "picks-yes", "closes"])
def test_a_chat_that_answers_before_anyone_could_read_is_not_the_owner(checked, monkeypatch, instant):
    """What Claude Code in the desktop app did on 2026-11-29: declined every card in under
    a second without drawing it, six times, and each was recorded as the owner's no. An
    answer that fast is the chat program's, so the request waits where a person will see
    it, and that chat is not asked again while it is connected. A yes that fast is not a
    yes either."""
    monkeypatch.setattr(passbook_mcp, "PERSON_SECONDS", 2.0)
    chat = _Chat(elicitation=True, person=instant)
    try:
        chat.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "run_with_credentials", "arguments": RUN}})
        waiting = _waiting(timeout=20)
        assert waiting["keys"] == ["ALPHA"], "it waits in PassBook instead"
        passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
        first = chat.reply(1)["result"]["structuredContent"]

        chat.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                   "params": {"name": "run_with_credentials", "arguments": RUN}})
        again = _waiting(timeout=20)
        passbook_broker._ask({"op": "resolve", "id": again["id"], "approve": False})
        chat.reply(2)
    finally:
        chat.close()

    assert len(chat.cards) == 1, "a chat that cannot show the question is not asked again"
    assert first["denied"] == ["ALPHA"] and first["why"]["ALPHA"] == "declined"
    assert access.sessions() == [], "nothing the chat said was taken as a grant"
    assert not any("in the agent's chat" in str(row.get("reason", ""))
                   for row in passbook_stamp.read_stamps(limit=80) if row.get("op") in ("approve", "denied"))


def test_the_window_is_never_started_with_an_agents_markers(monkeypatch):
    """The broker is often started from an agent's shell, and the window `open` starts
    inherits its environment. With CLAUDECODE in it, the owner's Allow was refused."""
    seen = {}

    class Done:
        returncode = 0

    def fake_run(argv, **kwargs):
        seen["argv"], seen["env"] = argv, kwargs.get("env")
        return Done()

    monkeypatch.delenv("PASSBOOK_NO_LAUNCH", raising=False)
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("PASSBOOK_AGENT", "codex")
    monkeypatch.setenv("KEEP_ME", "yes")
    monkeypatch.setattr(passbook_broker.subprocess, "run", fake_run)
    monkeypatch.setattr(passbook_broker, "_window_is_running", lambda: False)

    assert passbook_broker._wake_the_window() is True
    assert seen["argv"][:3] == ["open", "-g", "-j"]
    assert seen["env"] is not None and seen["env"].get("KEEP_ME") == "yes"
    assert not set(seen["env"]) & set(access.AGENT_ENV_MARKERS)
    assert access.agent_runtime(seen["env"]) == ""


# ── who is asking, and from where ──────────────────────────────────────────


def test_the_account_an_agent_says_it_is_signed_in_to(tmp_path):
    """Shown beside its name, so a request from another of the owner's accounts is told apart.
    The agent's own word; nothing that holds a token is opened."""
    assert access.agent_account({"CLAUDE_CODE_USER_EMAIL": "liam@example.com", "CLAUDECODE": "1"}) == "liam@example.com"
    (tmp_path / ".claude.json").write_text(json.dumps({"oauthAccount": {"emailAddress": "cli@example.com"}}))
    assert access.agent_account({"CLAUDECODE": "1", "CLAUDE_CONFIG_DIR": str(tmp_path)}) == "cli@example.com"
    assert access.agent_account({"CLAUDE_CODE_USER_EMAIL": "not an email\nat all"}) == ""
    assert access.agent_account({}) == "" or "@" in access.agent_account({})


@needs_a_process_table
def test_where_a_request_comes_from_is_read_from_the_system():
    exes = {24: "/bin/sh", 23: "/bin/zsh",
            22: "/Users/me/Library/Application Support/Claude-Second/claude-code/2.1/abc/claude.app/Contents/MacOS/claude",
            21: "/Applications/Claude.app/Contents/MacOS/Claude"}
    parents = {24: 23, 23: 22, 22: 21, 21: 1}
    where = lineage.where_from(24, parents, comm=exes.get, cwd=lambda pid: os.path.expanduser("~/code/hiveverse"))
    assert where == {"folder": "~/code/hiveverse", "app": "Claude", "profile": "Claude-Second", "remote": False}

    over_ssh = lineage.where_from(5, {5: 4, 4: 3, 3: 1}, comm={5: "/bin/zsh", 4: "/usr/sbin/sshd-session", 3: "/usr/sbin/sshd"}.get,
                                  cwd=lambda pid: "/tmp")
    assert over_ssh["remote"] is True and over_ssh["app"] == ""
    assert lineage.where_from(0, {})["folder"] == ""

    # A script Claude Code started and left running: init is its parent, and macOS still knows whose it is.
    left = lineage.where_from(30, {**parents, 30: 1}, comm={**exes, 30: "/bin/sh"}.get, cwd=lambda pid: "/tmp",
                              responsible=lambda pid: 22)
    assert (left["app"], left["profile"]) == ("Claude", "Claude-Second")


def test_a_script_left_running_is_still_found_under_the_agent_that_started_it():
    parents = {24: 23, 23: 22, 22: 21, 21: 1, 30: 1}
    assert lineage.started_under(24, parents, lambda pid: 22) == [24, 23, 22, 21], "nothing is asked twice"
    assert lineage.started_under(30, parents, lambda pid: 22) == [30, 22, 21]
    assert lineage.started_under(30, parents, lambda pid: 0) == [30], "nobody answers for it"
    assert lineage.started_under(30, parents, lambda pid: 30) == [30], "it answers for itself"
    assert lineage.started_under(0, parents, lambda pid: 22) == [], "an unknown caller is under nobody"


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS keeps this record")
def test_the_system_names_who_is_responsible_for_a_detached_script(tmp_path):
    """The real thing: a shell starts a sleeper and ends, so the sleeper's parent is init."""
    import signal
    ours = lineage._responsible(os.getpid())
    out = subprocess.run(["/bin/sh", "-c", "nohup /bin/sleep 20 >/dev/null 2>&1 & echo $!"],
                         capture_output=True, text=True, check=True)
    sleeper = int(out.stdout.strip())
    try:
        assert lineage.table().get(sleeper) == 1, "its parent has ended"
        assert ours and lineage._responsible(sleeper) == ours
    finally:
        os.kill(sleeper, signal.SIGTERM)


@pytestmark_broker
@needs_a_process_table
def test_a_waiting_request_carries_the_account_and_where_it_comes_from(checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    box, thread = _background(lambda: passbook_broker._ask({
        "op": "spawn", "app": "passbook-run", "agent": "claude-code", "account": "liam@example.com",
        "keys": ["ALPHA"], "reason": "release an update", "command": [sys.executable, "-c", "print(1)"]}, timeout=30.0))
    waiting = _waiting()
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=20)

    assert waiting["account"] == "liam@example.com"
    assert waiting["where"].get("folder"), "the asking process's folder, from the system"
    assert set(waiting["where"]) == {"folder", "app", "profile", "remote"}


# ── the agent's face ───────────────────────────────────────────────────────

_PNG_1PX = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082")


def test_an_agent_can_send_its_own_picture_and_kind(tmp_path):
    """So a HivePunk or any NFT agent asks with its own face, as HivemindOS's chat draws it."""
    import base64

    picture = tmp_path / "pfp.png"
    picture.write_bytes(_PNG_1PX)
    sent = access.agent_picture({"PASSBOOK_AGENT_PICTURE": str(picture)})
    assert sent == "data:image/png;base64," + base64.b64encode(_PNG_1PX).decode()
    assert access.clean_picture(sent) == sent
    assert access.agent_kind({"PASSBOOK_AGENT_KIND": "HivePunkz"}) == "hivepunkz"
    assert access.agent_kind({"PASSBOOK_AGENT_KIND": "<script>"}) == ""

    (tmp_path / "not.png").write_bytes(b"<svg onload=alert(1)>")
    assert access.agent_picture({"PASSBOOK_AGENT_PICTURE": str(tmp_path / "not.png")}) == ""
    assert access.clean_picture("data:image/png;base64," + base64.b64encode(b"<svg>").decode()) == ""
    assert access.clean_picture("data:image/svg+xml;base64," + base64.b64encode(_PNG_1PX).decode()) == ""
    assert access.clean_picture("javascript:alert(1)") == ""
    big = "data:image/png;base64," + base64.b64encode(_PNG_1PX + b"\0" * (access.PICTURE_MAX_BYTES + 10)).decode()
    assert access.clean_picture(big) == "", "too big to travel with every refresh"


@pytestmark_broker
def test_a_waiting_request_carries_the_agents_face(checked):
    import base64

    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    picture = "data:image/png;base64," + base64.b64encode(_PNG_1PX).decode()
    box, thread = _background(lambda: passbook_broker._ask({
        "op": "spawn", "app": "passbook-run", "agent": "Busy Bee", "picture": picture, "agent_kind": "hivepunkz",
        "keys": ["ALPHA"], "reason": "draw a postcard", "command": [sys.executable, "-c", "print(1)"]}, timeout=30.0))
    waiting = _waiting()
    passbook_broker._ask({"op": "resolve", "id": waiting["id"], "approve": False})
    thread.join(timeout=20)

    assert waiting["picture"] == picture and waiting["agent_kind"] == "hivepunkz"


# ── answering in Claude Code's own permission prompt ───────────────────────
#
# Liam, 2026-11-30: "i dont want to always have to open passbook or press a passbook
# notification." PassBook's hook (passbook_hook.py) asks the broker for a prompt ticket,
# Claude Code shows its own Allow/Deny, and the command it runs on Allow carries the
# ticket. These hold what the ticket may do: once, those keys, that command, and not
# before a person could have pressed anything.

_PROMPTED_ARGV = [sys.executable, "-c", _SHOWS]
_CALL = "toolu_01TestCall"


@pytest.fixture
def claude_chat(tmp_path, monkeypatch):
    """Claude Code's transcript of the chat that asked, holding the call the hook saw.
    Requested before the broker's fixture, so the broker is started knowing where it is."""
    base = tmp_path / "claude-config"
    (base / "projects" / "here").mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(base))
    transcript = base / "projects" / "here" / "session.jsonl"
    _note(transcript, {"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": _CALL, "name": "Bash", "input": {"command": "passbook run ..."}}]}})
    return transcript


def _note(transcript: Path, entry: dict) -> None:
    with transcript.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def _hook_allowed(transcript: Path, call: str = _CALL) -> None:
    """What Claude Code writes when a PermissionRequest hook, not the person, answered (seen 2026-11-30)."""
    _note(transcript, {"type": "attachment", "attachment": {
        "type": "hook_permission_decision", "decision": "allow", "toolUseID": call, "hookEvent": "PermissionRequest"}})


_CHAT = "f8fe751f-0000-4000-8000-000000000001"


def _prompt_ticket(transcript: Path, keys=("ALPHA",), argv=_PROMPTED_ARGV, app="passbook-run",
                   call: str = _CALL) -> dict:
    answer = passbook_broker.chat_offer(list(keys), app=app, reason="a job", project=passbook.project(),
                                        agent="claude-code", command=argv,
                                        transcript=str(transcript), tool_use_id=call, session=_CHAT)
    assert answer and answer["needed"] is True and answer["card"], answer
    return answer["card"]


def _run_in_chat(chat: str = _CHAT, argv=_PROMPTED_ARGV, timeout: float = 40.0) -> subprocess.CompletedProcess:
    """`passbook run` as Claude Code runs it after Allow: in that chat, with the command as written."""
    env = {name: value for name, value in os.environ.items() if name not in ("PASSBOOK_AGENT", "CLAUDE_CODE_SESSION_ID")}
    env.update(PASSBOOK_NO_BRIEF="1", PASSBOOK_AGENT="claude-code", CLAUDE_CODE_SESSION_ID=chat)
    return subprocess.run([sys.executable, "-c", _RUN, "run", "--only", "ALPHA", "--reason", "a job", "--",
                           *argv], env=env, capture_output=True, text=True, timeout=timeout)


@pytestmark_broker
def test_an_allow_in_claude_codes_prompt_runs_that_command_once(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    card = _prompt_ticket(claude_chat)
    assert card["keys"] == ["ALPHA"] and card["asker"] and [c["for"] for c in card["choices"]] == ["", "1h"]
    assert (passbook_broker._ask({"op": "pending"}) or {}).get("pending") == [], "nothing waits in PassBook"
    time.sleep(passbook_broker.PROMPT_NOT_BEFORE + 0.2)  # the person reads it and presses Allow

    ran = _run_in_chat()

    assert ran.stdout.strip() == f"held {len('a-value')}", ran.stderr
    assert "Not allowed" not in ran.stderr
    assert access.sessions() == [], "once leaves nothing open"
    rows = [row for row in passbook_stamp.read_stamps(limit=50) if row.get("op") == "approve"]
    assert rows and "allowed in Claude Code's prompt: once" in rows[-1]["reason"]

    again = _run_in_chat(timeout=40)
    assert again.stdout.strip() == "held 0", "the same ticket does not work twice"


@pytestmark_broker
def test_a_run_from_another_chat_gets_nothing(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _prompt_ticket(claude_chat)
    time.sleep(passbook_broker.PROMPT_NOT_BEFORE + 0.2)

    ran = _run_in_chat(chat="another-chat-0000-4000-8000-000000000002")

    assert ran.stdout.strip() == "held 0"
    assert "did not answer while it waited" in ran.stderr


@pytestmark_broker
def test_a_prompt_that_was_denied_cannot_be_spent_by_a_later_run(claude_chat, checked):
    """Deny writes the call's result. A run after that is another command, which the person
    was never shown, so the prompt it would ride on is over."""
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _prompt_ticket(claude_chat)
    _note(claude_chat, {"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": _CALL, "content": "The user doesn't want to proceed", "is_error": True}]}})
    time.sleep(passbook_broker.PROMPT_NOT_BEFORE + 0.2)

    ran = _run_in_chat()

    assert ran.stdout.strip() == "held 0"
    rows = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)]
    assert any("that prompt was already answered" in reason for reason in rows)


@pytestmark_broker
def test_a_ticket_for_one_command_does_not_run_another(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    card = _prompt_ticket(claude_chat, argv=[sys.executable, "-c", "print('what the prompt showed')"])
    time.sleep(passbook_broker.PROMPT_NOT_BEFORE + 0.2)

    ran = _run_in_chat()  # a different command, same keys

    assert ran.stdout.strip() == "held 0"
    assert "did not answer while it waited" in ran.stderr, "it asked in PassBook instead"


@pytestmark_broker
def test_a_command_run_before_anyone_could_press_allow_is_not_allowed(claude_chat, checked):
    """What a permission mode that skips prompts would look like: the hook said "ask",
    nobody was shown anything, and the command ran at once."""
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _prompt_ticket(claude_chat)

    # Straight to the broker: a new CLI process takes longer than the floor just to start,
    # which made this pass or fail by how busy the machine was.
    said = passbook_broker._ask({
        "op": "request", "app": "passbook-run", "keys": ["ALPHA"], "reason": "a job",
        "project": passbook.project(), "agent": "claude-code",
        "chat": {"session": _CHAT, "answer": "approve", "command_sha": passbook_broker.command_sha(_PROMPTED_ARGV)},
    }, timeout=30.0) or {}

    assert "ALPHA" not in (said.get("granted") or {}), "allowed before anyone could press Allow"
    rows = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)]
    assert any("before anyone could answer its prompt" in reason for reason in rows)


@pytestmark_broker
def test_no_ticket_when_nothing_would_be_asked(checked):
    access.write_policy({"default": {"mode": "always"}})
    answer = passbook_broker.chat_offer(["ALPHA"], app="passbook-run", agent="claude-code",
                                        project=passbook.project(), command=_PROMPTED_ARGV)
    assert answer == {"ok": True, "needed": False}

    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}, "chat": "off"})
    answer = passbook_broker.chat_offer(["ALPHA"], app="passbook-run", agent="claude-code",
                                        project=passbook.project(), command=_PROMPTED_ARGV)
    assert answer["needed"] is True and answer["card"] is None, "chat answers off: PassBook asks"


@pytestmark_broker
def test_a_guarded_key_is_never_asked_about_in_claude_codes_prompt(checked):
    policy = {"default": {"mode": "always"}, "agents": {"mode": "ask"},
              "guards": {"ALPHA": {"commands": [sys.executable + " *"]}}}
    access.write_policy(policy)
    answer = passbook_broker.chat_offer(["ALPHA"], app="passbook-run", agent="claude-code",
                                        project=passbook.project(), command=_PROMPTED_ARGV)
    assert answer["needed"] is True and answer["card"] is None


@pytestmark_broker
def test_a_prompt_ticket_works_on_a_sealed_store_and_on_sealed_reads(claude_chat, sealed_checked):
    for reads in ("open", "sealed"):
        access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}, "reads": reads})
        card = _prompt_ticket(claude_chat)
        time.sleep(passbook_broker.PROMPT_NOT_BEFORE + 0.2)

        ran = _run_in_chat()

        assert ran.stdout.strip() == f"held {len('a-value')}", (reads, ran.stderr)


@pytestmark_broker
def test_an_allow_a_hook_gave_is_not_the_owners(claude_chat, checked):
    """2026-11-30, Liam's Mac: HivemindOS's chat mode answered Claude Code's prompt by itself,
    two seconds after it was raised, and the key was handed over. He never saw a prompt."""
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    card = _prompt_ticket(claude_chat)
    _hook_allowed(claude_chat)
    time.sleep(passbook_broker.PROMPT_NOT_BEFORE + 0.2)

    ran = _run_in_chat()

    assert ran.stdout.strip() == "held 0"
    assert "did not answer while it waited" in ran.stderr, "it asked in PassBook instead"
    rows = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)]
    assert any("a hook answered Claude Code's prompt" in reason for reason in rows)
    assert not any("allowed in Claude Code's prompt" in reason for reason in rows)


@pytestmark_broker
def test_another_calls_hook_answer_does_not_count_against_this_one(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _hook_allowed(claude_chat, call="toolu_01SomeOtherCall")
    card = _prompt_ticket(claude_chat)
    time.sleep(passbook_broker.PROMPT_NOT_BEFORE + 0.2)

    assert _run_in_chat().stdout.strip() == f"held {len('a-value')}"


@pytestmark_broker
def test_an_allow_that_cannot_be_checked_is_not_taken(claude_chat, checked):
    """The call is not in the transcript the hook named: nothing here can vouch for who answered."""
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    card = _prompt_ticket(claude_chat, call="toolu_01NotInTheTranscript")
    time.sleep(passbook_broker.PROMPT_NOT_BEFORE + 0.2)

    ran = _run_in_chat()

    assert ran.stdout.strip() == "held 0"
    rows = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)]
    assert any("prompt could not be checked" in reason for reason in rows)


def test_a_call_counts_only_as_the_model_made_it(claude_chat):
    """Found on the real transcript: a command that merely names an id is recorded before it
    runs, and was taken for that call. Only an assistant tool_use with that id is the call."""
    _note(claude_chat, {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "toolu_01Mine",
        "name": "Bash", "input": {"command": "echo toolu_01Ghost"}}]}})
    assert "could not be checked" in passbook_broker._not_a_persons_allow(str(claude_chat), "toolu_01Ghost")
    assert passbook_broker._not_a_persons_allow(str(claude_chat), _CALL) == ""
    _hook_allowed(claude_chat)
    assert "a hook answered" in passbook_broker._not_a_persons_allow(str(claude_chat), _CALL)


@pytestmark_broker
def test_no_ticket_without_a_claude_code_transcript(claude_chat, checked, tmp_path):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    elsewhere = tmp_path / "not-claude.jsonl"
    elsewhere.write_text(claude_chat.read_text(encoding="utf-8"), encoding="utf-8")
    for transcript, call in (("", _CALL), (str(elsewhere), _CALL), (str(claude_chat), "")):
        answer = passbook_broker.chat_offer(["ALPHA"], app="passbook-run", agent="claude-code",
                                            project=passbook.project(), command=_PROMPTED_ARGV,
                                            transcript=transcript, tool_use_id=call)
        assert answer["needed"] is True and answer["card"] is None, (transcript, call)


# ── durations, in Claude Code's question card ─────────────────────────────
#
# Liam, 2026-11-30: "we need the duration buttons too man", and "Like the window":
# once, an hour or a day straight from the chat; a week or longer in PassBook, with Touch ID.


def _question(transcript: Path, keys=("ALPHA",)) -> dict:
    answer = passbook_broker.chat_offer(list(keys), app="passbook-run", reason="a job", project=passbook.project(),
                                        agent="claude-code", command=_PROMPTED_ARGV, transcript=str(transcript),
                                        tool_use_id=_CALL, session=_CHAT, question=True)
    assert answer and answer.get("ok"), answer
    return answer


def _answered(transcript: Path, said: str, keys=("ALPHA",), header="PassBook") -> None:
    """The agent asked with Claude Code's question card and the person picked `said`."""
    question = f"🔑 Let Claude Code use {', '.join(keys)}? For: a job"
    _note(transcript, {"type": "assistant", "timestamp": _now(), "message": {"content": [{
        "type": "tool_use", "id": "toolu_01Asked", "name": "AskUserQuestion",
        "input": {"questions": [{"question": question, "header": header, "multiSelect": False,
                                 "options": [{"label": "Allow once"}, {"label": "1 hour"}]}]}}]}})
    _note(transcript, {"type": "user", "timestamp": _now(),
                       "toolUseResult": {"questions": [], "answers": {question: said}},
                       "message": {"content": [{"type": "tool_result", "tool_use_id": "toolu_01Asked",
                                                "content": f'Your questions have been answered: "{question}"="{said}"'}]}})


def _now() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def test_what_an_answer_in_the_question_card_means():
    said = passbook_broker.question_said
    assert said("Allow once") == ("once", 0)
    assert said("1 hour") == ("span", 3600)
    assert said("a day") == ("span", 86400) and said("2 days") == ("span", 172800)
    assert said("1 week")[0] == "window" and said("30 days")[0] == "window" and said("until I end it")[0] == "window"
    assert said("Don't allow") == ("deny", 0) and said("no") == ("deny", 0)
    assert said("") == ("", 0) and said("whatever you think") == ("", 0)


@pytestmark_broker
def test_the_first_run_is_turned_into_a_question_card(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    first = _question(claude_chat)
    assert first["step"] == "question" and first["card"]["keys"] == ["ALPHA"]
    assert first["card"]["question"]["options"] == ["Allow once", "1 hour", "1 week", "Don't allow"]
    assert (passbook_broker._ask({"op": "pending"}) or {}).get("pending") == [], "nothing waits in PassBook"


@pytestmark_broker
def test_an_hour_picked_in_the_question_card_is_an_hour(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    assert _question(claude_chat)["step"] == "question"
    _answered(claude_chat, "1 hour")

    again = _question(claude_chat)
    assert again["step"] == "allow" and again["said"] == "1 hour"
    ran = _run_in_chat()

    assert ran.stdout.strip() == f"held {len('a-value')}", ran.stderr
    held = access.sessions()
    assert held and held[0]["approved_by"] == "chat" and held[0]["duration_seconds"] == 3600
    rows = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)]
    assert any("allowed in Claude Code's question card: for 1 hour" in reason for reason in rows)


@pytestmark_broker
def test_once_picked_in_the_question_card_leaves_nothing_open(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)
    _answered(claude_chat, "Allow once")
    assert _question(claude_chat)["step"] == "allow"

    assert _run_in_chat().stdout.strip() == f"held {len('a-value')}"
    assert access.sessions() == []


@pytestmark_broker
def test_dont_allow_in_the_question_card_runs_nothing(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)
    _answered(claude_chat, "Don't allow")

    again = _question(claude_chat)

    assert again["step"] == "deny"
    rows = [row.get("reason", "") for row in passbook_stamp.read_stamps(limit=50)]
    assert any("declined in Claude Code's question card" in reason for reason in rows)


@pytestmark_broker
def test_a_week_picked_in_the_question_card_is_answered_in_passbook(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)
    _answered(claude_chat, "1 week")

    again = _question(claude_chat)
    assert again["step"] == "window"
    ran = _run_in_chat()

    assert ran.stdout.strip() == "held 0" and "did not answer while it waited" in ran.stderr
    assert access.sessions() == [], "a week is never granted from the chat"
    # Liam, 2026-12-02: pressing "1 week" did nothing he could see. PassBook's app is now asked to raise Touch ID
    # for this very request and span at once (app/src-tauri/src/answer.rs); the request says which span it was.
    held = _waiting()
    assert held["keys"] == ["ALPHA"] and held["touch_id"] == "7d"
    assert any("PassBook asked for Touch ID at once" in row.get("reason", "")
               for row in passbook_stamp.read_stamps(limit=40))


@pytestmark_broker
@pytest.mark.parametrize("said, span", [("a month", "30d"), ("Until I end it", "forever"), ("2 weeks", ""),
                                        ("Allow once", None)])
def test_touch_id_is_asked_for_only_a_span_the_request_offers(claude_chat, checked, said, span):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)
    _answered(claude_chat, said)
    again = _question(claude_chat)
    if span is None:
        assert again["step"] == "allow", "once is answered in the chat: nothing waits, nothing is asked"
        return
    assert again["step"] == "window"
    _run_in_chat()
    assert _kept()[0]["touch_id"] == span, "a span typed under Other that PassBook does not offer is left to the window"
    asked = any("PassBook asked for Touch ID at once" in row.get("reason", "") for row in passbook_stamp.read_stamps(limit=40))
    assert asked is bool(span)


@pytestmark_broker
def test_touch_id_is_asked_once_and_only_for_the_request_it_was_picked_for(claude_chat, checked):
    """The wish is spent by the request it was for: another key, or the next request, gets the window as before."""
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat, keys=("BETA",))
    _answered(claude_chat, "1 week", keys=("BETA",))
    assert _question(claude_chat, keys=("BETA",))["step"] == "window"
    _run_in_chat()  # asks for ALPHA, not BETA
    assert _kept()[0]["touch_id"] == "", "a week picked for BETA raises nothing for ALPHA"


@pytestmark_broker
def test_a_question_nobody_answered_falls_back_to_the_permission_card(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)

    again = _question(claude_chat)

    assert again["step"] == "prompt" and again["card"]["ticket"]


@pytestmark_broker
def test_a_question_not_headed_passbook_or_for_other_keys_is_not_an_answer(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)
    _answered(claude_chat, "1 hour", header="Something")
    _answered(claude_chat, "1 hour", keys=("BETA",))

    assert _question(claude_chat)["step"] == "prompt"


# ── a presence check asks for nothing ──────────────────────────────────────
#
# Liam, 2026-11-30: 'i often get "presence check wants to use 582 keys" why?' Because
# `passbook check ONE_KEY` opened every sealed value in the store to answer for one
# name, and with agents made to ask, that was a request for all of them.


def _presence_rows() -> list[dict]:
    return [row for row in passbook_stamp.read_stamps(limit=200) if "presence check" in str(row.get("reason", ""))]


@pytestmark_broker
def test_a_check_of_a_key_that_would_ask_asks_nobody(sealed_checked):
    started = time.monotonic()
    done = _cli_as("claude-code", "check", "ALPHA")

    assert time.monotonic() - started < 3, "it did not wait on the owner"
    assert done.returncode == 0, done.stderr
    assert "ALPHA: set; its owner is asked before each use" in done.stdout
    assert "passbook run --only ALPHA" in done.stdout
    assert (passbook_broker._ask({"op": "pending"}) or {}).get("pending") == []
    assert _presence_rows() == [], "nothing was asked for, so nothing was recorded"


@pytestmark_broker
def test_a_check_opens_only_the_keys_it_names(sealed_checked):
    access.write_policy({"default": {"mode": "always"}})

    done = _cli_as("claude-code", "check", "ALPHA")

    assert done.returncode == 0 and "ALPHA: set" in done.stdout, done.stderr
    keys = {key for row in _presence_rows() for key in row.get("keys", [])}
    assert keys == {"ALPHA"}, f"asked for {sorted(keys)} to check one key"


@pytestmark_broker
def test_a_check_of_only_missing_names_opens_nothing(sealed_checked):
    done = _cli_as("claude-code", "check", "NOT_A_KEY")

    assert "NOT_A_KEY: missing" in done.stdout
    assert _presence_rows() == [], "an empty list of keys is not every key"


def test_an_allow_a_hook_gave_is_recorded_after_the_command_ran(claude_chat, monkeypatch):
    """Claude Code writes a hook's answer into the transcript after the command it allowed
    has run (seen 2026-11-30, 14:19:39), so it is looked for afterwards and recorded."""
    seen = []
    monkeypatch.setattr(passbook_broker, "AFTER_THE_FACT_SECONDS", 0.05)
    monkeypatch.setattr(passbook_broker, "_record", lambda op, keys, **said: seen.append((op, keys, said)))
    passbook_broker._check_who_answered_later({"transcript": str(claude_chat), "tool_use_id": _CALL},
                                              asked=["ALPHA"], app="passbook-run", workspace="main", root=None)
    _hook_allowed(claude_chat)  # written after the run, as Claude Code does
    deadline = time.monotonic() + 3
    while not seen and time.monotonic() < deadline:
        time.sleep(0.02)
    assert seen and seen[0][1] == ["ALPHA"] and "allowed by a hook, not in the chat" in seen[0][2]["reason"]


# ── an MCP call in Claude Code, answered with the chat's PassBook question ──
#
# Liam, 2026-12-02: "No card appeared. I got a Passbook macOS notification." Claude Code's app declines the MCP
# form unseen, so PassBook's hook asks about `run_with_credentials` with the question card. Once or an hour is
# spent by that chat's MCP call (found by the processes above the hook); a week or longer raises Touch ID.

_MCP_ARGV = [sys.executable, "-c", "import os; print(len(os.environ.get('ALPHA', '')))"]


def _mcp_question(transcript: Path) -> dict:
    answer = passbook_broker.chat_offer(["ALPHA"], app="claude-code", reason="a job", project=passbook.project(),
                                        agent="claude-code", transcript=str(transcript), tool_use_id=_CALL,
                                        session=_CHAT, question=True, prompt=False, mcp=True,
                                        command_hash=passbook_broker.command_sha(_MCP_ARGV))
    assert answer and answer.get("ok"), answer
    return answer


def _mcp_call(argv=None, timeout: float = 30.0) -> dict:
    """What `passbook mcp` sends for run_with_credentials, from a process inside this chat (this test's)."""
    return passbook_broker._ask({"op": "spawn", "app": "claude-code", "agent": "claude-code", "keys": ["ALPHA"],
                                 "command": list(argv or _MCP_ARGV), "reason": "a job",
                                 "project": passbook.project()}, timeout=timeout) or {}


def _mcp_answered(transcript: Path, said: str) -> dict:
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    first = _mcp_question(transcript)
    assert first["step"] == "question" and first["card"]["keys"] == ["ALPHA"]
    _answered(transcript, said)
    return _mcp_question(transcript)


@pytestmark_broker
@needs_a_process_table
def test_allow_once_in_the_question_runs_that_mcp_call_once(claude_chat, checked):
    assert _mcp_answered(claude_chat, "Allow once")["step"] == "allow"
    ran = _mcp_call()
    assert ran.get("ok") is True and ran["stdout"].strip() == str(len("a-value")), ran
    assert access.sessions() == [], "once leaves nothing open"
    box, thread = _background(_mcp_call)
    assert _waiting()["keys"] == ["ALPHA"], "the answer was spent: the next call asks again"
    passbook_broker._ask({"op": "resolve", "id": _waiting()["id"], "approve": False})
    thread.join(timeout=20)


@pytestmark_broker
@needs_a_process_table
def test_an_hour_in_the_question_is_an_hour_for_the_mcp_call(claude_chat, checked):
    assert _mcp_answered(claude_chat, "1 hour")["step"] == "allow"
    assert _mcp_call().get("ok") is True
    held = access.sessions()
    assert held and held[0]["duration_seconds"] == 3600 and held[0]["keys"] == ["ALPHA"]


@pytestmark_broker
@needs_a_process_table
def test_a_week_in_the_question_raises_touch_id_for_the_mcp_call(claude_chat, checked):
    assert _mcp_answered(claude_chat, "1 week")["step"] == "window"
    ran = _mcp_call()
    assert ran["denied"] == ["ALPHA"] and ran["why"]["ALPHA"] == "no answer in time", "nobody touched the sensor here"
    assert _waiting()["touch_id"] == "7d" and access.sessions() == []


@pytestmark_broker
@needs_a_process_table
def test_dont_allow_in_the_question_stops_the_mcp_call_before_it_runs(claude_chat, checked):
    assert _mcp_answered(claude_chat, "Don't allow")["step"] == "deny"


@pytestmark_broker
@needs_a_process_table
@needs_a_posix_shell
def test_only_that_chats_mcp_call_for_that_command_can_spend_the_answer(claude_chat, checked):
    home, _ = checked
    assert _mcp_answered(claude_chat, "Allow once")["step"] == "allow"
    other = _background(lambda: _mcp_call(argv=[sys.executable, "-c", "print('something else')"]))
    assert _waiting()["keys"] == ["ALPHA"], "another command asks for itself"
    passbook_broker._ask({"op": "resolve", "id": _waiting()["id"], "approve": False})
    other[1].join(timeout=20)
    # A program outside this chat (handed to init, like any other app's) sends the very same call.
    _from_outside(home, {"op": "spawn", "app": "claude-code", "agent": "claude-code", "keys": ["ALPHA"],
                         "command": _MCP_ARGV, "reason": "a job", "project": passbook.project()})
    outside = _waiting(timeout=10)
    assert outside["keys"] == ["ALPHA"], "it was not given the chat's answer: it waits like any request"
    passbook_broker._ask({"op": "resolve", "id": outside["id"], "approve": False})
    time.sleep(0.5)
    assert _mcp_call().get("ok") is True, "and the chat's own call still has it"



# ── Touch ID as the chat's answer comes in ────────────────────────────────
#
# Liam, 2026-12-02: "when I press 1 week, it usually takes like 5 to 10 seconds before I get the passkey prompt".
# That was the agent's next turn. PassBook now hears the answer as the question card returns (PostToolUse).

def _question_text(keys=("ALPHA",)) -> str:
    return f"🔑 Let Claude Code use {', '.join(keys)}? For: a job"


@pytestmark_broker
def test_a_week_raises_touch_id_as_it_is_answered_before_the_agent_runs_again(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)
    _answered(claude_chat, "1 week")
    told = passbook_broker.chat_answered(_CHAT, _question_text(), "1 week")
    assert told and told["asked"] is True
    held = _waiting()
    assert held["id"] == told["id"] and held["touch_id"] == "7d" and not held.get("stopped"), "Touch ID is up now"
    assert any("PassBook asked for Touch ID as it was answered" in row.get("reason", "")
               for row in passbook_stamp.read_stamps(limit=40))
    # The owner's finger, here the vault password as the app's own answer would carry it.
    assert _resolve(held["id"], remember="7d", password=PASSWORD)["ok"] is True
    # The agent's re-run, seconds later, finds the key already granted.
    assert _question(claude_chat)["needed"] is False
    started = time.monotonic()
    ran = _run_in_chat()
    assert ran.stdout.strip() == f"held {len('a-value')}", ran.stderr
    assert time.monotonic() - started < WAIT, "without waiting on anybody"


@pytestmark_broker
def test_a_rerun_before_the_finger_joins_the_request_touch_id_is_up_for(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)
    _answered(claude_chat, "1 week")
    first = passbook_broker.chat_answered(_CHAT, _question_text(), "")  # the answer read from the chat itself
    assert first and first["asked"] is True
    assert _question(claude_chat)["step"] == "window"
    box, thread = _background(_run_in_chat)
    time.sleep(1.5)
    listed = (passbook_broker._ask({"op": "pending"}) or {}).get("pending") or []
    assert [item["id"] for item in listed] == [first["id"]], "one request, not a second one or a second prompt"
    _resolve(first["id"], remember="7d", password=PASSWORD)
    thread.join(timeout=30)
    assert box["result"].stdout.strip() == f"held {len('a-value')}"


@pytestmark_broker
@pytest.mark.parametrize("said", ["Allow once", "1 hour", "Don't allow"])
def test_what_the_chat_answers_itself_is_left_to_the_rerun(claude_chat, checked, said):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)
    _answered(claude_chat, said)
    assert passbook_broker.chat_answered(_CHAT, _question_text(), said)["asked"] is False
    assert (passbook_broker._ask({"op": "pending"}) or {}).get("pending") == []


@pytestmark_broker
def test_an_answer_for_another_chat_or_other_keys_opens_nothing(claude_chat, checked):
    access.write_policy({"default": {"mode": "always"}, "agents": {"mode": "ask"}})
    _question(claude_chat)
    _answered(claude_chat, "1 week")
    assert passbook_broker.chat_answered("f8fe751f-0000-4000-8000-000000000999", _question_text(), "1 week")["asked"] is False
    assert passbook_broker.chat_answered(_CHAT, _question_text(("BETA",)), "1 week")["asked"] is False
    assert (passbook_broker._ask({"op": "pending"}) or {}).get("pending") == []
