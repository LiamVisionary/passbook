# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""An allow is the owner's when it comes with something a program cannot produce.

Whose answer a request's allow was, and which agent was asking, were both whatever the caller
arranged: what it said about itself, and which process had started it. A command left to init
had no ancestry and one that dropped its variables said nothing, so an agent's own
`passbook approve` was accepted and recorded as the owner's, and `env -u CLAUDECODE` took an
agent out from under the rule that agents ask (review, 2026-12-02).

On a Mac the system will say whose signed program a process is. These hold the rules built on
that, with the signatures stood in for; tests/test_passbook_owner_answers.py runs the same rules
through a live service with real ones.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_access as access  # noqa: E402
import passbook_broker as broker  # noqa: E402
import passbook_lineage as lineage  # noqa: E402
import passbook_peer as peer  # noqa: E402

# launchd(1) ─┬─ PassBook(100) ─── cli(101) ─── a command the window ran(102)
#             ├─ HivemindOS(200) ─ node(201) ─┬─ cli(202)
#             │                               └─ an agent it runs(210) ── cli(211)
#             ├─ Claude(300) ─ claude(301) ─ zsh(302) ─┬─ cli(303)
#             │                                        └─ cli that asked(304)
#             ├─ codex(400) ─ cli(401)
#             ├─ zsh(500) ─ cli(501)                 a terminal of the owner's
#             └─ cli(600)                            left to init: nobody's child
TREE = {100: 1, 101: 100, 102: 101, 200: 1, 201: 200, 202: 201, 210: 201, 211: 210,
        300: 1, 301: 300, 302: 301, 303: 302, 304: 302, 400: 1, 401: 400, 500: 1, 501: 500, 600: 1}
SIGNED = {100: peer.PASSBOOK_APP, 200: peer.HIVEMINDOS_APP,
          301: peer.AGENT_SIGNERS["claude-code"][0], 400: peer.AGENT_SIGNERS["codex"][0]}


@pytest.fixture
def machine(monkeypatch):
    """A process table and its signatures, stood in for: the rules are the thing under test."""
    monkeypatch.setattr(lineage, "table", lambda: dict(TREE))
    monkeypatch.setattr(peer, "satisfies", lambda pid, requirement: SIGNED.get(int(pid or 0)) == requirement)
    monkeypatch.setenv("PASSBOOK_OWNER_CHECK", "on")
    monkeypatch.setenv("PASSBOOK_SIGNED_AGENTS", "on")
    monkeypatch.setattr(broker, "_SIGNED_SEEN", {})
    return TREE


def _proof(pid, *, parties=(), said_agent="", password=""):
    return broker._answer_proof(parties, {"pid": pid}, said_agent=said_agent, password=password)


# ── whose allow it is ──────────────────────────────────────────────────────


def test_the_windows_own_press_is_the_owners(machine):
    assert _proof(101) == ("PassBook window", "")


def test_only_what_the_app_itself_started_is_the_window(machine):
    """A command the window's command line ran in turn (a push target, say) is not the app's press."""
    how, why = _proof(102)
    assert how == "" and "did not come from PassBook's window" in why


@pytest.mark.parametrize("pid", [600, 501, 303, 401])
def test_nothing_else_is_taken_for_the_owner(machine, pid):
    """Left to init, a terminal, an agent's command, another agent's: none of them is proof."""
    how, why = _proof(pid)
    assert how == "" and "without your vault password" in why


def test_the_same_app_run_by_anything_else_is_not_the_window(machine, monkeypatch):
    """An agent can run the app's own command line. It is then the agent's child, not the app's."""
    monkeypatch.setattr(lineage, "table", lambda: {**TREE, 305: 302})
    assert _proof(305)[0] == ""


def test_hivemindos_may_answer_for_its_owner(machine):
    assert _proof(202) == ("HivemindOS", "")


def test_but_not_an_agent_it_runs_nor_the_session_that_asked(machine):
    assert _proof(211, said_agent="claude-code")[0] == ""
    assert _proof(202, parties=[201])[0] == "", "inside the session that asked"


def test_the_phone_and_the_password_are_proof_wherever_they_come_from(machine, monkeypatch):
    assert broker._answer_proof([], None) == ("phone", "")
    monkeypatch.setattr(broker, "_owner_password_ok", lambda password, workspace, root: password == "the password")
    assert _proof(600, password="the password") == ("password", "")
    how, why = _proof(101, password="a guess")
    assert how == "" and "not the password" in why, "a wrong password is refused even from the window"


def test_where_signatures_cannot_be_asked_about_the_older_rule_stands(machine, monkeypatch):
    monkeypatch.setattr(peer, "satisfies", lambda pid, requirement: None)
    assert _proof(600, parties=[302])[1] == "", "outside the session that asked"
    assert "inside the session that asked" in _proof(303, parties=[302])[1]
    assert "a coding agent's own session" in _proof(600, said_agent="codex")[1]


# ── which agent is asking ──────────────────────────────────────────────────


def _as(pid, **payload):
    return broker._with_true_agent({"op": "spawn", **payload}, {"pid": pid})


def test_a_command_under_an_agent_is_that_agent_whatever_it_says(machine):
    assert _as(303)["agent"] == "claude-code", "said nothing: `env -u CLAUDECODE`"
    assert _as(303, agent="codex")["agent"] == "claude-code"
    assert _as(401)["agent"] == "codex"
    assert _as(303, agent="claude-code")["agent"] == "claude-code"


def test_a_borrowed_name_is_asked_under_a_name_of_its_own(machine):
    borrowed = _as(501, agent="claude-code")["agent"]
    assert borrowed == access.unvouched("claude-code") != "claude-code"
    assert access.agent_label(borrowed) == "Claude Code (not verified)"
    assert _as(600, agent="codex-mcp-client")["agent"] == access.unvouched("codex")


def test_a_card_says_who_signed_the_agent_and_a_borrowed_name_is_signed_by_nobody(machine):
    """Liam, 2026-12-18: "We need to try to find a way to verify apps properly"."""
    assert broker._signer_of("claude-code", {"pid": 303}) == "Anthropic"
    assert broker._signer_of("codex", {"pid": 401}) == "OpenAI"
    assert broker._signer_of("claude-code", {"pid": 501}) == "", "a terminal that says claude-code"
    assert broker._signer_of(access.unvouched("claude-code"), {"pid": 501}) == ""
    assert broker._signer_of("hermes", {"pid": 303}) == "", "nobody checks a name with no signer"


def test_the_card_shows_the_publishers_logo_from_balances_and_never_waits_for_one(tmp_path, monkeypatch):
    """Liam, 2026-12-18: "signed by Anthropic. It should be cool if it also showed the logo"."""
    import passbook_logos
    fetched: list[str] = []
    started: list[str] = []
    found = lambda entry: fetched.append(entry["id"]) or "data:image/png;base64,QQ=="  # noqa: E731
    monkeypatch.setattr(passbook_logos, "_fetch", lambda *_: (_ for _ in ()).throw(AssertionError("no network")))
    monkeypatch.setattr(passbook_logos, "fetch_later", lambda root, entry: started.append(entry["id"]))

    assert broker._publisher_logo("Anthropic", tmp_path) == "", "none kept yet: the card shows the name alone"
    assert started == ["anthropic"] and fetched == [], "looked for in the background, never while a request waits"
    passbook_logos.icons(tmp_path, [{"id": "openai-api", "console_url": "https://platform.openai.com/"}], find=found)
    assert fetched == ["openai-api"]
    assert broker._publisher_logo("OpenAI", tmp_path) == "data:image/png;base64,QQ==", "the one Balances keeps"
    assert started == ["anthropic"], "a kept logo is not looked for again"
    assert broker._publisher_logo("", tmp_path) == "" and broker._publisher_logo("Hermes Inc", tmp_path) == ""


def test_what_passbook_itself_started_is_its_owners_and_nothing_else_is(machine):
    assert broker._linked_owner({"pid": 102}, "main", None) == "PassBook"
    assert broker._linked_owner({"pid": 100}, "main", None) == "", "the app is not above itself"
    for pid in (303, 501, 600):
        assert broker._linked_owner({"pid": pid}, "main", None) == ""


@pytest.mark.parametrize("operation", ["request", "spawn", "proxy", "chat_offer"])
def test_a_scan_approval_cannot_be_used_by_a_caller_naming_the_scan(machine, tmp_path, operation):
    access.open_session(duration="7d", keys=["ALPHA"], agent=access.SCAN_AGENT, root=tmp_path, workspace="main")
    for name in (access.SCAN_AGENT, access.SCAN_NAME):
        reply = _as(501, op=operation, app="passbook-stale", agent=name,
                    reason="find and update old copies of replaced keys on this device")
        assert reply["agent"] == access.unvouched(access.SCAN_AGENT)
        assert not access.session_covers("passbook-stale", "ALPHA", root=tmp_path,
                                         workspace="main", agent=reply["agent"])
    assert _as(303, op=operation, app="passbook-stale", agent=access.SCAN_AGENT)["agent"] == "claude-code"


def test_an_agent_with_no_signed_program_is_known_by_what_it_says(machine):
    assert _as(501, agent="hermes")["agent"] == "hermes"
    assert "agent" not in _as(501)


def test_it_is_only_looked_at_where_it_matters_and_can_be_stood_down(machine, monkeypatch):
    assert "agent" not in broker._with_true_agent({"op": "ping"}, {"pid": 303})
    monkeypatch.setenv("PASSBOOK_SIGNED_AGENTS", "off")
    assert "agent" not in _as(303)


def test_what_the_real_agent_was_allowed_is_not_what_a_borrowed_name_gets(tmp_path, monkeypatch):
    monkeypatch.setenv("HIVE_HOME", str(tmp_path))
    access.open_session(duration="1h", keys=["ALPHA"], agent="claude-code", root=tmp_path, workspace="main")
    assert access.session_covers("x", "ALPHA", root=tmp_path, workspace="main", agent="claude-code")
    assert access.session_covers("x", "ALPHA", root=tmp_path, workspace="main",
                                 agent=access.unvouched("claude-code")) is None


# ── the check itself ───────────────────────────────────────────────────────


@pytest.mark.skipif(sys.platform != "darwin", reason="code signatures are asked of macOS")
def test_the_system_is_really_asked_and_really_answers():
    """Until 2026-12-02 this said no for every process there is, the signed app included: the attribute that
    names the process was built in a way the system could not look up. launchd is Apple's own, always running."""
    assert peer.satisfies(1, "anchor apple") is True
    assert peer.satisfies(1, peer.PASSBOOK_APP) is False
    assert peer.satisfies(os.getpid(), peer.PASSBOOK_APP) is False
    assert peer.satisfies(999_999_999, "anchor apple") is False


def test_the_requirements_name_the_program_not_only_who_signed_it():
    """The app's interpreter carries the same team's signature and runs whatever it is handed."""
    for requirement in (peer.PASSBOOK_APP, peer.HIVEMINDOS_APP, *peer.AGENT_SIGNERS["claude-code"],
                        *peer.AGENT_SIGNERS["codex"]):
        assert requirement.startswith('identifier "') and "certificate leaf[subject.OU]" in requirement
    source = (Path(__file__).resolve().parents[1] / "src/passbook_broker.py").read_text(encoding="utf-8")
    assert "PASSBOOK_TEAM_ID" not in source, "a team read from the environment is one the caller can choose"
