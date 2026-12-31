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


# ── PassBook's own work, and its name ──────────────────────────────────────


@pytest.fixture
def desk(machine, tmp_path, monkeypatch):
    """A service of the signed app's own, a store with three keys, and an owner who says no to every card."""
    monkeypatch.setenv("HIVE_HOME", str(tmp_path))
    team = peer.requirement_for_team(peer.PASSBOOK_TEAM)
    monkeypatch.setattr(peer, "satisfies", lambda pid, requirement: (
        pid == os.getpid() if requirement == team else SIGNED.get(int(pid or 0)) == requirement))
    (tmp_path / ".env").write_text("ASKED=synthetic-asked\nNEVER=synthetic-never\nBOUND=synthetic-bound\n")
    policy = access.read_policy(tmp_path)
    policy["apps"] = {"*": {"keys": {"ASKED": {"mode": "ask"}, "NEVER": {"mode": "never"}}}}
    access.set_guard("BOUND", policy, commands=["wrangler deploy*"])
    access.write_policy(policy, tmp_path)
    cards: list[tuple[str, list[str]]] = []
    monkeypatch.setattr(broker, "_queue", lambda app, keys, *a, **k: cards.append((app, sorted(keys))) or ("id", None))
    monkeypatch.setattr(broker, "_await_decision", lambda request_id, event: "deny")

    def ask(pid, op="request", **said):
        return broker._handle(_as(pid, **{"op": op, "app": "passbook-app", "reason": "read service balances",
                                          "workspace": "main", "command": [sys.executable, "-c", "pass"], **said}),
                              tmp_path, caller={"pid": pid, "status": "verified"})
    ask.cards = cards
    return ask


@pytest.mark.parametrize("operation", ["request", "spawn"])
def test_passbook_never_asks_for_its_own_work_and_never_is_still_never(desk, operation):
    """Liam, 2027-01-01: "passbook is the source, so it should just use it. It shouldn't be asking"."""
    said = desk(101, operation, keys=["ASKED", "NEVER"])
    assert desk.cards == [] and said["denied"] == ["NEVER"]
    assert desk(101, "spawn", keys=["BOUND"])["denied"] == [] and desk.cards == [], "nor about its own command"


def test_showing_a_key_in_the_window_is_not_passbooks_own_work(desk):
    desk(101, "spawn", keys=["ASKED"], reason="ran passbook-app")
    assert desk.cards == [("passbook-app", ["ASKED"])], "the card is where its owner proves who they are"


def test_what_counts_as_own_work_is_what_the_command_line_says():
    import inspect
    import passbook_alerts
    import passbook_cli as cli
    import passbook_github
    import passbook_oauth
    named = {cli.BALANCES_REASON, cli.ACCOUNT_REASON, cli.STALE_REASON, cli.PING_REASON, passbook_alerts.REASON}
    said = {inspect.getsource(cli._github_token): "use the GitHub connection",
            inspect.getsource(passbook_github.broker_transport): "GitHub secrets",
            inspect.getsource(passbook_oauth._client_secret): "client secret"}
    assert all(f'"{reason}"' in source for source, reason in said.items())
    assert broker.OWN_WORK == named | set(said.values())
    assert 'reason=f"sign-in {' in inspect.getsource(passbook_oauth.token_values) and broker.OWN_WORK_ON == ("sign-in ",)


@pytest.mark.parametrize("reason", ["send balance alerts", "use the GitHub connection", "client secret",
                                    "sign-in google-work", "tell your phone a request is waiting"])
def test_no_feature_of_passbooks_asks_for_the_key_it_was_given(desk, reason):
    """Liam, 2027-01-01: "it should just work automatically. It shouldn't be asking itself for permission"."""
    assert "ASKED" in desk(101, app="passbook-oauth", keys=["ASKED"], reason=reason)["granted"] and not desk.cards
    desk(501, app="my-tool", keys=["ASKED"], reason=reason)
    assert desk.cards == [("my-tool", ["ASKED"])], "the reason alone is only a claim"


@pytest.mark.parametrize("reason", ["keep a linked machine current", "back up to the relay", "export to keys.pbk",
                                    "push ASKED to the services that hold it"])
def test_a_copy_that_leaves_passbook_still_follows_ask(desk, reason):
    desk(101, app="passbook-link", keys=["ASKED"], reason=reason)
    assert desk.cards == [("passbook-link", ["ASKED"])]


def test_a_command_the_window_ran_is_not_passbook(desk):
    """The window's Rotate runs the commands attached to a key's services, and an agent can attach one."""
    assert desk(102, keys=["ASKED"])["why"] == {"ASKED": broker.BORROWED_NAME} and not desk.cards
    desk(102, app="passbook-alerts", keys=["ASKED"])
    assert desk.cards == [("passbook-alerts", ["ASKED"])]


def test_the_services_own_jobs_are_passbook_while_they_run(desk, tmp_path, monkeypatch):
    """The hourly reading for alerts and the phone's ping are started by the service, which the system starts, so
    the app is not above them. A connected store asked for every key they read."""
    slow = tmp_path / "passbook_cli.py"
    slow.write_text("import sys\nsys.stdin.read()\nimport time\ntime.sleep(60)\n")
    monkeypatch.setattr(broker, "__file__", str(tmp_path / "passbook_broker.py"))
    monkeypatch.setenv("CLAUDECODE", "1")
    child = broker._start_own(["balances", "--json", "--app", "passbook-alerts"], tmp_path)
    try:
        caller = {"pid": child.pid}
        assert broker._linked_owner(caller, "main", tmp_path) == "PassBook"
        for reason in ("read service balances", "tell your phone a request is waiting"):
            said = desk(child.pid, app="passbook-alerts", keys=["ASKED", "NEVER"], reason=reason)
            assert list(said["granted"]) == ["ASKED"] and said["denied"] == ["NEVER"] and not desk.cards
    finally:
        child.kill()
        child.wait()
    assert broker._linked_owner(caller, "main", tmp_path) == "", "its number means nothing once it has ended"


@pytest.mark.parametrize("operation", ["request", "spawn", "proxy", "chat_offer"])
@pytest.mark.parametrize("name", ["passbook-app", "PassBook", "PassBook.app", "Pass Book"])
def test_nothing_else_can_put_up_a_card_in_passbooks_name(desk, operation, name):
    """The same: "it's going to make people think that someone's trying to imitate the passbook"."""
    for pid in (501, 600, 202):
        said = desk(pid, operation, app=name, keys=["ASKED"], url="https://example.com/")
        assert desk.cards == [] and said["denied"] == ["ASKED"] and not said.get("granted")
        assert said["why"] == {"ASKED": broker.BORROWED_NAME}
    said = desk(501, operation, app="tool", agent=name, keys=["ASKED"], url="https://example.com/")
    assert desk.cards == [] and said["denied"] == ["ASKED"], "nor as an agent called PassBook"


def test_a_streamed_run_in_passbooks_name_is_refused_too(desk, tmp_path):
    import json
    sent: list[dict] = []

    class Line:
        def sendall(self, raw):
            sent.append(json.loads(raw))
    broker._spawn_streaming({"op": "spawn", "stream": True, "app": "passbook-app", "keys": ["ASKED"],
                             "command": ["true"]}, tmp_path, {"pid": 501}, Line())
    assert [frame["t"] for frame in sent] == ["end"] and sent[0]["error"] == broker.BORROWED_NAME and not desk.cards


def test_the_name_is_judged_only_where_it_can_be(desk, monkeypatch):
    """Other names still ask; a child this service started keeps its name; a build of somebody else's asks as before."""
    desk(501, app="my-tool", keys=["ASKED"])
    assert desk.cards == [("my-tool", ["ASKED"])]
    assert not broker._borrows_our_name({"app": "passbook-app"}, {"pid": 101})
    monkeypatch.setattr(broker, "_placed", lambda payload: {"app": "my-tool", "keys": ["ASKED"]})
    assert broker._borrows_our_name({"app": "passbook-app"}, {"pid": 501}), "started for somebody else"
    monkeypatch.setattr(broker, "_placed", lambda payload: {"app": "passbook-app", "keys": ["ASKED"]})
    assert not broker._borrows_our_name({"app": "passbook-app"}, {"pid": 501})
    monkeypatch.setattr(broker, "_placed", lambda payload: None)
    assert broker._borrows_our_name({"app": "passbook-app"}, {"pid": 501})
    monkeypatch.setattr(peer, "satisfies", lambda pid, requirement: False)
    assert not broker._borrows_our_name({"app": "passbook-app"}, {"pid": 501})


@pytest.mark.skipif(sys.platform != "darwin", reason="asks the macOS kernel")
def test_the_process_list_starts_no_program_on_a_mac_and_agrees_with_ps(monkeypatch):
    import subprocess
    child = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
    try:
        listed = subprocess.run(["/bin/ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True).stdout
        ps = {int(line.split()[0]): int(line.split()[1]) for line in listed.splitlines()}
        monkeypatch.setattr(lineage.subprocess, "run", lambda *a, **k: pytest.fail("started a program"))
        found = lineage.table()
        assert found[child.pid] == os.getpid() and found[os.getpid()] == os.getppid()
        assert all(found[pid] == ps[pid] for pid in lineage.chain(os.getpid(), ps))
    finally:
        child.communicate(b"\n")
