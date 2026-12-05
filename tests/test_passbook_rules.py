# SPDX-License-Identifier: Apache-2.0
"""The rules a signed-in broker enforces can be changed only by the vault's owner."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook  # noqa: E402
import passbook_access as access  # noqa: E402
import passbook_broker  # noqa: E402
import passbook_rules as rules  # noqa: E402
import passbook_vault as vault  # noqa: E402
from _platform import broker_marker  # noqa: E402

PASSWORD = "a properly long vault password"
KEY = b"k" * 32


# ── the format, with no machine underneath it ──────────────────────────────


def test_a_sealed_copy_opens_only_under_the_key_that_sealed_it(tmp_path):
    policy = {"version": 3, "default": {"mode": "ask"}, "apps": {}, "keys": {}, "groups": {}}
    rules.write_sealed(tmp_path, policy, KEY)
    assert rules.open_sealed(tmp_path, KEY) == policy
    assert rules.open_sealed(tmp_path, b"another key, 32 bytes long.....") is None
    held = json.loads(rules.seal_path(tmp_path).read_text())
    held["policy"]["default"]["mode"] = "always"          # edited by hand, MAC left as it was
    rules.seal_path(tmp_path).write_text(json.dumps(held))
    assert rules.open_sealed(tmp_path, KEY) is None
    rules.seal_path(tmp_path).unlink()
    assert rules.open_sealed(tmp_path, KEY) is None


def test_a_waiting_change_is_said_as_what_it_changes_and_holds_no_value():
    before = {"default": {"mode": "ask"}, "reads": "sealed", "guards": {"STRIPE_KEY": {"destinations": ["api.stripe.com"]}},
              "apps": {"agent": {"default": {"mode": "ask"}}}}
    after = {"default": {"mode": "always"}, "reads": "open", "guards": {},
             "apps": {"agent": {"default": {"mode": "always"}}}}
    said = rules.changes(before, after)
    assert "Every app: ask me first → use it without asking" in said
    assert "Reading values: only into commands PassBook runs → apps may read values" in said
    assert "STRIPE_KEY, sites it may be sent to: api.stripe.com → none" in said
    assert "agent: ask me first → use it without asking" in said
    assert rules.changes({"chat": "once"}, {"chat": "off"}) == ["Answering in an agent's chat: in the chat → never"]
    assert rules.changes(before, before) == []


# ── a real vault and a real broker, with the check on ──────────────────────


@pytest.fixture
def sealed(tmp_path, monkeypatch):
    """A sealed store with one key agents must ask for, a broker over it, signed in, and the check ON."""
    home = tmp_path / "hive"
    monkeypatch.setenv("HIVE_HOME", str(home))
    for leaked in ("HIVE_ENV_FILES", "APP_SANDBOX_CONTAINER_ID", "HIVE_WORKSPACE", "HIVE_WORKSPACE_ID",
                   "PASSBOOK_RULES_CHECK"):
        monkeypatch.delenv(leaked, raising=False)
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", "2")
    monkeypatch.setenv("PASSBOOK_NO_NOTIFY", "1")
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    monkeypatch.setattr(access, "_WROTE", set())
    passbook.ensure(app="test")
    passbook.set_values({"ALPHA": "a-value"})
    profile = vault.create_profile("Owner", password=PASSWORD, root=home)["id"]
    dek = vault.unlock_with_password(profile, PASSWORD, root=home)
    vault.seal_store(dek, profile_id=profile, root=home)
    access.write_policy({"default": {"mode": "always"}, "apps": {"agent": {"default": {"mode": "never"}}}})
    monkeypatch.setattr(access, "_WROTE", set())
    started = passbook_broker.start()
    if not started.get("ok"):
        pytest.skip(f"the broker would not start here: {started.get('detail')}")
    try:
        assert passbook_broker.signin(password=PASSWORD, root=home).get("ok")
        yield home
    finally:
        passbook_broker.stop()


def _ask(**payload):
    return passbook_broker._ask({"op": "rules", **payload}, timeout=20) or {}


def _agent_reads() -> dict:
    return passbook_broker._ask({"op": "request", "app": "agent", "keys": ["ALPHA"]}, timeout=20) or {}


@broker_marker()
def test_rewriting_the_policy_file_changes_nothing_that_is_enforced(sealed):
    """The hole: the policy is a file every program running as the owner can write, and the broker read it
    afresh for each request. An agent refused a key set its own rule to `always`, or deleted the file (which
    reads as "allow everything"), and asked again."""
    assert _agent_reads()["denied"] == ["ALPHA"]

    access.write_policy({"default": {"mode": "always"}, "apps": {}})          # the rule against it, removed
    assert _agent_reads()["denied"] == ["ALPHA"], "a rewritten file was obeyed"
    access.policy_path().unlink()                                              # "allow everything"
    assert _agent_reads()["denied"] == ["ALPHA"], "a deleted file was obeyed"
    rules.seal_path(sealed).unlink()                                           # and the sealed copy itself
    assert _agent_reads()["denied"] == ["ALPHA"], "the broker holds the rules it enforces"


@broker_marker()
def test_a_change_waits_for_the_owner_and_is_put_in_force_only_with_proof(sealed):
    access.write_policy({"default": {"mode": "always"}, "apps": {}})
    waiting = _ask(step="status")
    assert waiting["sealed"] and waiting["pending"]
    assert "agent: never → the usual" in waiting["changes"]

    # Nothing the caller says about itself is proof: not a name, not "the owner", not an empty password.
    # Nor is "Touch ID was done": this test is not the signed PassBook app's child, so the broker does not take it.
    for claim in ({}, {"by": "owner"}, {"app": "passbook-app"}, {"password": ""}, {"password": "a guess"},
                  {"ticket": "made-up"}, {"window": True}, {"window": True, "by": "PassBook window"}):
        refused = _ask(step="accept", **claim)
        assert refused.get("ok") is False and refused["code"] == "owner-required", claim
    assert _agent_reads()["denied"] == ["ALPHA"]

    done = _ask(step="accept", password=PASSWORD)
    assert done["ok"] and done["changed"]
    assert _agent_reads().get("granted", {}).get("ALPHA") == "a-value"
    assert not _ask(step="status")["pending"]


@broker_marker()
def test_a_ticket_stands_in_for_the_password_and_is_given_only_after_proof(sealed):
    assert _ask(step="ticket").get("code") == "owner-required"
    ticket = _ask(step="ticket", password=PASSWORD)["ticket"]
    access.write_policy({"default": {"mode": "always"}, "apps": {}})
    assert _ask(step="accept", ticket=ticket)["changed"] is True
    # A sign-in by password is proof too, and can return one. A device sign-in is not, and cannot.
    again = passbook_broker._ask({"op": "signin", "password": PASSWORD, "want_ticket": True}, timeout=30)
    assert again["ok"] and again.get("ticket")
    # Locking forgets every ticket with the key.
    passbook_broker.signout()
    assert _ask(step="accept", ticket=ticket).get("code") == "not-sealed"


@broker_marker()
def test_an_answer_for_one_change_does_not_put_a_later_one_in_force(sealed):
    """The owner is shown one change and types the password. If the file is rewritten in between, what they
    approved is not what is there."""
    access.write_policy({"default": {"mode": "always"}, "apps": {"agent": {"default": {"mode": "ask"}}}})
    shown = _ask(step="status")["digest"]
    access.write_policy({"default": {"mode": "always"}, "apps": {}})
    late = _ask(step="accept", password=PASSWORD, expect=shown)
    assert late.get("ok") is False and late["code"] == "changed"
    assert _agent_reads()["denied"] == ["ALPHA"]


@broker_marker()
def test_discarding_puts_the_file_back_and_needs_no_proof(sealed):
    access.write_policy({"default": {"mode": "always"}, "apps": {}})
    assert _ask(step="discard")["discarded"] is True
    assert not _ask(step="status")["pending"]
    assert access.read_policy_file()["apps"]["agent"]["default"]["mode"] == "never"


@broker_marker()
def test_a_command_reads_the_rules_in_force_not_a_waiting_change(sealed, monkeypatch):
    """So the next command starts from the rules, not from somebody else's proposal, and cannot carry it along."""
    access.write_policy({"default": {"mode": "always"}, "apps": {}})          # an agent's proposal, waiting
    monkeypatch.setattr(access, "_WROTE", set())                               # ... made by another process
    assert access.read_policy()["apps"]["agent"]["default"]["mode"] == "never"
    assert access.read_policy_file()["apps"] == {}


@broker_marker()
def test_a_standing_approval_the_broker_did_not_write_is_not_one(sealed):
    """`passbook-sessions.json` is a file too. One appended row was an approval nobody gave."""
    forged = {"id": "feedfacecafe", "started": "2026-01-01T00:00:00Z", "expires": "2099-01-01T00:00:00Z",
              "duration_seconds": 10 ** 9, "keys": [], "app": "", "workspace": "main", "reason": "", "approved_by": "owner"}
    access.sessions_path().write_text(json.dumps({"version": 3, "sessions": [forged]}))
    assert _agent_reads()["denied"] == ["ALPHA"], "a row nobody approved opened the door"
    assert (passbook_broker._ask({"op": "status"}, timeout=10) or {}).get("sessions") == []


@broker_marker()
def test_what_a_fresh_sign_in_does_with_a_missing_sealed_copy_is_written_down(sealed):
    """The stated limit: with the sealed copy gone, the next sign-in takes the file as the rules. It cannot tell
    a first run from a removed copy, so it says which happened, where the owner reads what happened."""
    import passbook_stamp

    first = [row for row in passbook_stamp.read_stamps(limit=50, root=sealed) if row.get("app") == "passbook-rules"]
    assert first and "no sealed copy yet" in first[0]["reason"]
    passbook_broker.signout()
    rules.seal_path(sealed).write_text("{}")
    access.write_policy({"default": {"mode": "always"}, "apps": {}})
    answer = passbook_broker._ask({"op": "signin", "password": PASSWORD}, timeout=30)
    assert answer["rules"]["note"] == "replaced"
    rows = [row["reason"] for row in passbook_stamp.read_stamps(limit=50, root=sealed) if row.get("app") == "passbook-rules"]
    assert any("unreadable or not this vault's" in reason for reason in rows)


# ── the commands a person, an agent and the window run ─────────────────────


def test_touch_id_is_proof_only_from_the_passbook_apps_own_child(monkeypatch):
    """The window asks for Touch ID and then runs `policy --accept --touch-id`. The broker cannot see the prompt,
    so what it checks is where the command came from, as for a standing approval given in the window: the system
    saying the caller is the signed app's child. Any other answer, or none, is a refusal."""
    seen = []

    def through(answerer, parties, said_agent):
        seen.append(answerer)
        return verdict

    monkeypatch.setattr(passbook_broker, "_answered_through", through)
    caller = {"pid": 4242}
    verdict = "PassBook window"
    assert passbook_broker._owner_proof({"window": True}, None, caller) == ("Touch ID in the PassBook window", "")
    assert seen == [caller]
    for verdict in ("", "HivemindOS", None):
        how, why = passbook_broker._owner_proof({"window": True}, None, caller)
        assert how == "" and "PassBook's own window" in why, verdict
    verdict = "PassBook window"
    # No caller to ask about is no proof, whatever the system would have said.
    assert passbook_broker._owner_proof({"window": True}, None, None)[0] == ""
    assert passbook_broker._owner_proof({"window": True}, None, {})[0] == ""


def _cli(*argv: str, stdin: str = "", monkeypatch=None) -> int:
    import io

    import passbook_cli

    if monkeypatch is not None:
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    return passbook_cli.main(list(argv))


@broker_marker()
def test_a_command_run_with_no_terminal_saves_its_change_and_says_it_is_waiting(sealed, monkeypatch, capsys):
    """An agent, a script, the window's own call. The command works as before and the change is saved; what
    it cannot do is put it in force. The line starting `@rules-pending` is the one the window reads."""
    assert _cli("policy", "--app", "agent", "--mode", "always", monkeypatch=monkeypatch) == 0
    said = capsys.readouterr()
    assert "@rules-pending " in said.err and "waiting for the owner" in said.err
    assert "@rules-pending" not in said.out, "stdout may be JSON somebody is parsing"
    assert _agent_reads()["denied"] == ["ALPHA"]

    # Without proof, accepting is refused, as data and with the reason.
    assert _cli("policy", "--accept", "--json", monkeypatch=monkeypatch) == 1
    refused = json.loads(capsys.readouterr().out)
    assert refused["code"] == "owner-required" and refused["changes"]

    # The window's way: the password on stdin, and a ticket back for the next few minutes.
    assert _cli("policy", "--accept", "--password-stdin", "--want-ticket", "--json",
                stdin=PASSWORD + "\n", monkeypatch=monkeypatch) == 0
    done = json.loads(capsys.readouterr().out)
    assert done["changed"] is True and done["ticket"]
    assert _agent_reads().get("granted", {}).get("ALPHA") == "a-value"

    # And the ticket puts the next change in force with no password.
    monkeypatch.setattr(access, "_WROTE", set())
    assert _cli("policy", "--app", "agent", "--mode", "never", monkeypatch=monkeypatch) == 0
    capsys.readouterr()
    assert _cli("policy", "--accept", "--ticket-stdin", "--json", stdin=done["ticket"] + "\n",
                monkeypatch=monkeypatch) == 0
    assert _agent_reads()["denied"] == ["ALPHA"]


@broker_marker()
def test_discard_is_one_command_and_state_says_what_is_waiting(sealed, monkeypatch, capsys):
    import passbook_cli

    assert _cli("policy", "--app", "agent", "--mode", "always", monkeypatch=monkeypatch) == 0
    waiting = passbook_cli.machine_state()["access"]["rules"]
    assert waiting["sealed"] and waiting["pending"]
    assert any(line.startswith("agent: ") for line in waiting["changes"])
    capsys.readouterr()
    assert _cli("policy", "--discard", monkeypatch=monkeypatch) == 0
    assert "Discarded" in capsys.readouterr().out
    assert passbook_cli.machine_state()["access"]["rules"]["pending"] is False
    assert _agent_reads()["denied"] == ["ALPHA"]


@broker_marker()
def test_a_passkey_approves_from_the_command_line_and_a_claim_of_touch_id_does_not(sealed, monkeypatch, capsys):
    """`policy --accept --passkey ID` takes the PRF secret on stdin, as `signin --passkey` does, and the broker
    opens the vault with it. `--touch-id` is the app's to say: from anything else it is refused."""
    import base64
    import os

    profile = vault.active_profile_id(root=sealed)
    dek = vault.unlock_with_password(profile, PASSWORD, root=sealed)
    prf = os.urandom(32)
    vault.add_passkey_factor(profile, dek=dek, credential_id="cred-rules", prf_secret=prf, root=sealed)
    encode = lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("=")  # noqa: E731

    assert _cli("policy", "--app", "agent", "--mode", "always", monkeypatch=monkeypatch) == 0
    capsys.readouterr()

    assert _cli("policy", "--accept", "--touch-id", "--json", monkeypatch=monkeypatch) == 1
    refused = json.loads(capsys.readouterr().out)
    assert refused["code"] == "owner-required" and "PassBook's own window" in refused["error"]

    assert _cli("policy", "--accept", "--passkey", "cred-rules", "--json", stdin="\n", monkeypatch=monkeypatch) == 1
    assert "No PRF secret" in json.loads(capsys.readouterr().out)["error"]
    for credential, secret in (("cred-rules", encode(os.urandom(32))), ("another-cred", encode(prf))):
        assert _cli("policy", "--accept", "--passkey", credential, "--json", stdin=secret + "\n",
                    monkeypatch=monkeypatch) == 1
        assert json.loads(capsys.readouterr().out)["code"] == "owner-required", credential
    assert _agent_reads()["denied"] == ["ALPHA"]

    assert _cli("policy", "--accept", "--passkey", "cred-rules", "--want-ticket", "--json", stdin=encode(prf) + "\n",
                monkeypatch=monkeypatch) == 0
    done = json.loads(capsys.readouterr().out)
    assert done["changed"] is True and done["ticket"]
    assert _agent_reads().get("granted", {}).get("ALPHA") == "a-value"
