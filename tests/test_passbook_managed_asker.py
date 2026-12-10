"""`passbook use` names the agent that asked, and says when PassBook could not prove it.

2026-12-11: a Claude Code session sent two `passbook use` requests with `agentName: "Claude Code"`, and the
owner's approval window and PassBook's record both said "Codex". The authorization path wrote `app: "codex"`
for every caller and drew the window and the record from that label alone. Liam: "Why did you ask me that as
Codex instead of Claude?" A window that misnames who is asking is asking the owner to approve someone else.

The name has two sources and the window keeps them apart. The broker can prove the agent from the signature of
the program the caller runs under (`passbook_broker._signed_agent_of`); that one is shown plainly. Anything the
caller says about itself (its runtime's variables, the request's `agentName`) is shown as "(not verified)". A
caller that names nobody is "A program on this computer", never Codex.

Which agent the operation is judged as does not change: the policy still sees the `codex` path (`agentId`).
"""
import json

import pytest

from test_passbook_integrations import PASSWORD, Installation, calls, operation, root  # noqa: F401
import passbook_broker as broker
import passbook_managed_cli as cli
import passbook_managed_store as storage
import passbook_signin_ask
import passbook_stamp


def owner(app, action, request_id, **body):
    return app.transport({"action": action, "body": {"requestId": request_id, **body}})


def ask(root, monkeypatch, request, *, signed=None, environ=None):
    """Send `request` through `passbook use` as the CLI would, approve it in the window, and return what the
    window showed and what PassBook wrote down."""
    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"API_KEY": "synthetic-test-key"}})["ok"]
    for name, value in (environ or {}).items():
        monkeypatch.setenv(name, value)
    # The broker's own socket handler is the only way in from outside, and it is where the signature is read.
    monkeypatch.setattr(broker, "_signed_agents_on", lambda: signed is not None)
    monkeypatch.setattr(broker, "_signed_agent_of", lambda pid: signed)
    monkeypatch.setattr(cli, "exchange", lambda envelope: broker._handle({"op": "managed", **envelope}, root,
                                                                        {"pid": 4242}))
    seen = {}

    def window(link):
        request_id = link.removeprefix("passbook://authorize?requestId=")
        seen["inspect"] = owner(host, "authorize-inspect", request_id)
        assert owner(host, "authorize-decide", request_id, decision="allow", workspace="main", background=False,
                     consent=True, password=PASSWORD,
                     operationDigest=seen["inspect"]["operationDigest"])["ok"]
        return True

    monkeypatch.setattr(passbook_signin_ask, "open_link", window)
    result = cli.authorize_use(request, 5)
    assert result["ok"], result
    rows = [json.loads(line) for line in passbook_stamp.proof_path(root).read_text().splitlines() if line.strip()]
    managed = [row for row in rows if str(row.get("reason", "")).startswith("managed request=")]
    return seen["inspect"]["request"], managed


def test_claude_code_proven_by_its_signature_is_shown_and_recorded_as_claude(root, monkeypatch, calls):
    shown, recorded = ask(root, monkeypatch, operation(agentName="Claude Code"), signed="claude-code")
    assert shown["asker"] == "Claude Code" and shown["askerVerified"] is True
    assert {row["op"] for row in recorded} == {"approve", "use"}
    assert all(row["reason"].endswith(" agent=claude-code") for row in recorded), recorded


def test_the_signature_wins_over_a_name_the_request_borrowed(root, monkeypatch, calls):
    shown, recorded = ask(root, monkeypatch, operation(agentName="Codex"), signed="claude-code")
    assert shown["asker"] == "Claude Code" and shown["askerVerified"] is True
    assert all(row["reason"].endswith(" agent=claude-code") for row in recorded)


def test_claude_code_by_its_own_word_is_claude_and_marked_unverified(root, monkeypatch, calls):
    shown, recorded = ask(root, monkeypatch, operation(agentName="Claude Code"))
    assert shown["asker"] == "Claude Code (not verified)" and shown["askerVerified"] is False
    assert all(row["reason"].endswith(" agent=claude-code unverified") for row in recorded), recorded


def test_the_runtime_variable_names_the_agent_over_a_copied_request(root, monkeypatch, calls):
    # CLAUDECODE is set by Claude Code for every command it runs; an `agentName` can be copied from an example.
    shown, _ = ask(root, monkeypatch, operation(agentName="Codex"), environ={"CLAUDECODE": "1"})
    assert shown["asker"] == "Claude Code (not verified)"


def test_codex_still_shows_as_codex(root, monkeypatch, calls):
    shown, recorded = ask(root, monkeypatch, operation(agentName="Codex"), signed="codex")
    assert shown["asker"] == "Codex" and shown["askerVerified"] is True
    assert all(row["reason"].endswith(" agent=codex") for row in recorded)
    shown, _ = ask(root, monkeypatch, operation(agentName="", agentId=""), environ={"CODEX_SANDBOX": "seatbelt"})
    assert shown["asker"] == "Codex (not verified)"


def test_a_caller_that_names_nobody_is_not_called_codex(root, monkeypatch, calls):
    request = {key: value for key, value in operation().items() if key not in {"agentName", "agentId"}}
    shown, recorded = ask(root, monkeypatch, request)
    assert shown["asker"] == "A program on this computer" and shown["askerVerified"] is False
    assert all(" agent=" not in row["reason"] for row in recorded), recorded


def test_only_the_broker_can_say_an_agent_was_proven(root, monkeypatch):
    # A request that writes the broker's field itself gets it dropped before the authorization reads it.
    host = Installation(root)
    monkeypatch.setattr(broker, "_signed_agents_on", lambda: False)
    envelope = host.envelope("authorize-begin", {"publicKey": host.public, "app": "codex",
                                                 "operation": operation(agentName="Claude Code")})
    begun = broker._handle({"op": "managed", **envelope, "vouchedAgent": "claude-code"}, root, {"pid": 4242})
    assert begun["ok"] and begun["request"]["askerVerified"] is False
    assert begun["request"]["asker"] == "Claude Code (not verified)"


def test_a_request_saved_before_the_fix_still_opens(root):
    host, client = Installation(root), Installation(root)
    assert host.connect(workspace="main")["ok"]
    begun = client.call("authorize-begin", {"publicKey": client.public, "app": "codex", "operation": operation()})
    request_id = begun["request"]["id"]
    with storage.Store(root).transaction() as tx:
        row = tx.get("authorize", request_id)
        row.pop("asker")
        tx.put("authorize", request_id, row)
    shown = owner(host, "authorize-inspect", request_id)
    assert shown["ok"] and shown["request"]["name"] == "Codex"
    assert shown["request"]["asker"] == "A program on this computer" and shown["request"]["askerVerified"] is False


@pytest.mark.parametrize("claimed, label", [("claude-code", "Claude Code (not verified)"),
                                            ("codex-mcp-client", "Codex (not verified)")])
def test_runtime_ids_read_as_their_names(root, monkeypatch, calls, claimed, label):
    shown, _ = ask(root, monkeypatch, operation(agentName=claimed))
    assert shown["asker"] == label
