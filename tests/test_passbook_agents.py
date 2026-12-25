# SPDX-License-Identifier: Apache-2.0
"""Give an agent access: pairing any agent with PassBook so it uses keys it never sees (passbook_agents.py).

The end-to-end tests run the real relay code (relay/src, served by relay/scripts/serve-local.ts over an
in-memory database) with PassBook and the agent in separate homes, the way they run on two machines.
"""
from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook  # noqa: E402
import passbook_link  # noqa: E402

pytestmark = pytest.mark.skipif(not passbook_link.available(), reason="pairing needs the `cryptography` package")

import passbook_access as access  # noqa: E402
import passbook_agent_client as client  # noqa: E402
import passbook_agents as pa  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


# ── the pieces ─────────────────────────────────────────────────────────────


def test_both_sides_derive_one_number_and_passbook_offers_it_among_three():
    seen = set()
    for index in range(200):
        args = (f"id{index}", "did:a", "sealA", "did:o", "sealO", f"na{index}", f"no{index}")
        number, choices = pa.number_of(*args)
        assert number in choices and len(set(choices)) == 3
        assert all(10 <= choice <= 99 for choice in choices)
        assert pa.number_of(*args) == (number, choices)
        seen.add(choices.index(number))
    assert seen == {0, 1, 2}, "the right number is not always in the same place"


def test_a_box_opens_only_for_its_recipient_and_only_from_its_signer(tmp_path):
    alice, bob, mallory = (passbook_link.identity(root=tmp_path / name) for name in ("a", "b", "m"))
    seal = lambda who: pa.b64(who["seal_public"])  # noqa: E731
    box = pa.seal_box({"kind": "use", "x": 1}, sign_private=alice["_sign_private"], from_did=alice["did"],
                      to_did=bob["did"], to_seal=seal(bob), rid="r1")
    opened = pa.open_box(box, seal_private=bob["_seal_private"], my_seal=seal(bob), from_did=alice["did"],
                         to_did=bob["did"], rid="r1")
    assert opened == {"kind": "use", "x": 1}
    with pytest.raises(pa.AgentError):  # another request id: a box cannot be moved to another request
        pa.open_box(box, seal_private=bob["_seal_private"], my_seal=seal(bob), from_did=alice["did"],
                    to_did=bob["did"], rid="r2")
    with pytest.raises(pa.AgentError):  # nobody else opens it
        pa.open_box(box, seal_private=mallory["_seal_private"], my_seal=seal(mallory), from_did=alice["did"],
                    to_did=mallory["did"], rid="r1")
    forged = pa.seal_box({"kind": "use"}, sign_private=mallory["_sign_private"], from_did=mallory["did"],
                         to_did=bob["did"], to_seal=seal(bob), rid="r1")
    with pytest.raises(pa.AgentError):  # sealed to bob by mallory, claiming to be alice
        pa.open_box(forged, seal_private=bob["_seal_private"], my_seal=seal(bob), from_did=alice["did"],
                    to_did=bob["did"], rid="r1")


def test_a_code_carries_its_relay_only_when_it_is_not_the_default():
    secret = os.urandom(16)
    default = pa.default_relay()
    plain = pa.make_code("A" * 22, secret, default, default)
    assert plain.count(".") == 2 and pa.parse_code(plain) == ("A" * 22, secret, "")
    other = pa.make_code("A" * 22, secret, "https://relay.example.com", default)
    assert pa.parse_code(other)[2] == "https://relay.example.com"
    assert pa.parse_code(pa.make_code("A" * 22, secret, "http://127.0.0.1:8787", default))[2] == "http://127.0.0.1:8787"
    for bad in ("pbj1.x", "pba1.short.code", pa.make_code("A" * 22, secret, "http://relay.example.com", default),
                pa.make_code("A" * 22, secret, "https://relay.example.com/path", default)):
        with pytest.raises(pa.AgentError):
            pa.parse_code(bad)


def test_a_paired_agent_is_named_as_such_and_a_claimed_one_is_not_verified():
    assert access.agent_label("paired Claude Duet") == "Claude Duet (paired agent)"
    assert access.agent_label(access.unvouched("paired Claude Duet")) == "paired Claude Duet (not verified)"


# ── end to end, over the real relay ────────────────────────────────────────


def _node_ok() -> bool:
    node = shutil.which("node")
    if not node:
        return False
    version = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip().lstrip("v")
    major, minor = (int(part) for part in version.split(".")[:2])
    return (major, minor) >= (23, 6)


@pytest.fixture(scope="module")
def relay():
    if not _node_ok():
        pytest.skip("the relay's tests need Node 23.6 or newer")
    process = subprocess.Popen(["node", str(REPO / "relay" / "scripts" / "serve-local.ts"), "0"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = process.stdout.readline()
    match = re.match(r"listening (\d+)", line)
    if not match:
        process.kill()
        pytest.fail("the local relay did not start: " + line + process.stderr.read())
    yield f"http://127.0.0.1:{match.group(1)}"
    process.kill()
    process.wait()


@pytest.fixture
def world(tmp_path, monkeypatch, relay):
    owner, agent = tmp_path / "owner", tmp_path / "agent"
    owner.mkdir()
    monkeypatch.setenv("PASSBOOK_WEB_RELAYS", relay)
    monkeypatch.setenv("PASSBOOK_MACHINE_RELAY", relay)
    monkeypatch.setenv("HIVE_HOME", str(owner))
    monkeypatch.setenv(client.HOME_ENV, str(agent))
    monkeypatch.setattr(client, "POLL", 0.05)
    passbook.set_values({"OPENAI_API_KEY": "sk-owner-secret-1", "ANTHROPIC_API_KEY": "sk-ant-secret-2"},
                        overwrite=True)
    return {"owner": owner, "agent": agent, "relay": relay}


def _pair_until_matching(code: str, name: str = "Claude Duet"):
    result: dict = {}

    def run():
        try:
            result["answer"] = client.pair(code, name=name, wait=30)
        except pa.AgentError as error:
            result["error"] = error

    thread = threading.Thread(target=run)
    thread.start()
    return thread, result


def _poll_owner(invite_id: str, until: set[str], seconds: float = 20) -> dict:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        seen = pa.invite_status(invite_id)
        if seen["status"] in until:
            return seen
        time.sleep(0.05)
    raise AssertionError(f"pairing never reached {until}: {seen}")


def _paired(world, keys="all"):
    made = pa.invite(keys=keys)
    assert made["code"] in made["message"] and made["code"].startswith("pba1.")
    thread, result = _pair_until_matching(made["code"])
    seen = _poll_owner(made["inviteId"], {"matching"})
    thread.join(30)
    assert result["answer"]["number"] in seen["choices"]
    assert seen["agentName"] == "Claude Duet"
    return made, result["answer"], seen


def test_an_agent_pairs_on_the_right_number_and_never_holds_a_key(world):
    made, said, seen = _paired(world)
    assert said["state"] == "waiting-for-owner"
    assert client.wait(0)["state"] == "waiting-for-owner"

    answer = pa.approve(made["inviteId"], said["number"])
    assert answer["agent"]["name"] == "Claude Duet"
    assert [row["name"] for row in pa.agents()] == ["Claude Duet"]

    connected = client.wait(5)
    assert connected["state"] == "connected"
    assert connected["keys"] == ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]
    for path in world["agent"].rglob("*"):
        if path.is_file():
            text = path.read_text(errors="replace")
            assert "sk-owner-secret-1" not in text and "sk-ant-secret-2" not in text


def test_a_wrong_number_ends_the_pairing(world):
    made, said, seen = _paired(world)
    wrong = next(choice for choice in seen["choices"] if choice != said["number"])
    with pytest.raises(pa.AgentError) as refused:
        pa.approve(made["inviteId"], wrong)
    assert refused.value.code == "wrong-number"
    assert client.wait(2)["state"] == "declined"
    assert pa.agents() == []
    with pytest.raises(pa.AgentError):  # and the code is spent
        client.pair(made["code"], wait=1)


def test_one_wrong_tap_ends_it_before_any_touch_id(world):
    made, said, seen = _paired(world)
    wrong = next(choice for choice in seen["choices"] if choice != said["number"])
    assert pa.check(made["inviteId"], wrong) == {"ok": True, "match": False}
    assert client.wait(2)["state"] == "declined"
    with pytest.raises(pa.AgentError):  # nothing left to approve, even with the right number
        pa.approve(made["inviteId"], said["number"])


def test_the_right_tap_is_checked_and_then_still_needs_approving(world):
    made, said, _ = _paired(world)
    assert pa.check(made["inviteId"], said["number"]) == {"ok": True, "match": True}
    assert pa.agents() == [] and client.wait(0)["state"] == "waiting-for-owner"
    pa.approve(made["inviteId"], said["number"])
    assert client.wait(5)["state"] == "connected"


def test_a_code_with_the_wrong_secret_never_reaches_the_number(world):
    made = pa.invite()
    invite_id, secret, relay = pa.parse_code(made["code"])
    forged = pa.make_code(invite_id, os.urandom(16), relay or world["relay"], pa.default_relay())
    thread, result = _pair_until_matching(forged)
    seen = _poll_owner(made["inviteId"], {"declined"})
    thread.join(30)
    assert "had not read your message" in seen["error"]
    assert "error" in result


def _send_and_answer(request, *, use, wait=20):
    """The agent sends `request` on its own thread; PassBook's service collects and answers it here."""
    result: dict = {}
    thread = threading.Thread(target=lambda: result.setdefault("answer", client.use(request, wait_seconds=wait)))
    thread.start()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and not pa.collect(use=use, run_async=False):
        time.sleep(0.05)
    thread.join(30)
    return result["answer"]


def test_a_request_goes_sealed_and_runs_as_passbook_use_with_the_agents_name(world):
    made, said, _ = _paired(world)
    pa.approve(made["inviteId"], said["number"])
    client.wait(5)
    calls = []

    def use(operation, wait, *, vouched, root):
        calls.append((operation, vouched))
        return {"ok": True, "result": {"status": 200, "body": '{"id":"chatcmpl-1"}'}, "request": {"id": "x" * 32}}

    answer = _send_and_answer({"method": "POST", "url": "https://api.openai.com/v1/chat/completions",
                               "headers": {"Authorization": "Bearer {{OPENAI_API_KEY}}"},
                               "body": {"model": "gpt"}, "reason": "summarise the notes"}, use=use)
    assert answer == {"ok": True, "result": {"status": 200, "body": '{"id":"chatcmpl-1"}'}}
    operation, vouched = calls[0]
    name = access.paired_agent("Claude Duet", pa.agents()[0]["did"])
    assert vouched == name and operation["agentName"] == name
    assert operation["keys"] == ["OPENAI_API_KEY"]
    assert operation["parameters"]["headers"] == {"Authorization": "Bearer {{OPENAI_API_KEY}}"}
    assert operation["destination"] == "https://api.openai.com/v1/chat/completions"
    assert pa.collect(use=use, run_async=False) == 0, "an answered request is not handed out again"
    assert pa.agents()[0]["lastUsed"]


def test_an_agent_given_some_keys_cannot_use_another(world):
    made, said, _ = _paired(world, keys=["OPENAI_API_KEY"])
    pa.approve(made["inviteId"], said["number"])
    assert client.wait(5)["keys"] == ["OPENAI_API_KEY"]
    answer = _send_and_answer({"url": "https://api.anthropic.com/v1/messages",
                               "headers": {"x-api-key": "{{ANTHROPIC_API_KEY}}"}, "reason": "x"},
                              use=lambda *a, **k: pytest.fail("a key it was not given must not be asked about"))
    assert answer["ok"] is False and answer["code"] == "not-shared"


def test_ending_an_agent_closes_its_mailbox(world):
    made, said, _ = _paired(world)
    agent = pa.approve(made["inviteId"], said["number"])["agent"]
    client.wait(5)
    assert pa.end(agent["did"])["ended"] is True
    answer = client.use({"url": "https://api.openai.com/v1/models",
                         "headers": {"Authorization": "Bearer {{OPENAI_API_KEY}}"}, "reason": "x"}, wait_seconds=1)
    assert answer["state"] == "ended"


@pytest.mark.skipif(sys.platform != "darwin", reason="the window's signature is checked on macOS")
def test_an_agent_cannot_approve_its_own_pairing_from_a_shell(world, monkeypatch):
    import passbook_broker as broker
    made, said, _ = _paired(world)
    monkeypatch.setenv("PASSBOOK_OWNER_CHECK", "on")
    refused = broker._agent_approve({"inviteId": made["inviteId"], "number": said["number"]}, None,
                                    {"pid": os.getpid()})
    assert refused["ok"] is False and refused["code"] == broker.OWNER_REQUIRED
    assert pa.agents() == []


def test_the_mcp_server_offers_the_pairing_tools():
    state: dict = {}
    hello = client.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"clientInfo": {"name": "claude-code"}}}, state)
    assert hello["result"]["serverInfo"]["name"] == "passbook-agent" and state["client"] == "Claude Code"
    names = [tool["name"] for tool in client.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, state)
             ["result"]["tools"]]
    assert names == ["pair", "pair_status", "list_credentials", "credential_use", "transaction_send", "credential_status", "unpair"]
    bad = client.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                         "params": {"name": "pair", "arguments": {"code": "nope"}}}, state)
    assert bad["result"]["isError"] is True and "pba1" in bad["result"]["structuredContent"]["error"]


# ── the real `passbook use` path, from inside the service ──────────────────

from test_passbook_integrations import calls, operation, root  # noqa: E402,F401
from test_passbook_use_requests import HOST, asked  # noqa: E402,F401


def test_a_paired_agents_request_is_its_owners_card_with_the_agents_name(asked, monkeypatch):
    import passbook_broker as broker
    asked.as_agent(None)
    asked.site_allowed()
    agent = {"did": "did:key:z" + "1" * 44, "name": "Claude Duet", "keys": "all"}
    shown = []

    def owner():
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            card = next((item for item in broker.pending() if item["kind"] == "read"), None)
            if card:
                shown.append(card)
                assert broker.resolve(card["id"], approve=True, remember="", answerer=None)["ok"]
                return
            time.sleep(0.02)

    thread = threading.Thread(target=owner, daemon=True)
    thread.start()
    monkeypatch.setattr(pa, "_scope_names", lambda scope, root=None: ["API_KEY"])
    answer = pa._use_answer(agent, {"kind": "use", "rid": "R" * 22, "method": "GET",
                                    "url": f"https://{HOST}/account",
                                    "headers": {"Authorization": "Bearer {{API_KEY}}"},
                                    "reason": "check the account", "wait": 8}, asked.root)
    thread.join(8)
    assert answer["ok"] and answer["result"]["status"] == 200, answer
    assert set(answer) <= {"ok", "state", "error", "code", "result"}
    [card] = shown
    assert card["agent"] == access.paired_agent("Claude Duet", agent["did"]) and card["asker"] == "Claude Duet (paired agent)"
    assert card["keys"] == ["API_KEY"] and asked.windows == [] and len(asked.calls) == 1


def test_a_pairing_in_progress_is_never_worded_as_connected():
    """Seen 2026-12-14: Claude got number 78 back from pair and told the user "Connected to PassBook."."""
    waiting = client.lead_of({"ok": True, "state": "waiting-for-owner", "number": 78, "ownerLabel": "Liam's Mac"})
    assert waiting.startswith("NOT CONNECTED YET.") and "tap 78" in waiting and "Liam's Mac" in waiting
    assert client.lead_of({"ok": True, "state": "waiting-for-owner"}).startswith("NOT CONNECTED YET.")
    assert client.lead_of({"ok": True, "state": "connected"}) == ""
    reply = client.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, {})
    pair = next(tool for tool in reply["result"]["tools"] if tool["name"] == "pair")
    assert "NOT connected yet" in pair["description"]


def test_a_fault_in_passbook_says_where_and_never_its_message(world):
    """Seen 2026-12-14: three requests came back "PassBook could not complete this request." and nothing said why."""
    made, said, _ = _paired(world)
    pa.approve(made["inviteId"], said["number"])
    client.wait(5)

    def use(operation, wait, *, vouched, root):
        raise KeyError("sk-not-for-the-agent")

    answer = _send_and_answer({"method": "POST", "url": "https://api.openai.com/v1/images/generations",
                               "headers": {"Authorization": "Bearer {{OPENAI_API_KEY}}"}, "reason": "a test picture"},
                              use=use)
    assert answer["ok"] is False and answer["code"] == "passbook-error", answer
    assert "KeyError at passbook_agents.py:" in answer["error"] and "test_passbook_agents.py" not in answer["error"]
    assert "sk-not-for-the-agent" not in answer["error"]
    log = pa.state_path().with_name(pa.FAILURE_LOG)
    line = log.read_text(encoding="utf-8")
    assert "paired Claude Duet" in line and "KeyError at passbook_agents.py:" in line and "sk-not" not in line
    assert oct(log.stat().st_mode & 0o777) == "0o600"


def test_a_locked_vault_asks_for_sign_in_from_the_service_without_writing_to_its_dead_error_pipe(monkeypatch):
    """Seen 2026-12-14 10:42: BrokenPipeError at passbook_managed_cli.py:159. The service's error output is a pipe
    nobody reads once it has started, and the locked-vault path printed there."""
    import io
    import passbook_managed_cli as managed_cli
    import passbook_signin_ask
    read, write = os.pipe()
    os.close(read)
    dead = io.TextIOWrapper(io.FileIO(write, "w"), line_buffering=True)
    monkeypatch.setattr(sys, "stderr", dead)
    asked = []
    monkeypatch.setattr(passbook_signin_ask, "ask", lambda **kwargs: asked.append(kwargs) or
                        {"ok": False, "error": "Its owner did not sign in yet."})
    sent = []

    def transport(envelope):
        sent.append(envelope["action"])
        if envelope["action"] == "authorize-begin":
            return {"ok": True, "request": {"id": "a" * 32, "code": "ABCD"}, "review": "signin", "workspace": "main"}
        return {"ok": True}

    answer = managed_cli.authorize_use({"keys": ["FAL_KEY"], "reason": "a test picture"}, 5,
                                       transport=transport, own_name=False)
    assert answer == {"ok": False, "state": "locked", "error": "Its owner did not sign in yet."}
    assert asked and asked[0]["workspace"] == "main" and sent == ["authorize-begin", "authorize-cancel"]


def test_the_service_leaves_the_error_pipe_its_starter_stops_reading():
    script = (
        "import os, sys\n"
        f"sys.path.insert(0, {str(REPO / 'src')!r})\n"
        "import passbook_broker\n"
        "read, write = os.pipe(); os.dup2(write, 2); os.close(write); os.close(read)\n"
        "passbook_broker._drop_stderr()\n"
        "print('after the starter stopped reading', file=sys.stderr, flush=True)\n"
        "print('ok')\n")
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PASSBOOK_NO_BRIEF": "1"})
    assert done.returncode == 0 and done.stdout.strip() == "ok", done.stderr


def test_inside_the_service_every_import_of_the_broker_is_the_running_one():
    """Seen 2026-12-14 12:01: a paired agent was told PassBook was locked while the vault stood open. The service runs
    as `python -m passbook_broker` (`__main__`); `import passbook_broker` in passbook_agents loaded a second copy whose
    vault had never been opened, so every paired request was sent to sign in."""
    script = (
        "import runpy, sys\n"
        f"sys.path.insert(0, {str(REPO / 'src')!r})\n"
        "sys.argv = ['passbook_broker']\n"
        "running = runpy.run_module('passbook_broker', run_name='__main__', alter_sys=True)\n"
        "running['_VAULT_STATE']['main'] = {'dek': bytearray(32), 'profile': 'p', 'expires': 0}\n"
        "import passbook_broker, passbook_managed_cli\n"
        "assert passbook_broker._VAULT_STATE is running['_VAULT_STATE']\n"
        "assert passbook_managed_cli.broker._VAULT_STATE is running['_VAULT_STATE']\n"
        "assert passbook_broker._held_dek('main')[0] is not None\n"
        "print('one copy')\n")
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PASSBOOK_NO_BRIEF": "1"})
    assert done.returncode == 0 and done.stdout.strip() == "one copy", done.stderr[-2000:]


def test_reveal_says_a_refusal_is_a_refusal_and_never_a_shut_vault(monkeypatch, capsys):
    """Seen 2026-12-14 12:02: signed in by Touch ID, the eye on a key said "encrypted and the vault is shut". The
    service had refused it: this workspace uses verified connections."""
    import argparse
    import passbook
    import passbook_broker
    import passbook_cli

    def refused(key, **kwargs):
        passbook_broker._OWNER_SAID[key] = "managed-connection-required"
        return ""

    monkeypatch.setattr(passbook, "reveal", refused)
    monkeypatch.setattr(passbook, "key_names", lambda *a, **k: ["AGENT_ID_REGISTRAR_KEY"])
    monkeypatch.setattr(passbook_cli, "_sealed_refusal", lambda keys: "")
    monkeypatch.setattr(passbook_broker, "_OWNER_SAID", {})
    code = passbook_cli.cmd_reveal(argparse.Namespace(key="AGENT_ID_REGISTRAR_KEY", confirm="AGENT_ID_REGISTRAR_KEY",
                                                      reason="", app=""))
    said = capsys.readouterr()
    words = said.out + said.err
    assert code != 0
    assert "vault is shut" not in words and "passbook signin" not in words, words
    assert "the vault is open" in words and "verified connections" in words, words


def test_lost_reply_retries_ciphertext_without_repeating_action(world, monkeypatch):
    made, said, _ = _paired(world)
    pa.approve(made["inviteId"], said["number"])
    client.wait(5)
    post = pa.relay_call
    replies, used = [], []

    def intermittent(relay, method, path, body, *args, **kwargs):
        if path.endswith("/answer"):
            replies.append(body["answer"])
            if len(replies) == 1:
                raise pa.AgentError("connection lost")
            if len(replies) == 2:
                return 503, {}
        return post(relay, method, path, body, *args, **kwargs)

    def use(operation, wait, *, vouched, root):
        used.append(operation)
        return {"ok": True, "result": {"status": 200, "body": "done"}}

    monkeypatch.setattr(pa, "relay_call", intermittent)
    answer = _send_and_answer({"method": "GET", "url": "https://api.openai.com/v1/models",
                               "headers": {"Authorization": "Bearer {{OPENAI_API_KEY}}"},
                               "reason": "list models"}, use=use)
    assert answer["ok"] and len(used) == 1
    assert len(replies) == 3 and len(set(replies)) == 1


def test_paired_names_survive_a_replaced_working_folder(world, monkeypatch):
    made, said, _ = _paired(world, keys=["OPENAI_API_KEY"])
    pa.approve(made["inviteId"], said["number"])
    client.wait(5)
    monkeypatch.delenv("PASSBOOK_PROJECT", raising=False)

    def missing_folder(cls):
        raise FileNotFoundError

    monkeypatch.setattr(Path, "cwd", classmethod(missing_folder))
    answer = {}
    worker = threading.Thread(target=lambda: answer.update(client.keys()), daemon=True)
    worker.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not pa.collect(run_async=False):
        time.sleep(0.05)
    worker.join(10)
    assert answer.get("ok"), answer
    assert [item["name"] for item in answer["credentials"]] == ["OPENAI_API_KEY"]
    assert "sk-owner" not in str(answer)


# 2026-12-21: an agent paired with a PassBook of 668 keys asked for their names and never heard back. The relay
# refuses a box over MAX_BOX, PassBook took that refusal as delivered, and the agent was told to wait for a card
# that never existed. The same went for any API answer over about 36,000 characters.


def test_passbook_and_the_relay_agree_on_the_longest_box():
    source = (REPO / "relay" / "src" / "agents.ts").read_text(encoding="utf-8")
    assert int(re.search(r"const MAX_BOX = ([\d_]+);", source).group(1)) == pa.MAX_BOX
    assert int(re.search(r"const MAX_ANSWER = ([\d_]+);", source).group(1)) == pa.MAX_ANSWER


def _rows(count, note="Use this one for the hosted service only. " * 3):
    return [{"name": f"SERVICE_{index:04d}_PRODUCTION_API_KEY", "note": note, "group": "Services"}
            for index in range(count)]


LONG_ANSWERS = {
    "names": {"ok": True, "credentials": _rows(668), "scope": "all"},
    "more names than fit": {"ok": True, "credentials": _rows(5000), "scope": "all"},
    "plain text": {"ok": True, "result": {"status": 200, "body": "a" * 250_000}},
    "just over": {"ok": True, "result": {"status": 200, "body": "a" * 38_000}},
    "quotes": {"ok": True, "result": {"status": 200, "body": '"\\' * 100_000}},
    "not latin": {"ok": True, "result": {"status": 200, "body": "日本😀" * 60_000}},
    "json": {"ok": True, "result": {"status": 200, "body": {"rows": ["x" * 50] * 4000}}},
    "headers": {"ok": True, "result": {"status": 200, "headers": {"x": "y" * 90_000}, "body": "ok"}},
    "an error": {"ok": False, "error": "e" * 90_000},
}


@pytest.mark.parametrize("answer", LONG_ANSWERS.values(), ids=LONG_ANSWERS.keys())
def test_every_answer_fits_the_box_the_relay_carries(tmp_path, answer):
    owner, agent = (passbook_link.identity(root=tmp_path / name) for name in ("owner", "agent"))
    seal = pa.b64(agent["seal_public"])
    box = pa.seal_answer(answer, me=owner, to_did=agent["did"], to_seal=seal, rid="r1")
    assert len(box) <= pa.MAX_BOX
    opened = pa.open_box(box, seal_private=agent["_seal_private"], my_seal=seal, from_did=owner["did"],
                         to_did=agent["did"], rid="r1")
    assert opened["kind"] == "result" and opened["rid"] == "r1"
    if "credentials" in answer:
        assert opened["total"] == len(answer["credentials"]) and opened["notesLeftOut"] is True and opened["say"]
        if len(answer["credentials"]) == 668:
            assert [row["name"] for row in opened["credentials"]] == [row["name"] for row in answer["credentials"]]
    elif isinstance(answer.get("result"), dict):
        # The status always arrives: told a call failed when it went through, an agent may make it twice.
        assert opened["ok"] and opened["result"]["truncated"] is True and opened["result"]["status"] == 200
        if "headers" in answer["result"]:
            assert opened["result"]["body"] == "ok" and "headers" not in opened["result"]
        else:  # as much as fits, not a token amount
            assert len(box) > pa.MAX_BOX * 0.95
    else:
        assert opened["ok"] is False and opened["code"] == "too-long"


def test_a_pairing_with_thousands_of_keys_still_connects(tmp_path):
    owner, agent = (passbook_link.identity(root=tmp_path / name) for name in ("owner", "agent"))
    seal, names = pa.b64(agent["seal_public"]), [row["name"] for row in _rows(5000)]
    box = pa.seal_answer({"kind": "paired", "owner": owner["did"], "scope": "all", "keys": names}, me=owner,
                         to_did=agent["did"], to_seal=seal, rid="r1")
    opened = pa.open_box(box, seal_private=agent["_seal_private"], my_seal=seal, from_did=owner["did"],
                         to_did=agent["did"], rid="r1")
    assert len(box) <= pa.MAX_BOX and opened["kind"] == "paired" and opened["owner"] == owner["did"]
    assert opened["scope"] == "all" and opened["keys"] == names[:len(opened["keys"])] and opened["keys"]


def test_an_answer_that_fits_is_sent_as_it_is(tmp_path):
    owner, agent = (passbook_link.identity(root=tmp_path / name) for name in ("owner", "agent"))
    seal = pa.b64(agent["seal_public"])
    for answer in ({"ok": True, "credentials": _rows(20), "scope": "all"},
                   {"ok": True, "result": {"status": 200, "body": "a" * 30_000}}):
        box = pa.seal_answer(answer, me=owner, to_did=agent["did"], to_seal=seal, rid="r1")
        assert pa.open_box(box, seal_private=agent["_seal_private"], my_seal=seal, from_did=owner["did"],
                           to_did=agent["did"], rid="r1") == {"kind": "result", "rid": "r1", **answer}


def _answered(ask):
    result: dict = {}
    thread = threading.Thread(target=lambda: result.setdefault("answer", ask()), daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and not pa.collect(run_async=False):
        time.sleep(0.05)
    thread.join(10)
    return result.get("answer") or {"ok": False, "error": "never answered"}


def test_an_owner_with_hundreds_of_keys_can_have_them_listed_and_searched(world, monkeypatch):
    import passbook_mcp
    passbook.set_values({row["name"]: "sk-many" for row in _rows(668)}, overwrite=True)
    monkeypatch.setattr(passbook_mcp, "_key_notes", lambda names: {name: "For the hosted service only. " * 5
                                                                   for name in names})
    made, said, _ = _paired(world)
    pa.approve(made["inviteId"], said["number"])
    client.wait(5)

    listed = _answered(client.keys)
    assert listed["ok"], listed
    assert len(listed["credentials"]) == listed["total"] == 670 and listed["notesLeftOut"] is True
    assert "sk-many" not in str(listed)

    found = _answered(lambda: client.keys("openai"))
    assert [row["name"] for row in found["credentials"]] == ["OPENAI_API_KEY"]
    assert found["credentials"][0]["note"].startswith("For the hosted service only.") and "notesLeftOut" not in found


# 2026-12-22: PostHog put 34 KB of notes before the rows, PassBook cut the answer to the 36 KB the relay carried, and
# the agent got the notes without the rows.

FILES = {"url": "https://api.openai.com/v1/files", "headers": {"Authorization": "Bearer {{OPENAI_API_KEY}}"},
         "reason": "a long answer"}
NOTES_THEN_ROWS = '{"notes": "' + 'n"\\' * 11_000 + '", "rows": [' + '["\u65e5\u672c", 1234],' * 12_000 + '"last"]}'


def _long(*_args, **_kwargs):
    return {"ok": True, "result": {"status": 200, "body": NOTES_THEN_ROWS, "truncated": False}}


def _answers_through(monkeypatch, change):
    """Every answer PassBook posts goes through `change(box)`: None sends it, anything else is what comes back."""
    real, sizes = pa.relay_call, []

    def call(relay, method, path, body, me, *, opener=None):
        if method == "POST" and path.endswith("/answer") and "/requests/" in path:
            sizes.append(len(body["answer"]))
            said = change(body["answer"])
            if isinstance(said, Exception):
                raise said
            if said is not None:
                return said, {"ok": False}
        return real(relay, method, path, body, me, opener=opener)

    monkeypatch.setattr(pa, "relay_call", call)
    return sizes


def test_a_long_api_answer_reaches_the_agent_whole(world):
    _connected(world)
    answer = _send_and_answer(FILES, wait=5, use=_long)
    assert answer["ok"], answer
    assert answer["result"] == {"status": 200, "body": NOTES_THEN_ROWS, "truncated": False}


def test_all_passbook_reads_from_a_service_fits_one_answer(tmp_path):
    import passbook_grant
    owner, agent = (passbook_link.identity(root=tmp_path / name) for name in ("owner", "agent"))
    seal = pa.b64(agent["seal_public"])
    for piece in ("a", '"', "\\", "\n", "\u65e5"):  # a body is cut in bytes, and JSON doubles the middle three
        body = piece * (passbook_grant.MAX_OUTPUT // len(piece.encode()))
        box = pa.seal_answer({"ok": True, "result": {"status": 200, "body": body}}, me=owner, to_did=agent["did"],
                             to_seal=seal, rid="r1", most=pa.MAX_ANSWER)
        opened = pa.open_box(box, seal_private=agent["_seal_private"], my_seal=seal, from_did=owner["did"],
                             to_did=agent["did"], rid="r1")
        assert opened["result"]["body"] == body and "truncated" not in opened["result"]


def test_an_agent_that_does_not_say_its_room_gets_what_it_can_open(world, monkeypatch):
    _connected(world)
    told = pa._room
    monkeypatch.setattr(pa, "_room", lambda payload: told({k: v for k, v in payload.items() if k != "room"}))
    sizes = _answers_through(monkeypatch, lambda box: None)
    answer = _send_and_answer(FILES, wait=5, use=_long)
    assert 190_000 < sizes[-1] <= 200_000  # what every agent before 1.10.95 opens
    assert answer["result"]["truncated"] is True and len(answer["result"]["body"]) > 60_000


@pytest.mark.parametrize("said, room", [
    ({}, 200_000), ({"room": 130_000}, 130_000), ({"room": 10**9}, pa.MAX_ANSWER), ({"room": 5}, pa.MAX_BOX),
    ({"room": "9"}, 200_000), ({"room": True}, 200_000), ({"kind": "list", "room": 10**6}, pa.MAX_BOX)])
def test_the_room_an_agent_says_is_kept_within_what_the_relay_carries(said, room):
    assert pa._room({"kind": "use", **said}) == room


def test_a_relay_that_takes_only_short_answers_still_delivers_one(world, quick, monkeypatch):
    _connected(world)
    sizes = _answers_through(monkeypatch, lambda box: 413 if len(box) > pa.MAX_BOX else None)
    answer = _while_serving(lambda: client.use(FILES, wait_seconds=8), use=_long)
    assert answer["ok"] and answer["result"]["status"] == 200 and answer["result"]["truncated"] is True, answer
    assert NOTES_THEN_ROWS.startswith(answer["result"]["body"]) and len(answer["result"]["body"]) > 15_000
    assert len(sizes) == 2 and sizes[1] <= pa.MAX_BOX


def test_a_connection_too_slow_for_a_long_answer_delivers_a_short_one(world, quick, monkeypatch):
    _connected(world)
    slow = pa.AgentError("too slow", "relay-unreachable")
    sizes = _answers_through(monkeypatch, lambda box: slow if len(box) > pa.MAX_BOX else None)
    ran = []
    answer = _while_serving(lambda: client.use(FILES, wait_seconds=12), use=lambda *a, **k: ran.append(1) or _long())
    assert answer["ok"] and answer["result"]["truncated"] is True and len(ran) == 1, answer
    assert [size > pa.MAX_BOX for size in sizes] == [True, True, False]


def test_long_answers_kept_for_an_agent_do_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(pa, "_ANSWERS", {})
    for index in range(40):
        pa._keep_answer(("did", str(index)), {"n": index}, pa.MAX_ANSWER, 1_400_000)
    assert sum(held[3] for held in pa._ANSWERS.values()) <= pa.KEPT_ANSWERS_SIZE
    assert pa._kept_answer(("did", "39")) == {"n": 39} and pa._kept_answer(("did", "0")) is None


@pytest.mark.skipif(sys.platform != "darwin", reason="Mac service restart with a running paired agent")
def test_same_paired_client_lists_through_the_replacement_service(world):
    import passbook_broker as broker
    import passbook_cli

    owner = world["owner"]
    made, said, _ = _paired(world, keys=["OPENAI_API_KEY"])
    pa.approve(made["inviteId"], said["number"])
    assert client.wait(5)["state"] == "connected"
    try:
        assert broker.start(root=owner)["ok"]
        first = broker._ask({"op": "ping"}, root=owner)["pid"]
        assert [item["name"] for item in client.keys()["credentials"]] == ["OPENAI_API_KEY"]
        assert passbook_cli.main(["broker", "restart", "--when-idle", str(first)]) == 0
        assert broker._ask({"op": "ping"}, root=owner)["pid"] != first
        assert [item["name"] for item in client.keys()["credentials"]] == ["OPENAI_API_KEY"]
    finally:
        broker.stop(root=owner)


# ── a request never goes quiet ─────────────────────────────────────────────
#
# 2026-12-22: an agent told its owner to allow two requests, and then to restart PassBook for them. Both had been let
# through by a standing yes and had run; their answers were lost on the way back. Each test here is one way a request
# used to end with nothing said on either side.

MODELS = {"method": "GET", "url": "https://api.openai.com/v1/models",
          "headers": {"Authorization": "Bearer {{OPENAI_API_KEY}}"}, "reason": "list models"}


def _done(*_args, **_kwargs):
    return {"ok": True, "result": {"status": 200, "body": "done"}}


def _connected(world):
    made, said, _ = _paired(world)
    pa.approve(made["inviteId"], said["number"])
    client.wait(5)
    return pa._read_state()["agents"][client.identity()["did"]]


def _while_serving(ask, *, use=_done, seconds=25):
    """Run the agent's `ask` with PassBook's loop going, as the service runs it: each request on its own thread."""
    result: dict = {}

    def go():
        try:
            result["answer"] = ask()
        except pa.AgentError as error:
            result["answer"] = {"ok": False, "raised": str(error)}

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and thread.is_alive():
        pa.collect(use=use)
        time.sleep(0.05)
    return result.get("answer") or {"ok": False, "error": "never answered"}


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(client, "STATUS_SECONDS", 5)
    monkeypatch.setattr(client, "SEND_AGAIN", (0.05, 0.05))
    monkeypatch.setattr(client, "PICKUP_SECONDS", 3)  # `at` is kept to the second
    monkeypatch.setattr(pa, "_WORKING", {})
    monkeypatch.setattr(pa, "_ANSWERS", {})
    monkeypatch.setattr(pa, "_LOGGED", {})


def test_an_answer_the_relay_refuses_is_followed_by_one_it_takes(world, quick, monkeypatch):
    _connected(world)
    _answers_through(monkeypatch, lambda box: 400 if len(box) > 5_000 else None)  # the two disagree again
    answer = _while_serving(lambda: client.use(MODELS, wait_seconds=5),
                            use=lambda *a, **k: {"ok": True, "result": {"status": 200, "body": "b" * 100_000}})
    assert answer["code"] == "answer-refused" and "may have gone through" in answer["error"]
    assert "refused an answer" in (world["owner"] / pa.FAILURE_LOG).read_text()


def test_an_answer_with_half_a_character_pair_arrives(world, quick):
    _connected(world)
    answer = _while_serving(lambda: client.use(MODELS, wait_seconds=5),
                            use=lambda *a, **k: {"ok": True, "result": {"status": 200, "body": "hi \ud83d"}})
    assert answer == {"ok": True, "result": {"status": 200, "body": "hi ?"}}


def test_an_answer_outlives_an_outage(world, quick, monkeypatch):
    _connected(world)
    real, pause, tries = pa.relay_call, time.sleep, []

    def down(relay, method, path, *args, **kwargs):
        if path.endswith("/answer"):
            tries.append(path)
            if len(tries) < 12:
                raise pa.AgentError("no network", "relay-unreachable")
        return real(relay, method, path, *args, **kwargs)

    monkeypatch.setattr(pa, "relay_call", down)
    monkeypatch.setattr(pa.time, "sleep", lambda seconds: pause(min(seconds, 0.02)))
    ran = []
    answer = _while_serving(lambda: client.use(MODELS, wait_seconds=10), use=lambda *a, **k: ran.append(1) or _done())
    assert answer["ok"] and len(ran) == 1 and len(tries) >= 12


@pytest.mark.parametrize("sent, code", [(False, "interrupted"), (True, "outcome-unknown")])
def test_a_request_taken_before_a_restart_is_answered_and_never_run_again(world, quick, sent, code):
    agent = _connected(world)
    me, theirs = pa._owner(None), client.identity()
    rid = pa.b64(os.urandom(16))
    box = pa.seal_box({**MODELS, "kind": "use", "rid": rid, "at": client._now()}, sign_private=theirs["_sign_private"],
                      from_did=theirs["did"], to_did=me["did"], to_seal=pa._owner_seal(me), rid=rid)
    status, _ = pa.relay_call(world["relay"], "POST", f"/api/passbook/agents/{theirs['did']}/requests?owner={me['did']}",
                              {"id": rid, "box": box}, theirs)
    assert status == 200
    assert pa._take(agent["did"], rid, None) is None  # the service that took it, and then stopped
    if sent:
        with pa._changing(None) as state:
            state["open"][f"{agent['did']}|{rid}"]["sent"] = True
    ran = []
    pa._answer_one(agent, rid, box, me, world["relay"], root=None, use=lambda *a, **k: ran.append(1) or _done())
    status, seen = pa.relay_call(world["relay"], "GET",
                                 f"/api/passbook/agents/{theirs['did']}/requests/{rid}?owner={me['did']}", None, theirs)
    answer = pa.open_box(seen["answer"], seal_private=theirs["_seal_private"], my_seal=pa.b64(theirs["seal_public"]),
                         from_did=me["did"], to_did=theirs["did"], rid=rid)
    assert answer["code"] == code and not ran
    assert not pa._read_state()["open"]


def test_the_moment_a_request_is_sent_is_written_down_first(world, quick):
    agent = _connected(world)
    key = (agent["did"], "r" * 22)
    pa._take(*key, None)
    pa._HERE.request = key
    try:
        pa._now_doing("asked", None)
        assert pa._lost(pa._read_state()["open"]["|".join(key)])["code"] == "interrupted"
        pa._now_doing("sent", None)
        assert pa._lost(pa._read_state()["open"]["|".join(key)])["code"] == "outcome-unknown"
    finally:
        pa._HERE.request, pa._HERE.sent = None, False


def test_an_agent_passbook_no_longer_knows_is_told_so(world, quick):
    agent = _connected(world)
    other = "did:key:z6Mk" + "h" * 44
    with pa._changing(None) as state:
        state["agents"] = {other: {**agent, "did": other}}
    answer = _while_serving(lambda: client.use(MODELS, wait_seconds=5))
    assert answer["state"] == "ended" and "Give an agent access" in answer["error"]


def test_an_agent_ended_while_the_relay_was_away_is_told_later(world, quick, monkeypatch):
    agent = _connected(world)
    real = pa.relay_call

    def down(relay, method, *args, **kwargs):
        if method == "DELETE":
            raise pa.AgentError("no network", "relay-unreachable")
        return real(relay, method, *args, **kwargs)

    monkeypatch.setattr(pa, "relay_call", down)
    assert pa.end(agent["did"])["ended"] and pa.agents() == []
    monkeypatch.setattr(pa, "relay_call", real)
    pa.collect()
    assert client.use(MODELS, wait_seconds=1)["state"] == "ended"
    assert not pa._read_state()["ending"]


def test_a_damaged_list_is_put_aside_and_its_agents_are_told_to_pair_again(world, quick, monkeypatch):
    _connected(world)
    monkeypatch.setattr(pa, "default_relay", lambda: world["relay"])
    pa.state_path().write_text("{ half a fi", encoding="utf-8")
    assert _while_serving(lambda: client.use(MODELS, wait_seconds=5))["state"] == "ended"
    assert pa._damaged(None).read_text() == "{ half a fi"


def test_a_list_that_cannot_be_read_just_now_is_not_taken_for_empty(world, quick, monkeypatch):
    agent = _connected(world)
    real, failed = Path.read_text, []

    def flaky(self, *args, **kwargs):
        if self.name == pa.STATE_FILENAME and not failed:
            failed.append(1)
            raise OSError(24, "too many open files")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", flaky)
    with pytest.raises(OSError):
        pa._take(agent["did"], "r" * 22, None)
    assert [known["did"] for known in pa.agents()] == [agent["did"]]


def test_two_processes_changing_the_list_lose_nothing(world):
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import passbook_agents as pa\n"
            "for n in range(40):\n"
            "    with pa._changing(None) as state: state['seen'][sys.argv[2] + str(n)] = []\n")
    running = [subprocess.Popen([sys.executable, "-c", code, str(REPO / "src"), name]) for name in "ab"]
    assert [process.wait(30) for process in running] == [0, 0]
    assert len(pa._read_state()["seen"]) == 80


def test_an_answer_lost_on_its_way_is_read_again_and_nothing_runs_twice(world, quick, monkeypatch):
    _connected(world)
    real, lost, ran = pa.relay_call, [], []

    def drop(relay, method, path, *args, **kwargs):
        status, body = real(relay, method, path, *args, **kwargs)
        if method == "GET" and "/requests/" in path and body.get("status") == "answered" and not lost:
            lost.append(1)
            raise pa.AgentError("connection lost", "relay-unreachable")
        return status, body

    monkeypatch.setattr(pa, "relay_call", drop)
    answer = _while_serving(lambda: client.use(MODELS, wait_seconds=5), use=lambda *a, **k: ran.append(1) or _done())
    assert answer == {"ok": True, "result": {"status": 200, "body": "done"}} and lost and len(ran) == 1


@pytest.mark.parametrize("arrived", [False, True])
@pytest.mark.parametrize("fault", [500, None])
def test_a_request_the_relay_fails_to_take_is_sent_again_and_runs_once(world, quick, monkeypatch, fault, arrived):
    _connected(world)
    real, failed, ran = pa.relay_call, [], []

    def flaky(relay, method, path, *args, **kwargs):
        if method == "POST" and "/requests?" in path and not failed:
            failed.append(1)
            if arrived:
                assert real(relay, method, path, *args, **kwargs)[0] == 200
            if fault is None:
                raise pa.AgentError("connection lost", "relay-unreachable")
            return fault, {"ok": False, "error": "Something went wrong on our side. Try again in a moment."}
        return real(relay, method, path, *args, **kwargs)

    monkeypatch.setattr(pa, "relay_call", flaky)
    answer = _while_serving(lambda: client.use(MODELS, wait_seconds=5), use=lambda *a, **k: ran.append(1) or _done())
    assert answer == {"ok": True, "result": {"status": 200, "body": "done"}} and failed and len(ran) == 1


def test_a_relay_that_stays_down_is_said_to_be_down(world, quick, monkeypatch):
    _connected(world)
    real, tries = pa.relay_call, []

    def down(relay, method, path, *args, **kwargs):
        if method == "POST" and "/requests?" in path:
            tries.append(1)
            return 500, {"ok": False, "error": "Something went wrong on our side. Try again in a moment."}
        return real(relay, method, path, *args, **kwargs)

    monkeypatch.setattr(pa, "relay_call", down)
    with pytest.raises(pa.AgentError, match="went wrong on our side"):
        client.use(MODELS, wait_seconds=5)
    assert len(tries) == 3


# ── and the agent says what is really happening ────────────────────────────


def test_a_passbook_that_is_not_running_is_not_described_as_a_request_to_allow(world, quick):
    _connected(world)
    answer = client.use(MODELS, wait_seconds=0)
    assert (answer["state"], answer["now"]) == ("pending", "not-picked-up")
    assert "asleep or offline" in answer["error"] and "do not ask them to allow anything" in answer["error"]
    later = _while_serving(lambda: client.status(answer["requestId"], wait_seconds=10))
    assert later["ok"], later  # and it still runs once PassBook is back


@pytest.mark.parametrize("on_screen, doing, now", [(True, "asked", "card"), (False, "asked", "working"),
                                                   (False, "signin", "signin"), (False, "sent", "working")])
def test_a_waiting_agent_repeats_what_is_on_the_screen(world, quick, monkeypatch, on_screen, doing, now):
    import passbook_broker
    _connected(world)
    monkeypatch.setattr(passbook_broker, "pending",
                        lambda kept=False: [{"agent": pa.paired_name(pa.agents()[0])}] if on_screen else [])
    answered = threading.Event()

    def use(operation, wait, *, vouched, root):
        assert wait == pa.OWNER_WAIT, "a short wait on the agent's side does not take the card away sooner"
        pa._now_doing(doing, root)
        answered.wait(30)
        return _done()

    waiting = _while_serving(lambda: client.use(MODELS, wait_seconds=0), use=use)
    assert (waiting["state"], waiting["now"]) == ("pending", now), waiting
    assert ("do not ask them to allow" in waiting["error"]) == (now == "working")
    answered.set()
    assert _while_serving(lambda: client.status(waiting["requestId"], wait_seconds=10), use=use)["ok"]


def test_a_passbook_from_before_this_is_described_as_unable_to_say(world, quick, monkeypatch):
    _connected(world)
    monkeypatch.setattr(pa, "_status_answer", lambda *a: {
        "ok": False, "error": "PassBook does not know that kind of request."})
    go = threading.Event()
    waiting = _while_serving(lambda: client.use(MODELS, wait_seconds=0), use=lambda *a, **k: go.wait(20) and _done())
    go.set()
    assert waiting["now"] == "too-old-to-say" and "update PassBook" in waiting["error"]


def test_the_chat_app_connector_says_the_same_words():
    script = ("import { waitingWords } from './relay/src/connector.ts';"
              "console.log(JSON.stringify(process.argv.slice(1).map(now => waitingWords(now, 'PassBook on A', 'r1'))));")
    states = ["card", "signin", "working", "not-picked-up", "relay-unreachable", "too-old-to-say", "no-word"]
    if not _node_ok():
        pytest.skip("the relay's code needs Node 23.6 or newer")
    said = subprocess.run(["node", "--input-type=module", "-e", script, *states], cwd=REPO, capture_output=True,
                          text=True, encoding="utf-8", timeout=60)
    assert said.returncode == 0, said.stderr
    import json
    assert json.loads(said.stdout) == [client.waiting_words(now, "PassBook on A", "r1") for now in states]


def test_the_chat_app_connector_offers_the_same_tools():
    if not _node_ok():
        pytest.skip("the relay's code needs Node 23.6 or newer")
    said = subprocess.run(["node", "--input-type=module", "-e",
                           "import { TOOLS, TOO_OLD_TO_SIGN } from './relay/src/connector.ts';"
                           "console.log(JSON.stringify([TOOLS, TOO_OLD_TO_SIGN]));"],
                          cwd=REPO, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert said.returncode == 0, said.stderr
    import json
    assert json.loads(said.stdout) == [client.TOOLS, client.TOO_OLD_TO_SIGN]


def test_a_transaction_to_a_passbook_from_before_it_says_to_update(world, quick, monkeypatch):
    _connected(world)
    monkeypatch.setattr(pa, "_transact_answer", lambda *a: {
        "ok": False, "error": "PassBook does not know that kind of request."})
    said = _while_serving(lambda: client.transact({"key": "WALLET_KEY", "to": "0x" + "c1" * 20, "reason": "x"}, wait_seconds=20))
    assert said["code"] == "update-passbook" and "cannot sign transactions" in said["error"] and not said["ok"]


def test_a_paired_agents_card_stays_up_longer_than_a_commands(monkeypatch):
    import passbook_broker as broker
    monkeypatch.delenv("PASSBOOK_APPROVAL_TIMEOUT", raising=False)
    monkeypatch.setattr(broker, "_phone_linked", lambda: False)
    assert broker._approval_timeout() == broker.APPROVAL_SECONDS
    monkeypatch.setattr(broker._ASKING, "paired", True, raising=False)
    assert broker.APPROVAL_SECONDS < broker._approval_timeout() < pa.OWNER_WAIT


def test_passbook_is_not_called_asleep_before_it_had_time_to_look(world, quick, monkeypatch):
    _connected(world)
    monkeypatch.setattr(client, "PICKUP_SECONDS", 2)
    began = time.monotonic()
    first = client.use(MODELS, wait_seconds=0)
    assert first["now"] == "not-picked-up" and time.monotonic() - began >= 1  # `at` is kept to the second


def test_pairing_an_agent_makes_the_service_look_at_once(world, quick, monkeypatch):
    looked, real = [], pa.collect
    monkeypatch.setattr(pa, "collect", lambda **kwargs: looked.append(time.monotonic()) or real(**kwargs))
    stop = threading.Event()
    serving = threading.Thread(target=pa.serve, args=(stop,), daemon=True)
    serving.start()
    try:
        made, said, _ = _paired(world)
        before = len(looked)
        pa.approve(made["inviteId"], said["number"])
        accepted = time.monotonic()
        while len(looked) == before and time.monotonic() - accepted < 5:
            time.sleep(0.01)
        assert len(looked) > before and looked[before] - accepted < 1
    finally:
        stop.set()
        pa._LOOK_NOW.set()
        serving.join(10)
        pa._LOOK_NOW.clear()


def test_every_wait_of_the_service_is_shorter_than_an_agents_patience():
    source = (REPO / "src" / "passbook_agents.py").read_text(encoding="utf-8").split("\ndef serve(")[1]
    waits = [float(number) for number in re.findall(r"delay = ([\d.]+)|else ([\d.]+)", source) for number in number if number]
    assert waits and max(waits) * 2 < client.PICKUP_SECONDS


# ── one agent, two of its owner's computers ────────────────────────────────


@contextlib.contextmanager
def _on(monkeypatch, home: Path, label: str):
    """PassBook as it is on another of the owner's computers."""
    import passbook_join
    with monkeypatch.context() as patch:
        patch.setenv("HIVE_HOME", str(home))
        patch.setattr(passbook_join, "machine_label", lambda *a, **k: label)
        yield


def _paired_with_one_and_asked_by_another(world, monkeypatch):
    import passbook_join
    monkeypatch.setattr(passbook_join, "machine_label", lambda *a, **k: "NYC")
    _connected(world)
    other = world["owner"].parent / "other"
    other.mkdir()
    with _on(monkeypatch, other, "Laptop"):
        passbook.set_values({"AWS_SECRET_ACCESS_KEY": "aws-secret-9"}, overwrite=True)
        made, said, _ = _paired(world)
    return other, made, said


def test_an_answer_from_the_first_computer_is_not_taken_for_a_tap_on_the_second(world, quick, monkeypatch):
    other, made, said = _paired_with_one_and_asked_by_another(world, monkeypatch)
    assert client.wait(0)["state"] == "waiting-for-owner"
    answer = _while_serving(client.keys)
    assert answer["ok"] and answer["passbook"] == "NYC"
    assert answer["pairing"] == {"state": "waiting-for-owner", "ownerLabel": "Laptop", "number": said["number"]}
    lead = client.lead_of(answer)
    assert "came from PassBook on NYC" in lead and f"NOT CONNECTED YET: the user has not tapped {said['number']}" in lead

    with _on(monkeypatch, other, "Laptop"):
        pa.approve(made["inviteId"], said["number"])
        assert client.wait(5)["ownerLabel"] == "Laptop"
        answer = _while_serving(client.keys)
    assert answer["passbook"] == "Laptop" and "pairing" not in answer and client.lead_of(answer) == ""
    assert [row["name"] for row in answer["credentials"]] == ["AWS_SECRET_ACCESS_KEY"]


def test_a_pairing_that_ran_out_is_not_reported_as_the_older_one_being_connected(world, quick, monkeypatch):
    other, made, said = _paired_with_one_and_asked_by_another(world, monkeypatch)
    with _on(monkeypatch, other, "Laptop"):
        pa.decline(made["inviteId"])
    for _ in range(2):  # asked again, it used to say "connected", about the first computer
        ended = client.wait(1)
        assert (ended["ok"], ended["state"], ended["ownerLabel"]) == (False, "declined", "Laptop")
        assert "still paired with PassBook on NYC" in ended["error"]
    assert "The new pairing with Laptop was declined" in client.lead_of(_while_serving(client.keys))
    monkeypatch.setattr(client, "ENDED_PAIRING_SECONDS", -1)
    later = client.wait(0)
    assert (later["state"], later["ownerLabel"]) == ("connected", "NYC") and later["pairedAt"]


def test_an_agent_is_told_how_to_call_aws_by_the_passbook_that_can(world, quick):
    agent = _connected(world)
    assert "aws" not in pa.answer_request(agent, {"kind": "list"})
    passbook.set_values({"FARM_ID": "AKIDEXAMPLE", "FARM_SECRET_ACCESS_KEY": "s" * 40}, overwrite=True)
    assert "AWS4-HMAC-SHA256 {{ACCESS_KEY_ID}} {{SECRET_ACCESS_KEY}}" in pa.answer_request(agent, {"kind": "list"})["aws"]
    asked = []
    pa.answer_request(agent, {"kind": "use", "method": "POST", "url": "https://devicefarm.us-west-2.amazonaws.com/",
                              "headers": {"Authorization": "AWS4-HMAC-SHA256 {{FARM_ID}} {{FARM_SECRET_ACCESS_KEY}}"},
                              "rid": "r" * 22}, use=lambda operation, *a, **k: asked.append(operation) or _done())
    assert asked[0]["keys"] == ["FARM_ID", "FARM_SECRET_ACCESS_KEY"]
