# SPDX-License-Identifier: Apache-2.0
"""The PassBook plugin (relay/src/plugin.ts) against the real PassBook owner (passbook_agents.py).

One address for every app, connected once per account: an app signs in with OAuth, the sign-in is the number handshake,
and every chat of the account then uses the one pairing. The relay runs from relay/scripts/serve-local.ts, the owner is
the real Python side, and the app is nothing but HTTP, as Claude, ChatGPT or Codex sends it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import passbook  # noqa: E402
import passbook_link  # noqa: E402

pytestmark = pytest.mark.skipif(not passbook_link.available(), reason="pairing needs the `cryptography` package")

import passbook_agents as pa  # noqa: E402
from test_passbook_agents_connector import _poll_owner, relay  # noqa: E402,F401

CALLBACK = "https://claude.ai/api/mcp/auth_callback"


@pytest.fixture
def world(tmp_path, monkeypatch, relay):  # noqa: F811
    owner = tmp_path / "owner"
    owner.mkdir()
    monkeypatch.setenv("PASSBOOK_WEB_RELAYS", relay)
    monkeypatch.setenv("PASSBOOK_MACHINE_RELAY", relay)
    monkeypatch.setenv("HIVE_HOME", str(owner))
    passbook.set_values({"OPENAI_API_KEY": "sk-owner-secret-1", "ANTHROPIC_API_KEY": "sk-ant-secret-2"}, overwrite=True)
    return relay


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def http(method: str, url: str, body=None, headers=None, form=False) -> tuple[int, dict, str]:
    data = None if body is None else urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method, headers={
        "Content-Type": "application/x-www-form-urlencoded" if form else "application/json",
        "User-Agent": "Claude-User (PassBook plugin test)", **(headers or {})})
    try:
        with urllib.request.build_opener(_Stay).open(request, timeout=60) as response:
            return response.status, dict(response.headers), response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read().decode()


class App:
    """An app's side: it is given {relay}/mcp and finds everything else by asking, as the MCP specification says."""

    def __init__(self, base: str, redirect: str = CALLBACK, name: str = "Claude") -> None:
        status, headers, _ = http("POST", base + "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert status == 401
        where = re.search(r'resource_metadata="([^"]+)"', headers["www-authenticate" if "www-authenticate" in headers else "WWW-Authenticate"])
        resource = json.loads(http("GET", where.group(1))[2])
        assert resource["resource"] == base + "/mcp"
        self.server = json.loads(http("GET", resource["authorization_servers"][0] + "/.well-known/oauth-authorization-server")[2])
        assert self.server["issuer"] == base and self.server["code_challenge_methods_supported"] == ["S256"]
        self.base, self.redirect = base, redirect
        status, _, said = http("POST", self.server["registration_endpoint"], {"client_name": name, "redirect_uris": [redirect]})
        assert status == 201
        self.client = json.loads(said)["client_id"]
        self.tokens: dict = {}

    def press_connect(self, **changed) -> tuple[int, dict, str]:
        self.verifier = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).decode().rstrip("=")
        query = {"response_type": "code", "client_id": self.client, "redirect_uri": self.redirect, "state": "app-state",
                 "code_challenge": challenge, "code_challenge_method": "S256", "resource": self.base + "/mcp",
                 "scope": "passbook offline_access", **changed}
        status, headers, page = http("GET", self.server["authorization_endpoint"] + "?" + urllib.parse.urlencode(query))
        if status == 200:
            self.ticket = json.loads(re.search(r'id="given">(.*?)</script>', page).group(1))["ticket"]
            self.link = re.search(r'href="(passbook://agent\?[^"]+)"', page).group(1).replace("&amp;", "&")
        return status, headers, page

    def look(self, **more) -> dict:
        status, _, said = http("POST", self.base + "/oauth/connect", {"ticket": self.ticket, **more})
        assert status == 200, said
        return json.loads(said)

    def until(self, *states: str) -> dict:
        for _ in range(60):
            said = self.look()
            if said["state"] in states:
                return said
            time.sleep(0.05)
        raise AssertionError(f"never reached {states}: {said}")

    def trade(self, back: str, **changed) -> tuple[int, dict]:
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(back).query))
        assert query["state"] == "app-state" and query["iss"] == self.base
        status, _, said = http("POST", self.server["token_endpoint"], {
            "grant_type": "authorization_code", "code": query["code"], "client_id": self.client, "redirect_uri": self.redirect,
            "code_verifier": self.verifier, "resource": self.base + "/mcp", **changed}, form=True)
        return status, json.loads(said)

    def refresh(self, token: str) -> tuple[int, dict]:
        status, _, said = http("POST", self.server["token_endpoint"], {
            "grant_type": "refresh_token", "refresh_token": token, "client_id": self.client}, form=True)
        return status, json.loads(said)

    def rpc(self, method: str, params=None, token: str = "") -> tuple[int, dict]:
        status, _, said = http("POST", self.base + "/mcp", {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                               {"Authorization": "Bearer " + (token or self.tokens["access_token"])})
        return status, json.loads(said)

    def tool(self, name: str, **arguments) -> dict:
        status, said = self.rpc("tools/call", {"name": name, "arguments": arguments})
        assert status == 200, said
        return said["result"]["structuredContent"]


def _request(link: str) -> tuple[str, str]:
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link).query))
    assert set(query) == {"request", "relay"}
    return query["request"], query["relay"]


def _owner_answers(app: App, keys="all") -> tuple[dict, dict]:
    """PassBook opened by the page's link: up to the number on the page and the three in the window."""
    request, base = _request(app.link)
    made = pa.connect(request, relay=base, keys=keys)
    out: dict = {}
    page = threading.Thread(target=lambda: out.update(app.until("number")))
    page.start()
    seen = _poll_owner(made["inviteId"], {"matching"})
    page.join(40)
    assert out["number"] in seen["choices"]
    return made, {**out, "agentName": seen["agentName"]}


def _connected(world: str, **options) -> App:
    app = App(world, **options)
    assert app.press_connect()[0] == 200
    made, shown = _owner_answers(app)
    pa.approve(made["inviteId"], shown["number"])
    status, app.tokens = app.trade(app.until("connected")["back"])
    assert status == 200, app.tokens
    return app


def test_an_account_connects_once_and_the_number_is_the_same_handshake(world):
    app = App(world)
    status, headers, page = app.press_connect()
    assert status == 200 and "Connect Claude to PassBook" in page
    assert "frame-ancestors 'none'" in headers.get("Content-Security-Policy", headers.get("content-security-policy", ""))
    assert app.look() == {"state": "open"}

    request, base = _request(app.link)
    who = pa.connect_info(request, relay=base)
    assert (who["name"], who["site"], who["kind"]) == ("Claude", "claude.ai", "known")
    made, shown = _owner_answers(app, keys=["OPENAI_API_KEY"])
    assert "code" not in made and "message" not in made, "the window has no use for the code, so it is not given it"
    assert shown["agentName"] == "Claude"
    assert app.look()["state"] == "number", "nothing is connected before the owner taps"
    pa.approve(made["inviteId"], shown["number"])

    back = app.until("connected")["back"]
    assert back.startswith(CALLBACK + "?")
    assert app.trade(back, code_verifier="x" * 43)[1]["error"] == "invalid_grant"
    assert app.trade(back)[1]["error"] == "invalid_grant", "a code gets one try"
    status, app.tokens = app.trade(app.look()["back"])
    assert status == 200 and app.tokens["token_type"] == "Bearer"

    # Two chats that never heard of each other: neither pairs, both are connected.
    for _ in range(2):
        status, hello = app.rpc("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "claude-ai"}})
        assert status == 200 and "nothing to pair" in hello["result"]["instructions"]
        assert app.tool("pair_status")["keys"] == ["OPENAI_API_KEY"]
    tools = {tool["name"]: tool for tool in app.rpc("tools/list")[1]["result"]["tools"]}
    assert "unpair" not in tools, "one chat may not disconnect every other"
    for tool in tools.values():
        assert tool["title"] and all(isinstance(tool["annotations"][hint], bool)
                                     for hint in ("readOnlyHint", "destructiveHint", "openWorldHint"))
    # Claude's "Always allow" does not count for a tool marked destructive: the one for everyday calls must not be.
    marked = {name: tool["annotations"]["destructiveHint"] for name, tool in tools.items()}
    assert [name for name, yes in marked.items() if yes] == ["credential_change", "transaction_send"]
    assert tools["credential_use"]["inputSchema"]["properties"]["method"]["enum"] == ["GET", "HEAD", "POST"]
    assert app.rpc("tools/call", {"name": "unpair", "arguments": {}})[1]["error"]["code"] == -32602
    assert [row["name"] for row in pa.agents()] == ["Claude"], "the owner sees one agent, not one for each chat"


def test_asking_if_it_is_connected_does_not_list_hundreds_of_keys(world):
    """The first real account had 676 keys, and every chat that checked its connection was handed all their names."""
    passbook.set_values({f"SERVICE_{n}_KEY": f"value-{n}-made-up" for n in range(30)}, overwrite=True)
    app = App(world)
    app.press_connect()
    made, shown = _owner_answers(app, keys=[f"SERVICE_{n}_KEY" for n in range(30)])
    pa.approve(made["inviteId"], shown["number"])
    app.tokens = app.trade(app.until("connected")["back"])[1]
    said = app.tool("pair_status")
    assert said["state"] == "connected" and said["keyCount"] == 30 and "keys" not in said
    told = {tool["name"]: tool["description"] for tool in app.rpc("tools/list")[1]["result"]["tools"]}
    assert "no chat has to pair" in told["pair_status"]


def test_a_wrong_number_connects_nothing(world):
    app = App(world)
    app.press_connect()
    made, shown = _owner_answers(app)
    wrong = next(n for n in range(10, 100) if n != shown["number"])
    assert pa.check(made["inviteId"], wrong) == {"ok": True, "match": False}
    over = app.until("over", "connected")
    assert over["state"] == "over" and "not allowed" in over["error"]
    assert pa.agents() == []


def test_a_message_can_be_pasted_when_passbook_is_on_another_computer_or_older(world):
    app = App(world, redirect="https://chatgpt.com/connector_platform_oauth_redirect", name="something else")
    assert "Connect ChatGPT to PassBook" in app.press_connect()[2], "the name comes from the site, not from the app"
    assert "not a message from PassBook" in app.look(message="hello")["error"]
    made = pa.invite()
    out: dict = {}
    page = threading.Thread(target=lambda: out.update(app.look(message=made["message"])))
    page.start()
    _poll_owner(made["inviteId"], {"matching"})
    page.join(40)
    pa.approve(made["inviteId"], out["number"])
    assert app.trade(app.until("connected")["back"])[0] == 200


def test_a_request_is_answered_once_and_only_through_a_relay_passbook_trusts(world):
    app = App(world)
    app.press_connect()
    request, base = _request(app.link)
    with pytest.raises(pa.AgentError) as refused:
        pa.connect_info(request, relay="https://evil.example")
    assert refused.value.code == "relay-refused"
    pa.connect(request, relay=base)
    with pytest.raises(pa.AgentError):
        pa.connect(request, relay=base)
    with pytest.raises(pa.AgentError):
        pa.connect_info("A" * 22, relay=base)
    assert not any(str(held.get("status")) == "matching" for held in pa._read_state()["invites"].values())


def test_an_unknown_site_and_a_program_here_are_said_to_be_that(world):
    # A site nobody vouches for goes by its address, on the page, in the window and on every request card after that.
    for redirect, says, name, kind, site in (("https://evil.example/cb", "Claude", "evil.example", "other", "evil.example"),
                                             ("http://localhost:53122/callback", "Claude Code", "Claude Code", "local", "")):
        app = App(world, redirect=redirect, name=says)
        page = app.press_connect()[2]
        who = pa.connect_info(*_request(app.link)[:1], relay=world)
        assert (who["kind"], who["site"], who["name"]) == (kind, site, name)
        assert ("a site PassBook does not know" in page) == (kind == "other")
        assert f"<h1>Connect {name} to PassBook</h1>" in page
        assert _owner_answers(app)[1]["agentName"] == name


def test_tokens_change_without_costing_the_pairing(world):
    app = _connected(world)
    first = app.tokens
    status, lost = app.refresh(first["refresh_token"])      # the answer never arrived
    assert status == 200
    status, second = app.refresh(first["refresh_token"])    # so the app asks again with the one it has
    assert status == 200, "an answer lost on the way must not cost the owner another pairing"
    assert app.rpc("tools/list", token=second["access_token"])[0] == 200
    assert app.refresh(first["refresh_token"])[1]["error"] == "invalid_grant", "in use, so the old one is finished"
    assert app.refresh(second["refresh_token"])[0] == 200


def test_ending_it_in_passbook_asks_the_app_to_connect_again(world):
    app = _connected(world)
    pa.end(pa.agents()[0]["did"])
    assert app.tool("list_credentials")["state"] == "ended"
    status, said = app.rpc("tools/list")
    assert status == 401 and said["error"] == "invalid_token"
    assert app.refresh(app.tokens["refresh_token"])[1]["error"] == "invalid_grant"


def test_signing_out_of_the_app_ends_the_pairing(world):
    app = _connected(world)
    assert http("POST", world + "/oauth/revoke", {"token": app.tokens["refresh_token"]}, form=True)[0] == 200
    assert app.rpc("tools/list")[0] == 401
    seen = pa.relay_call(world, "GET", "/api/passbook/agents", None, pa._owner(None))[1]["agents"]
    assert all(row["endedAt"] for row in seen)


def test_many_chats_at_once_each_get_their_own_answer(world):
    """Every chat of the account is one agent to PassBook, and none is handed another's answer. (That overlapping calls
    keep each other's state is forced in relay/test/connector.test.ts; this relay is too quick to collide.)"""
    app = _connected(world)
    stop = threading.Event()
    calls: list[str] = []

    def use(operation, wait, *, vouched, root):
        calls.append(operation["destination"])
        return {"ok": True, "result": {"status": 200, "body": operation["destination"]}, "request": {"id": "x" * 32}}

    def service():
        while not stop.is_set():
            pa.collect(use=use, run_async=False)
            stop.wait(0.05)
    serving = threading.Thread(target=service, daemon=True)
    serving.start()
    answers: dict[int, dict] = {}

    def chat(n: int):
        said = app.tool("credential_use", url=f"https://api.openai.com/v1/{n}", reason=f"chat {n}",
                        headers={"Authorization": "Bearer {{OPENAI_API_KEY}}"}, wait_seconds=20)
        for _ in range(5):
            if said.get("state") != "pending":
                break
            said = app.tool("credential_status", requestId=said["requestId"], wait_seconds=10)
        answers[n] = said
    chats = [threading.Thread(target=chat, args=(n,)) for n in range(12)]
    [one.start() for one in chats]
    [one.join(90) for one in chats]
    stop.set()
    serving.join(5)
    assert len(answers) == 12
    for n, said in answers.items():
        assert said.get("ok"), (n, said)
        assert f"/v1/{n}" in json.dumps(said), "each chat is given its own answer"
    assert "sk-owner-secret-1" not in json.dumps(answers)


def test_a_transaction_proposed_in_a_chat_is_signed_here_and_the_app_gets_only_the_result(world, monkeypatch):
    """The whole way: the app, the relay, this PassBook, its owner's yes, a pretend network, and the answer back."""
    import passbook_broker as broker
    import passbook_tx as tx
    from test_passbook_integrations import Installation
    from test_passbook_tx import FRIEND, KEY, SHOP, Pretend
    network = Pretend()
    monkeypatch.setattr(tx, "ask_node", network)
    monkeypatch.setattr(tx, "CONFIRM_SECONDS", 1)
    host = Installation(Path(os.environ["HIVE_HOME"]))
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"WALLET_KEY": KEY}})["ok"]
    broker._PENDING.clear()
    app = _connected(world)
    offered = {tool["name"]: tool for tool in app.rpc("tools/list")[1]["result"]["tools"]}["transaction_send"]
    assert offered["annotations"]["destructiveHint"] and offered["annotations"]["openWorldHint"]
    stop, cards = threading.Event(), []

    def service():
        while not stop.is_set():
            pa.collect()
            for card in broker.pending():
                cards.append(card)
                broker.resolve(card["id"], approve=True, remember="usd5", answerer={"pid": 0})
            stop.wait(0.05)
    serving = threading.Thread(target=service, daemon=True)
    serving.start()

    def propose() -> dict:
        said = app.tool("transaction_send", key="WALLET_KEY", to=SHOP, function="mint(address)", args=[FRIEND],
                        reason="Mint one for a friend", wait_seconds=20)
        for _ in range(5):
            if said.get("state") != "pending":
                break
            said = app.tool("credential_status", requestId=said["requestId"], wait_seconds=10)
        return said
    try:
        first, second = propose(), propose()
    finally:
        stop.set()
        serving.join(5)
        broker._PENDING.clear()
    assert first["ok"] and first["state"] == "confirmed" and second["ok"], (first, second)
    assert len(network.sent) == 2 and len(cards) == 1, "the second is inside the daily limit its owner gave with the first"
    assert cards[0]["kind"] == "transact" and "Mint one for a friend" in json.dumps(cards[0])
    told = json.dumps([first, second])
    assert KEY[2:] not in told and not any(raw[2:] in told for raw in network.sent), "neither the key nor a signed copy"


from test_passbook_integrations import calls  # noqa: E402,F401


def test_one_answer_for_a_week_covers_every_chat_and_outlives_pairing_again(world, calls):  # noqa: F811
    """Liam, 2026-12-26: "it still asks for permission every single time ... so that I can give them 1 week permission or
    longer". That night a chat with the plugin was handed the pasted message as well: it paired the plugin's own
    connection again as "Claude Code", and the weeks given to "Claude" covered nothing any more."""
    import passbook_broker as broker
    from test_passbook_integrations import Installation
    host = Installation(Path(os.environ["HIVE_HOME"]))
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"API_KEY": "synthetic-test-key"}})["ok"]
    for held in (broker._PENDING, broker._LATE_PASSES, broker._OPERATION_REVIEWS):
        held.clear()
    app = _connected(world)
    stop, cards = threading.Event(), []

    def service():
        while not stop.is_set():
            pa.collect()
            for card in broker.pending():
                cards.append(card)
                broker.resolve(card["id"], approve=True, remember="7d", answerer=None)
            stop.wait(0.05)
    serving = threading.Thread(target=service, daemon=True)
    serving.start()

    def chat(tool: str, method: str, path: str) -> dict:
        app.rpc("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "claude-ai"}})
        said = app.tool(tool, url=f"https://service.example{path}", method=method, reason=f"{method} {path}",
                        headers={"Authorization": "Bearer {{API_KEY}}"}, wait_seconds=20)
        for _ in range(5):
            if said.get("state") != "pending":
                break
            said = app.tool("credential_status", requestId=said["requestId"], wait_seconds=10)
        return said
    try:
        answers = [chat("credential_use", "GET", "/account"), chat("credential_use", "GET", "/other/place"),
                   chat("credential_use", "POST", "/reports"), chat("credential_change", "DELETE", "/reports/1")]
        sent = len(calls)
        refused = [chat("credential_use", "DELETE", "/reports/2"), chat("credential_use", "POST", "/reports/delete")]
        assert len(calls) == sent, "a deletion never leaves through the tool that may run without asking"

        made = pa.invite()
        out: dict = {}
        pairing = threading.Thread(target=lambda: out.update(app.rpc("tools/call", {
            "name": "pair", "arguments": {"code": made["code"], "name": "Claude Code"}})[1]["result"]["structuredContent"]))
        pairing.start()
        assert _poll_owner(made["inviteId"], {"matching"})["agentName"] == "Claude Code"
        pairing.join(40)
        pa.approve(made["inviteId"], out["number"])
        assert app.tool("pair_status", wait_seconds=20)["state"] == "connected"
        answers.append(chat("credential_use", "GET", "/account/again"))
    finally:
        stop.set()
        serving.join(5)
        for held in (broker._PENDING, broker._LATE_PASSES, broker._OPERATION_REVIEWS):
            held.clear()
    assert all(said.get("ok") for said in answers), answers
    assert [said["code"] for said in refused] == ["use-credential-change"] * 2
    assert len(cards) == 1, [(card["agent"], card["reason"]) for card in cards]
    assert [row["name"] for row in pa.agents()] == ["Claude"]
