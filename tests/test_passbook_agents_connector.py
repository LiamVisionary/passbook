# SPDX-License-Identifier: Apache-2.0
"""The remote MCP connector (relay/src/connector.ts) against the real PassBook owner (passbook_agents.py).

The connector is the agent of passbook_agent_client.py re-written in TypeScript on the relay, for chat apps that
cannot run code. This is the cross-language proof: the relay runs from relay/scripts/serve-local.ts, the owner is
the real Python side, and the agent is nothing but HTTP POSTs to {relay}/mcp/{cid}, as Claude or ChatGPT sends
them. If any byte of the protocol differed (a MAC, the number, the box, a signature over canonical JSON), the
pairing or the request would stop.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook  # noqa: E402
import passbook_link  # noqa: E402

pytestmark = pytest.mark.skipif(not passbook_link.available(), reason="pairing needs the `cryptography` package")

import passbook_agents as pa  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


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
    owner = tmp_path / "owner"
    owner.mkdir()
    monkeypatch.setenv("PASSBOOK_WEB_RELAYS", relay)
    monkeypatch.setenv("PASSBOOK_MACHINE_RELAY", relay)
    monkeypatch.setenv("HIVE_HOME", str(owner))
    passbook.set_values({"OPENAI_API_KEY": "sk-owner-secret-1", "ANTHROPIC_API_KEY": "sk-ant-secret-2"},
                        overwrite=True)
    cid = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    return {"owner": owner, "relay": relay, "url": f"{relay}/mcp/{cid}"}


class Connector:
    """A chat app's side of the connector: JSON-RPC over HTTP POST, nothing else."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.next = 0

    def post(self, message) -> tuple[int, str, dict]:
        request = urllib.request.Request(self.url, data=json.dumps(message).encode(), method="POST", headers={
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
            # A chat app names itself; Cloudflare turns away Python's default agent (error 1010) on the live relay.
            "User-Agent": "Claude-User (PassBook connector test)"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.status, response.read().decode(), dict(response.headers)
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(), dict(error.headers)

    def rpc(self, method: str, params=None) -> dict:
        self.next += 1
        status, text, _ = self.post({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params or {}})
        assert status == 200, text
        return json.loads(text)

    def tool(self, name: str, **arguments) -> dict:
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})["result"]
        text, said = result["content"][0]["text"], result["structuredContent"]
        if said.get("state") == "waiting-for-owner":
            # A model reads `"ok": true` as done; the first thing it reads says it is not, with the number to show.
            lead, text = text.split("\n\n", 1)
            assert lead.startswith("NOT CONNECTED YET.")
            assert not said.get("number") or f"tap {said['number']}" in lead
        assert json.loads(text) == said
        return {**result["structuredContent"], "isError": bool(result.get("isError"))}


def _in_thread(run) -> tuple[threading.Thread, dict]:
    out: dict = {}
    thread = threading.Thread(target=lambda: out.setdefault("answer", run()))
    thread.start()
    return thread, out


def _poll_owner(invite_id: str, until: set[str], seconds: float = 30) -> dict:
    deadline = time.monotonic() + seconds
    seen: dict = {}
    while time.monotonic() < deadline:
        seen = pa.invite_status(invite_id)
        if seen["status"] in until:
            return seen
        time.sleep(0.05)
    raise AssertionError(f"pairing never reached {until}: {seen}")


def _paired(world) -> tuple[Connector, dict, dict]:
    app = Connector(world["url"])
    started = app.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                     "clientInfo": {"name": "claude-ai", "version": "1.0"}})["result"]
    assert started["serverInfo"] == {"name": "passbook-connector", "version": "1"}
    status, text, _ = app.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert (status, text) == (202, "")

    made = pa.invite()
    assert "." in made["code"][len("pba1."):], "the code names the local relay"
    thread, out = _in_thread(lambda: app.tool("pair", code=made["code"]))
    seen = _poll_owner(made["inviteId"], {"matching"})
    thread.join(40)
    said = out["answer"]
    assert said["state"] == "waiting-for-owner" and not said["isError"], said
    assert said["number"] in seen["choices"], "the connector derives the number the Python owner does"
    assert seen["agentName"] == "Claude"
    return app, made, said


def test_the_connector_pairs_with_a_real_passbook_and_its_request_runs_as_passbook_use(world):
    app, made, said = _paired(world)
    assert app.tool("pair_status", wait_seconds=1)["state"] == "waiting-for-owner"
    approved = pa.approve(made["inviteId"], said["number"])
    assert approved["agent"]["name"] == "Claude"

    connected = app.tool("pair_status", wait_seconds=10)
    assert connected["state"] == "connected", connected
    assert connected["keys"] == ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]

    calls = []

    def use(operation, wait, *, vouched, root):
        calls.append((operation, vouched))
        # 2.0 is written by Python as "2.0" and by JavaScript as "2": the connector must check the signature
        # over what Python wrote.
        return {"ok": True, "result": {"status": 200, "body": '{"id":"chatcmpl-1"}', "seconds": 2.0},
                "request": {"id": "x" * 32}}

    body = {"model": "gpt", "temperature": 1.5e-7, "note": "naïve 😀 日本"}
    thread, out = _in_thread(lambda: app.tool(
        "credential_use", method="POST", url="https://api.openai.com/v1/chat/completions",
        headers={"Authorization": "Bearer {{OPENAI_API_KEY}}"}, body=body, reason="résumé ✓ the notes"))
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not pa.collect(use=use, run_async=False):
        time.sleep(0.05)
    thread.join(40)
    answer = out["answer"]
    assert answer == {"ok": True, "result": {"status": 200, "body": '{"id":"chatcmpl-1"}', "seconds": 2},
                      "isError": False}, answer

    operation, vouched = calls[0]
    name = pa.paired_name(pa.agents()[0])
    assert name.startswith("paired Claude id-") and vouched == name and operation["agentName"] == name
    assert operation["keys"] == ["OPENAI_API_KEY"]
    assert operation["parameters"]["headers"] == {"Authorization": "Bearer {{OPENAI_API_KEY}}"}
    assert operation["parameters"]["body"] == body
    assert operation["reason"] == "résumé ✓ the notes"
    assert operation["destination"] == "https://api.openai.com/v1/chat/completions"
    assert pa.collect(use=use, run_async=False) == 0, "an answered request is not handed out again"

    # list_credentials goes the same way, sealed, and answers names only.
    thread, out = _in_thread(lambda: app.tool("list_credentials"))
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not pa.collect(use=use, run_async=False):
        time.sleep(0.05)
    thread.join(40)
    listed = out["answer"]
    assert listed["ok"] and {row["name"] for row in listed["credentials"]} == {"ANTHROPIC_API_KEY", "OPENAI_API_KEY"}
    assert "sk-owner-secret-1" not in json.dumps(listed) and "sk-ant-secret-2" not in json.dumps(listed)

    thread, out = _in_thread(lambda: app.tool("list_credentials", search="openai"))
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not pa.collect(use=use, run_async=False):
        time.sleep(0.05)
    thread.join(40)
    assert [row["name"] for row in out["answer"]["credentials"]] == ["OPENAI_API_KEY"]


def test_a_wrong_number_ends_the_connectors_pairing(world):
    app, made, said = _paired(world)
    seen = pa.invite_status(made["inviteId"])
    wrong = next(choice for choice in seen["choices"] if choice != said["number"])
    with pytest.raises(pa.AgentError) as refused:
        pa.approve(made["inviteId"], wrong)
    assert refused.value.code == "wrong-number"
    declined = app.tool("pair_status", wait_seconds=5)
    assert declined["state"] == "declined" and declined["isError"]
    assert pa.agents() == []


def test_a_forged_code_never_reaches_the_number(world):
    app = Connector(world["url"])
    made = pa.invite()
    invite_id, _, relay = pa.parse_code(made["code"])
    forged = pa.make_code(invite_id, os.urandom(16), relay, pa.default_relay())
    thread, out = _in_thread(lambda: app.tool("pair", code=forged))
    seen = _poll_owner(invite_id, {"declined"})
    thread.join(40)
    assert "had not read your message" in seen["error"]
    assert out["answer"]["isError"] and "number" not in out["answer"]


def test_a_shared_key_connects_through_the_connector_with_no_number(world):
    """The owner said yes when they made the message (tests/test_passbook_share.py), so pair itself says connected."""
    app = Connector(world["url"])
    app.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "claude-ai"}})
    given: list = []
    pa._SHARES.clear()
    made = pa.share("OPENAI_API_KEY", seconds=3600, once=False, workspace="main",
                    grant=lambda agent, share: given.append((agent["name"], share["key"])) or (lambda: None))
    thread, out = _in_thread(lambda: app.tool("pair", code=made["code"]))
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and pa._advance_shares():
        time.sleep(0.05)
    thread.join(40)
    said = out["answer"]
    if said["state"] == "connecting":  # a chat app's tool call is short; the next one has it
        said = app.tool("pair_status", wait_seconds=10)
    assert said["state"] == "connected" and "number" not in said and not said["isError"], said
    assert said["keys"] == ["OPENAI_API_KEY"] and said["shared"]["key"] == "OPENAI_API_KEY"
    assert "{{OPENAI_API_KEY}}" in said["say"] and given == [("Claude", "OPENAI_API_KEY")]
    pa._SHARES.clear()
