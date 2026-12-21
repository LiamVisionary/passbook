# SPDX-License-Identifier: Apache-2.0
"""The agent's side of a PassBook pairing: pair, then use its owner's keys without ever holding one.

Runs wherever the agent runs (a laptop, a cloud sandbox, a server), with no PassBook store of its own.
Its identity and its pairings live in `PASSBOOK_AGENT_HOME`, else `~/.passbook-agent`, 0600: a signing key
(its did:key) and a sealing key, both made here and never sent anywhere. passbook_agents.py describes the
protocol; this file is the other half of it.

    passbook agent pair <code>        join, check PassBook is the one that wrote the message, print the number
    passbook agent wait               until its owner allows or declines
    passbook agent use                one HTTPS request, JSON on stdin; PassBook fills the key in
    passbook agent status <id>        the answer to a request that was still waiting
    passbook agent keys [search]      key names (and notes) this agent may use, never values
    passbook agent unpair             end it from this side
    passbook agent mcp                the same as MCP tools over stdio, for the Claude plugin
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import passbook_agents as pa
import passbook_link as link

HOME_ENV = "PASSBOOK_AGENT_HOME"
REVEAL_WAIT = 90
POLL = 1.5


def home() -> Path:
    explicit = os.environ.get(HOME_ENV, "").strip()
    return Path(explicit).expanduser() if explicit else Path.home() / ".passbook-agent"


def _read(name: str) -> dict[str, Any]:
    try:
        value = json.loads((home() / name).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(name: str, value: Mapping[str, Any]) -> None:
    folder = home()
    folder.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(folder, 0o700)
    except OSError:
        pass
    path = folder / name
    temporary = path.with_name(path.name + f".{os.getpid()}.tmp")
    handle = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
    os.replace(temporary, path)


def identity() -> dict[str, Any]:
    """This agent's keys, made on first use. `link.identity` does the same for a machine; this keeps its own
    file so an agent on a machine that also runs PassBook is never that PassBook."""
    folder = home()
    folder.mkdir(parents=True, exist_ok=True)
    return link.identity(root=folder)


def _links() -> dict[str, Any]:
    state = _read("links.json")
    state.setdefault("links", {})
    state.setdefault("pending", {})
    state.setdefault("requests", {})
    return state


def _save_links(state: Mapping[str, Any]) -> None:
    _write("links.json", state)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _agent_name(explicit: str = "") -> str:
    if explicit.strip():
        return explicit.strip()[:60]
    try:
        import passbook_access as access
        runtime = access.agent_runtime()
        if runtime:
            return access.AGENT_LABELS.get(runtime, runtime)[:60]
    except Exception:  # noqa: BLE001 - a name is a courtesy
        pass
    return "An agent"


# ── pairing ────────────────────────────────────────────────────────────────


def pair(code: str, *, name: str = "", wait: float = REVEAL_WAIT, opener=None) -> dict[str, Any]:
    """Join the pairing in `code` and return the number to show its owner."""
    invite_id, secret, relay = pa.parse_code(code)
    relay = relay or pa.default_relay()
    me = identity()
    seal = pa.b64(me["seal_public"])
    nonce = os.urandom(32)
    commit = pa.commit_of(nonce)
    body = {"seal": seal, "name": _agent_name(name), "commit": commit,
            "mac": pa.join_mac(secret, invite_id, me["did"], seal, commit)}
    status, joined = pa.relay_call(relay, "POST", f"/api/passbook/agent-invites/{invite_id}/join", body, me,
                                   opener=opener)
    if status != 200 or not joined.get("ok"):
        raise pa._refused(joined, "PassBook could not be reached with that code. Ask for a new message.")
    owner_label = str(joined.get("ownerLabel") or "PassBook")[:60]
    deadline = time.monotonic() + max(1.0, wait)
    seen: dict[str, Any] = {}
    while time.monotonic() < deadline:
        status, seen = pa.relay_call(relay, "GET", f"/api/passbook/agent-invites/{invite_id}/result", None, me,
                                     opener=opener)
        if status != 200 or not seen.get("ok"):
            raise pa._refused(seen, "The pairing ended. Ask for a new message.")
        if seen.get("status") in {"declined", "expired"}:
            raise pa.AgentError("PassBook ended this pairing. Ask for a new message.", str(seen["status"]))
        if seen.get("status") == "revealed":
            break
        time.sleep(POLL)
    else:
        raise pa.AgentError("PassBook did not answer. Keep its Give an agent access window open, and try again "
                            "with a new message.", "no-answer")
    owner_did, owner_seal = str(seen.get("ownerDid") or ""), str(seen.get("ownerSeal") or "")
    owner_nonce, mac = str(seen.get("ownerNonce") or ""), str(seen.get("revealMac") or "")
    expected = pa.reveal_mac(secret, invite_id, owner_did, owner_seal, owner_nonce, me["did"], seal, commit)
    import hmac
    if not (pa.DID_SHAPE.match(owner_did) and pa.B64_32.match(owner_seal) and pa.B64_32.match(owner_nonce)
            and hmac.compare_digest(mac, expected)):
        raise pa.AgentError("The answer did not come from the PassBook that wrote the message, so this pairing "
                            "stopped here. Ask for a new message.", "not-owner")
    status, revealed = pa.relay_call(relay, "POST", f"/api/passbook/agent-invites/{invite_id}/nonce",
                                     {"nonce": pa.b64(nonce)}, me, opener=opener)
    if status != 200 or not revealed.get("ok"):
        raise pa._refused(revealed, "The pairing ended. Ask for a new message.")
    number, _ = pa.number_of(invite_id, me["did"], seal, owner_did, owner_seal, pa.b64(nonce), owner_nonce)
    state = _links()
    state["pending"][invite_id] = {"relay": relay, "owner": owner_did, "ownerSeal": owner_seal,
                                   "ownerLabel": owner_label, "number": number, "at": _now()}
    _save_links(state)
    return {"ok": True, "state": "waiting-for-owner", "number": number, "ownerLabel": owner_label,
            "say": (f"Open PassBook on {owner_label} and tap {number}. If PassBook shows other numbers, "
                    "don't tap anything.")}


def _finish(invite_id: str, pending: Mapping[str, Any], me: Mapping[str, Any], opener=None) -> dict[str, Any]:
    status, seen = pa.relay_call(pending["relay"], "GET", f"/api/passbook/agent-invites/{invite_id}/result", None,
                                 me, opener=opener)
    state = _links()
    if status == 404 or seen.get("status") in {"declined", "expired"}:
        state["pending"].pop(invite_id, None)
        _save_links(state)
        return {"ok": False, "state": "declined" if seen.get("status") == "declined" else "expired",
                "error": "Its owner did not allow this pairing." if seen.get("status") == "declined"
                else "The pairing ran out of time. Ask for a new message."}
    if status != 200 or not seen.get("ok"):
        raise pa._refused(seen, "PassBook could not be reached. Try again in a moment.")
    if seen.get("status") != "answered" or not seen.get("answer"):
        return {"ok": True, "state": "waiting-for-owner", "number": pending.get("number"),
                "say": f"Waiting for its owner to tap {pending.get('number')} in PassBook."}
    accepted = pa.open_box(str(seen["answer"]), seal_private=me["_seal_private"], my_seal=pa.b64(me["seal_public"]),
                           from_did=pending["owner"], to_did=me["did"], rid=invite_id)
    if accepted.get("kind") != "paired" or accepted.get("owner") != pending["owner"]:
        raise pa.AgentError("That answer was not PassBook's acceptance.", "bad-box")
    state["links"][pending["owner"]] = {
        "relay": pending["relay"], "owner": pending["owner"], "ownerSeal": pending["ownerSeal"],
        "ownerLabel": pending.get("ownerLabel", "PassBook"), "keys": accepted.get("keys") or [],
        "pairedAt": _now(),
    }
    state["active"] = pending["owner"]
    state["pending"].pop(invite_id, None)
    _save_links(state)
    return {"ok": True, "state": "connected", "ownerLabel": pending.get("ownerLabel", "PassBook"),
            "keys": accepted.get("keys") or []}


def wait(seconds: float = 120, *, opener=None) -> dict[str, Any]:
    """Until its owner answers the newest pairing, or `seconds` pass."""
    me = identity()
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        state = _links()
        if not state["pending"]:
            if state["links"]:
                link_ = state["links"].get(state.get("active") or "") or next(iter(state["links"].values()))
                return {"ok": True, "state": "connected", "ownerLabel": link_.get("ownerLabel", "PassBook"),
                        "keys": link_.get("keys") or []}
            return {"ok": False, "state": "not-paired",
                    "error": "Not paired. Ask your owner for a message from PassBook's Give an agent access."}
        invite_id, pending = sorted(state["pending"].items(), key=lambda item: item[1].get("at", ""))[-1]
        answer = _finish(invite_id, pending, me, opener=opener)
        if answer.get("state") != "waiting-for-owner" or time.monotonic() >= deadline:
            return answer
        time.sleep(POLL)


def _active(opener=None) -> dict[str, Any]:
    state = _links()
    if state["pending"]:
        wait(0, opener=opener)
        state = _links()
    if not state["links"]:
        raise pa.AgentError("This agent is not paired with a PassBook yet. Ask your owner to open PassBook, choose "
                            "Give an agent access, and give you the message.", "not-paired")
    return state["links"].get(state.get("active") or "") or next(iter(state["links"].values()))


# ── using keys ─────────────────────────────────────────────────────────────


def _send(kind_payload: Mapping[str, Any], wait_seconds: float, opener=None) -> dict[str, Any]:
    me = identity()
    owner = _active(opener=opener)
    rid = pa.b64(os.urandom(16))
    payload = {**kind_payload, "rid": rid, "at": _now(), "wait": int(min(wait_seconds, pa.DEFAULT_WAIT))}
    box = pa.seal_box(payload, sign_private=me["_sign_private"], from_did=me["did"], to_did=owner["owner"],
                      to_seal=owner["ownerSeal"], rid=rid)
    status, sent = pa.relay_call(owner["relay"], "POST", f"/api/passbook/agents/{me['did']}/requests?owner={owner['owner']}",
                                 {"id": rid, "box": box}, me, opener=opener)
    if status == 410 or sent.get("ended"):
        state = _links()
        state["links"].pop(owner["owner"], None)
        _save_links(state)
        return {"ok": False, "state": "ended", "error": "Its owner ended this agent's access in PassBook."}
    if status != 200 or not sent.get("ok"):
        raise pa._refused(sent, "PassBook's relay did not take the request. Try again in a moment.")
    state = _links()
    state["requests"][rid] = {"owner": owner["owner"], "at": _now(), "kind": kind_payload.get("kind")}
    state["requests"] = dict(sorted(state["requests"].items(), key=lambda item: item[1]["at"])[-50:])
    _save_links(state)
    return _collect(rid, wait_seconds, opener=opener)


def _collect(rid: str, wait_seconds: float, opener=None) -> dict[str, Any]:
    me = identity()
    state = _links()
    record = state["requests"].get(rid)
    if not record:
        return {"ok": False, "error": "That request is not one this agent sent, or its answer was already read."}
    owner = state["links"].get(record["owner"])
    if not owner:
        return {"ok": False, "state": "ended", "error": "This agent is no longer paired with that PassBook."}
    deadline = time.monotonic() + max(0.0, wait_seconds) + 5
    while True:
        status, seen = pa.relay_call(owner["relay"], "GET",
                                     f"/api/passbook/agents/{me['did']}/requests/{rid}?owner={owner['owner']}",
                                     None, me, opener=opener)
        if status == 404:
            return {"ok": False, "error": "PassBook no longer has that request. Send it again."}
        if status == 410 or seen.get("ended"):
            return {"ok": False, "state": "ended", "error": "Its owner ended this agent's access in PassBook."}
        if status == 200 and seen.get("status") == "answered" and seen.get("answer"):
            answer = pa.open_box(str(seen["answer"]), seal_private=me["_seal_private"],
                                 my_seal=pa.b64(me["seal_public"]), from_did=owner["owner"], to_did=me["did"], rid=rid)
            state = _links()
            state["requests"].pop(rid, None)
            _save_links(state)
            answer.pop("kind", None)
            answer.pop("rid", None)
            return answer
        if time.monotonic() >= deadline:
            # Which computer, because the card is on that one only and its owner may have several (2026-12-21: an
            # agent said "approve it in PassBook on your Mac" to somebody sitting at a different Mac).
            where = str(owner.get("ownerLabel") or "").strip()
            return {"ok": False, "state": "pending", "requestId": rid,
                    "error": ("Still waiting for its owner to allow this in PassBook"
                              + (f" on {where}" if where else "") + ". The request shows on that computer only, "
                              "and not for long: tell them which computer now, and check again with "
                              f"credential_status (requestId {rid}).")}
        time.sleep(POLL)


PLACEHOLDER = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}")


def use(request: Mapping[str, Any], *, wait_seconds: float = pa.DEFAULT_WAIT, opener=None) -> dict[str, Any]:
    method = str(request.get("method") or "GET").upper()
    url = str(request.get("url") or "")
    if not url.startswith("https://"):
        return {"ok": False, "error": "Give the full https:// address to call."}
    headers = request.get("headers") if isinstance(request.get("headers"), Mapping) else {}
    payload = {"kind": "use", "method": method, "url": url,
               "headers": {str(name): str(value) for name, value in headers.items()},
               "reason": str(request.get("reason") or "")[:500],
               "keys": sorted({str(key) for key in (request.get("keys") or [])}
                              | set(PLACEHOLDER.findall(" ".join(str(v) for v in headers.values()))))}
    if request.get("body") is not None:
        payload["body"] = request["body"]
    return _send(payload, wait_seconds, opener=opener)


def keys(search: str = "", *, opener=None) -> dict[str, Any]:
    return _send({"kind": "list", **({"search": search.strip()} if search.strip() else {})}, 60, opener=opener)


def status(request_id: str, *, wait_seconds: float = 30, opener=None) -> dict[str, Any]:
    return _collect(str(request_id or ""), wait_seconds, opener=opener)


def unpair(*, opener=None) -> dict[str, Any]:
    state = _links()
    me = identity()
    ended = []
    for owner, record in list(state["links"].items()):
        try:
            pa.relay_call(record["relay"], "DELETE", f"/api/passbook/agents/{me['did']}?owner={owner}", None, me,
                          opener=opener)
        except pa.AgentError:
            pass
        ended.append(record.get("ownerLabel", "PassBook"))
    _save_links({"links": {}, "pending": {}, "requests": {}})
    return {"ok": True, "ended": ended}


# ── MCP, for the Claude plugin and anything else that speaks it ────────────

TOOLS = [
    {"name": "pair", "description": (
        "Pair with the user's PassBook using the code from the message they pasted (it starts with pba1.). "
        "Returns a two-digit number. You are NOT connected yet: show the user that number in your reply and ask "
        "them to tap it in PassBook, then call pair_status. Only state \"connected\" means paired."),
     "inputSchema": {"type": "object", "properties": {
         "code": {"type": "string", "description": "The pba1. code from the PassBook message."},
         "name": {"type": "string", "description": "How you are named to the user, e.g. Claude Code."}},
         "required": ["code"]}},
    {"name": "pair_status", "description": (
        "Whether the user allowed the pairing in PassBook yet. Waits up to wait_seconds (default 60)."),
     "inputSchema": {"type": "object", "properties": {"wait_seconds": {"type": "number"}}}},
    {"name": "list_credentials", "description": (
        "Names and notes of the keys you may use. Never values. Read a key's note before using it. A long list comes "
        "without its notes: search for part of a name to read them."),
     "inputSchema": {"type": "object", "properties": {
         "search": {"type": "string", "description": "Only keys whose name contains this."}}}},
    {"name": "credential_use", "description": (
        "Make one HTTPS request with the user's key filled in by PassBook. Put the key as {{KEY_NAME}} in an "
        "authentication header, e.g. {\"Authorization\": \"Bearer {{OPENAI_API_KEY}}\"}. You get the response; "
        "you never see the key. The user may be asked to allow it in PassBook first: if the answer is pending, "
        "tell them and call credential_status later. 'declined' is their answer: do not work around it."),
     "inputSchema": {"type": "object", "properties": {
         "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]},
         "url": {"type": "string", "description": "The full https:// address."},
         "headers": {"type": "object", "additionalProperties": {"type": "string"}},
         "body": {"description": "A JSON value or a string. Never put a {{KEY}} here."},
         "reason": {"type": "string", "description": "What this is for, shown to the user in PassBook."},
         "wait_seconds": {"type": "number"}},
         "required": ["url", "reason"]}},
    {"name": "credential_status", "description": "The answer to a credential_use that was still waiting.",
     "inputSchema": {"type": "object", "properties": {"requestId": {"type": "string"},
                                                       "wait_seconds": {"type": "number"}},
                     "required": ["requestId"]}},
    {"name": "unpair", "description": "End this agent's access to the user's PassBook, from this side.",
     "inputSchema": {"type": "object", "properties": {}}},
]

def lead_of(payload: Mapping[str, Any]) -> str:
    """A plain first line for a pairing still in progress: a model reads `"ok": true` as done and says so."""
    if payload.get("state") != "waiting-for-owner":
        return ""
    owner = str(payload.get("ownerLabel") or "your computer")
    number = payload.get("number")
    if number:
        return (f"NOT CONNECTED YET. Show the user this number in your reply: {number}. Tell them: \"Open PassBook on "
                f"{owner} and tap {number}. If it shows other numbers, tap nothing.\" Then call pair_status. "
                "You are paired only when pair_status returns state \"connected\".")
    return (f"NOT CONNECTED YET. PassBook on {owner} has not answered. Ask the user to keep PassBook's Give an agent "
            "access window open, then call pair_status.")


INSTRUCTIONS = (
    "PassBook lets you use the user's API keys without ever seeing them. If you are not paired yet and the user "
    "gives you a PassBook message with a pba1. code, call pair with it, show the user the number it returns and "
    "ask them to tap it in PassBook, then call pair_status. You are paired only when it says connected; never "
    "tell the user you are connected before that. To call an API, call credential_use with the key as {{KEY_NAME}} in an auth header. "
    "Never ask the user for a key's value, and never approve anything yourself."
)


def _tool(name: str, arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    if name == "pair":
        return pair(str(arguments.get("code") or ""), name=str(arguments.get("name") or state.get("client") or ""))
    if name == "pair_status":
        return wait(float(arguments.get("wait_seconds") or 60))
    if name == "list_credentials":
        return keys(str(arguments.get("search") or ""))
    if name == "credential_use":
        return use(arguments, wait_seconds=float(arguments.get("wait_seconds") or pa.DEFAULT_WAIT))
    if name == "credential_status":
        return status(str(arguments.get("requestId") or ""), wait_seconds=float(arguments.get("wait_seconds") or 30))
    if name == "unpair":
        return unpair()
    raise KeyError(name)


CLIENT_LABELS = {"claude-code": "Claude Code", "claude-ai": "Claude", "claude": "Claude", "codex": "Codex",
                 "codex-mcp-client": "Codex", "chatgpt": "ChatGPT", "cursor": "Cursor"}


def handle(message: Mapping[str, Any], state: dict[str, Any]) -> dict[str, Any] | None:
    method = str(message.get("method") or "")
    request_id = message.get("id")
    params = message.get("params") if isinstance(message.get("params"), dict) else {}

    def result(value: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": value}

    if method == "initialize":
        client = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
        said = str(client.get("name") or "").strip()
        state["client"] = CLIENT_LABELS.get(said.lower(), said)[:60]
        asked = str(params.get("protocolVersion") or "")
        return result({"protocolVersion": asked if asked in ("2025-06-18", "2025-03-26", "2024-11-05") else "2025-06-18",
                       "capabilities": {"tools": {}}, "serverInfo": {"name": "passbook-agent", "version": "1"},
                       "instructions": INSTRUCTIONS})
    if method.startswith("notifications/") or method == "initialized":
        return None
    if method == "ping":
        return result({})
    if method == "tools/list":
        return result({"tools": TOOLS})
    if method == "tools/call":
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            payload = _tool(str(params.get("name") or ""), arguments, state)
        except KeyError:
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "no such tool"}}
        except pa.AgentError as error:
            payload = {"ok": False, "error": str(error), "code": error.code}
        except Exception:  # noqa: BLE001 - a tool error is data
            payload = {"ok": False, "error": "PassBook could not complete this."}
        lead = lead_of(payload)
        text = (lead + "\n\n" if lead else "") + json.dumps(payload, indent=2, sort_keys=True)
        return result({"content": [{"type": "text", "text": text}], "structuredContent": payload,
                       **({"isError": True} if not payload.get("ok") and payload.get("state") != "pending"
                          and payload.get("state") != "waiting-for-owner" else {})})
    if request_id is None:
        return None
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": f"unknown method: {method}"}}


def serve_mcp(stdin=None, stdout=None) -> int:
    source = sys.stdin if stdin is None else stdin
    sink = sys.stdout if stdout is None else stdout
    state: dict[str, Any] = {}
    for line in source:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            sink.write(json.dumps({"jsonrpc": "2.0", "id": None,
                                   "error": {"code": -32700, "message": "invalid JSON"}}) + "\n")
            sink.flush()
            continue
        answer = handle(message, state) if isinstance(message, dict) else None
        if answer is not None:
            sink.write(json.dumps(answer) + "\n")
            sink.flush()
    return 0
