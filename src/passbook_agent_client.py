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

import contextlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

import passbook
import passbook_agents as pa
import passbook_link as link

HOME_ENV = "PASSBOOK_AGENT_HOME"
REVEAL_WAIT = 90
POLL = 1.5
SHARE_WAIT = 45  # PassBook answers a shared key by itself, in seconds
# PassBook looks for requests every two to six seconds. One it has not taken by now is not being looked for, and
# nothing is said about it sooner: "that computer is asleep" has to be true.
PICKUP_SECONDS = 20
# How long PassBook gets to say where a request is. It looks every two seconds once it has taken one.
STATUS_SECONDS = 12
# Seconds between tries when the relay fails or cannot be reached, 28 in all: on 2026-12-22 its database refused everyone
# for at least 11 seconds at a time. A question about a request already sent gives up after the first four.
SEND_AGAIN = (0.5, 1.0, 2.0, 4.0, 5.0, 5.0, 5.0, 5.0)


def home() -> Path:
    explicit = os.environ.get(HOME_ENV, "").strip()
    return Path(explicit).expanduser() if explicit else Path.home() / ".passbook-agent"


def _read(name: str) -> dict[str, Any]:
    try:
        value = json.loads((home() / name).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}
    except OSError:  # there, and unreadable just now: taken for empty, the next write would forget the pairing
        raise pa.AgentError("This agent could not read its own pairing. Try again in a moment.", "busy") from None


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


@contextlib.contextmanager
def _changing() -> Iterator[dict[str, Any]]:
    """Read, change and write this agent's pairings as one step: several chats of one agent run at once and share
    them, and a request or a pairing that one of them saved could be overwritten by another."""
    with passbook.store_lock(home() / "links.json"):
        state = _links()
        yield state
        _save_links(state)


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
    """Join the pairing in `code` and return the number to show its owner. A shared key's code has its owner's yes in
    it already, so there is no number: this waits the few seconds PassBook takes, and returns connected."""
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
    if hmac.compare_digest(owner_nonce, pa.share_nonce(secret, invite_id)):
        with _changing() as state:
            state.pop("ended", None)
            state["pending"][invite_id] = {"relay": relay, "owner": owner_did, "ownerSeal": owner_seal,
                                           "ownerLabel": owner_label, "share": True, "at": _now()}
        return _wait_for(invite_id, SHARE_WAIT, me, opener=opener)
    number, _ = pa.number_of(invite_id, me["did"], seal, owner_did, owner_seal, pa.b64(nonce), owner_nonce)
    with _changing() as state:
        state.pop("ended", None)
        state["pending"][invite_id] = {"relay": relay, "owner": owner_did, "ownerSeal": owner_seal,
                                       "ownerLabel": owner_label, "number": number, "at": _now()}
    return {"ok": True, "state": "waiting-for-owner", "number": number, "ownerLabel": owner_label,
            "say": (f"Open PassBook on {owner_label} and tap {number}. If PassBook shows other numbers, "
                    "don't tap anything.")}


def _finish(invite_id: str, pending: Mapping[str, Any], me: Mapping[str, Any], opener=None) -> dict[str, Any]:
    status, seen = pa.relay_call(pending["relay"], "GET", f"/api/passbook/agent-invites/{invite_id}/result", None,
                                 me, opener=opener)
    if status == 404 or seen.get("status") in {"declined", "expired"}:
        with _changing() as state:
            state["pending"].pop(invite_id, None)
            state["ended"] = {"state": "declined" if seen.get("status") == "declined" else "expired",
                              "ownerLabel": pending.get("ownerLabel", "PassBook"), "at": _now()}
            return _ended_pairing(state)
    if status != 200 or not seen.get("ok"):
        raise pa._refused(seen, "PassBook could not be reached. Try again in a moment.")
    if seen.get("status") != "answered" or not seen.get("answer"):
        if pending.get("share"):
            return {"ok": True, "state": "connecting", "ownerLabel": pending.get("ownerLabel", "PassBook"),
                    "say": "PassBook is still connecting this shared key. Its owner has nothing to do."}
        return {"ok": True, "state": "waiting-for-owner", "number": pending.get("number"),
                "say": f"Waiting for its owner to tap {pending.get('number')} in PassBook."}
    accepted = pa.open_box(str(seen["answer"]), seal_private=me["_seal_private"], my_seal=pa.b64(me["seal_public"]),
                           from_did=pending["owner"], to_did=me["did"], rid=invite_id)
    if accepted.get("kind") != "paired" or accepted.get("owner") != pending["owner"]:
        raise pa.AgentError("That answer was not PassBook's acceptance.", "bad-box")
    with _changing() as state:
        state["links"][pending["owner"]] = {
            "relay": pending["relay"], "owner": pending["owner"], "ownerSeal": pending["ownerSeal"],
            "ownerLabel": pending.get("ownerLabel", "PassBook"), "keys": accepted.get("keys") or [],
            "pairedAt": _now(),
        }
        state["active"] = pending["owner"]
        state["pending"].pop(invite_id, None)
        state.pop("ended", None)
    shared = accepted.get("share") if isinstance(accepted.get("share"), dict) else None
    return {"ok": True, "state": "connected", "ownerLabel": pending.get("ownerLabel", "PassBook"),
            "keys": accepted.get("keys") or [], **({"shared": shared, "say": _shared_words(shared)} if shared else {})}


def _shared_words(shared: Mapping[str, Any]) -> str:
    how_long = ("for one request" if shared.get("once") else f"until {shared['until']}" if shared.get("until")
                else "until its owner ends it")
    return (f"Connected. You can use {shared.get('key')} {how_long}: put {{{{{shared.get('key')}}}}} in an authentication "
            "header. Its owner has nothing to tap. Carry on with what they asked for.")


def _wait_for(invite_id: str, seconds: float, me: Mapping[str, Any], opener=None) -> dict[str, Any]:
    """Until PassBook answers this one pairing, or `seconds` pass."""
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        pending = _links()["pending"].get(invite_id)
        if pending is None:
            return wait(0, opener=opener)
        answer = _finish(invite_id, pending, me, opener=opener)
        if answer.get("state") not in IN_PROGRESS or time.monotonic() >= deadline:
            return answer
        time.sleep(POLL)


IN_PROGRESS = ("waiting-for-owner", "connecting")
ENDED_PAIRING_SECONDS = 3600  # how long pair_status speaks of a pairing that did not go through


def _paired_already(state: Mapping[str, Any]) -> str:
    """" This agent is still paired with PassBook on X, since …", or "" when it is paired with none."""
    link_ = state["links"].get(state.get("active") or "") or next(iter(state["links"].values()), None)
    if not link_:
        return ""
    since = f", since {link_['pairedAt']}" if link_.get("pairedAt") else ""
    return f" This agent is still paired with PassBook on {link_.get('ownerLabel') or 'another computer'}{since}."


def _ended_pairing(state: Mapping[str, Any]) -> dict[str, Any]:
    ended = state["ended"]
    return {"ok": False, "state": ended["state"], "ownerLabel": ended["ownerLabel"],
            "error": ("Its owner did not allow this pairing." if ended["state"] == "declined"
                      else "The pairing ran out of time. Ask for a new message.") + _paired_already(state)}


def wait(seconds: float = 120, *, opener=None) -> dict[str, Any]:
    """Until its owner answers the newest pairing, or `seconds` pass."""
    me = identity()
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        state = _links()
        if not state["pending"]:
            if state.get("ended") and _age(state["ended"]) < ENDED_PAIRING_SECONDS:
                return _ended_pairing(state)  # not "connected", which would be about an older pairing
            if state["links"]:
                link_ = state["links"].get(state.get("active") or "") or next(iter(state["links"].values()))
                return {"ok": True, "state": "connected", "ownerLabel": link_.get("ownerLabel", "PassBook"),
                        "pairedAt": link_.get("pairedAt", ""), "keys": link_.get("keys") or []}
            return {"ok": False, "state": "not-paired",
                    "error": "Not paired. Ask your owner for a message from PassBook's Give an agent access."}
        invite_id, pending = sorted(state["pending"].items(), key=lambda item: item[1].get("at", ""))[-1]
        answer = _finish(invite_id, pending, me, opener=opener)
        if answer.get("state") not in IN_PROGRESS or time.monotonic() >= deadline:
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


def _post(kind_payload: Mapping[str, Any], owner: Mapping[str, Any], wait_seconds: float, me: Mapping[str, Any],
          opener=None, tries: int | None = None) -> tuple[str, int, dict[str, Any]]:
    """Seal one request to PassBook and leave it on the relay: (its id, the relay's status, the relay's answer).

    A relay that fails for a moment is asked again with the same id. It keeps one request per id, so none runs twice."""
    rid = pa.b64(os.urandom(16))
    payload = {**kind_payload, "rid": rid, "at": _now(), "wait": int(min(wait_seconds, pa.DEFAULT_WAIT)),
               "room": pa.MAX_ANSWER}
    box = pa.seal_box(payload, sign_private=me["_sign_private"], from_did=me["did"], to_did=owner["owner"],
                      to_seal=owner["ownerSeal"], rid=rid)
    path = f"/api/passbook/agents/{me['did']}/requests?owner={owner['owner']}"
    unsure = False  # an earlier try may have arrived although its reply did not
    for pause in (*SEND_AGAIN[:tries], None):
        try:
            status, sent = pa.relay_call(owner["relay"], "POST", path, {"id": rid, "box": box}, me, opener=opener)
        except pa.AgentError:
            if pause is None:
                raise
            status, sent = 0, {}
        if status == 409 and unsure:
            return rid, 200, {"ok": True, "id": rid}
        if pause is None or 0 < status < 500:
            break
        unsure = True
        time.sleep(pause)
    return rid, status, sent


def _look(rid: str, owner: Mapping[str, Any], me: Mapping[str, Any], opener=None) -> tuple[int, dict[str, Any]]:
    return pa.relay_call(owner["relay"], "GET", f"/api/passbook/agents/{me['did']}/requests/{rid}?owner={owner['owner']}",
                         None, me, opener=opener)


def _opened(seen: Mapping[str, Any], rid: str, owner: Mapping[str, Any], me: Mapping[str, Any]) -> dict[str, Any]:
    answer = pa.open_box(str(seen["answer"]), seal_private=me["_seal_private"], my_seal=pa.b64(me["seal_public"]),
                         from_did=owner["owner"], to_did=me["did"], rid=rid)
    answer.pop("kind", None)
    answer.pop("rid", None)
    return answer


def _forget_request(rid: str) -> None:
    with _changing() as state:
        state["requests"].pop(rid, None)


ENDED = {"ok": False, "state": "ended",
         "error": "Its owner ended this agent's access in PassBook, or that PassBook no longer knows this agent. To use "
                  "keys again, ask them for a new message from Give an agent access."}


def _said_by(owner: Mapping[str, Any], answer: dict[str, Any]) -> dict[str, Any]:
    """`answer`, saying which PassBook it came from when that could be mistaken.

    On 2026-12-22 an agent paired with one of its owner's computers was given a pairing for the other. While that one
    waited for a tap, its list of keys came from the first, and it told its owner the tap had gone through."""
    state = _links()
    ended = state.get("ended") if _age(state.get("ended") or {}) < ENDED_PAIRING_SECONDS else None
    if len(state["links"]) + len(state["pending"]) + bool(ended) < 2:
        return answer
    answer = {**answer, "passbook": owner.get("ownerLabel") or "PassBook"}
    if ended:
        answer["pairing"] = {"state": ended["state"], "ownerLabel": ended["ownerLabel"]}
    if state["pending"]:
        newest = sorted(state["pending"].values(), key=lambda item: item.get("at", ""))[-1]
        answer["pairing"] = {"state": "connecting" if newest.get("share") else "waiting-for-owner",
                             "ownerLabel": newest.get("ownerLabel") or "PassBook",
                             **({} if newest.get("share") else {"number": newest.get("number")})}
    return answer


def _send(kind_payload: Mapping[str, Any], wait_seconds: float, opener=None) -> dict[str, Any]:
    me = identity()
    owner = _active(opener=opener)
    rid, status, sent = _post(kind_payload, owner, wait_seconds, me, opener=opener)
    if status == 410 or sent.get("ended"):
        with _changing() as state:
            state["links"].pop(owner["owner"], None)
        return dict(ENDED)
    if status != 200 or not sent.get("ok"):
        raise pa._refused(sent, "PassBook's relay did not take the request. Try again in a moment.")
    with _changing() as state:
        state["requests"][rid] = {"owner": owner["owner"], "at": _now(), "kind": kind_payload.get("kind")}
        state["requests"] = dict(sorted(state["requests"].items(), key=lambda item: item[1]["at"])[-50:])
    return _collect(rid, wait_seconds, opener=opener)


def _collect(rid: str, wait_seconds: float, opener=None) -> dict[str, Any]:
    state = _links()
    record = state["requests"].get(rid)
    if not record:
        return {"ok": False, "error": "That request is not one this agent sent, or its answer was already read."}
    owner = state["links"].get(record["owner"])
    if not owner:
        return dict(ENDED)
    return _said_by(owner, _answer_to(rid, record, owner, wait_seconds, opener=opener))


TOO_OLD_TO_SIGN = ("That PassBook is an older version that cannot sign transactions. Nothing was asked or "
                   "signed. Ask the user to update PassBook there.")


def _answer_to(rid: str, record: Mapping[str, Any], owner: Mapping[str, Any], wait_seconds: float,
               opener=None) -> dict[str, Any]:
    me = identity()
    started = time.monotonic()
    deadline = started + max(0.0, wait_seconds) + 5
    # Asked about later, it is given that long again if the agent will wait: its computer may have just woken up.
    pickup = started + max(PICKUP_SECONDS - _age(record), min(PICKUP_SECONDS, max(0.0, wait_seconds)))
    while True:
        try:
            status, seen = _look(rid, owner, me, opener=opener)
        except pa.AgentError:  # the network went for a moment: the request is safe on the relay, so keep looking
            status, seen = 0, {}
        if status == 410 or seen.get("ended"):
            return dict(ENDED)
        if status == 200 and seen.get("status") == "answered" and seen.get("answer"):
            answer = _opened(seen, rid, owner, me)
            _forget_request(rid)
            if record.get("kind") == "transact" and "does not know that kind" in str(answer.get("error") or ""):
                return {"ok": False, "code": "update-passbook", "error": TOO_OLD_TO_SIGN}
            return answer
        now = time.monotonic()
        waiting = str(seen.get("status") or "")
        if status == 404 or now >= (pickup if waiting == "pending" else deadline):
            return _explain(rid, owner, me, "gone" if status == 404 else waiting, opener=opener)
        time.sleep(POLL)


def _age(record: Mapping[str, Any]) -> float:
    try:
        sent = datetime.fromisoformat(str(record.get("at")).replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    return max(0.0, (datetime.now(timezone.utc) - sent).total_seconds())


def _ask_where(rid: str, owner: Mapping[str, Any], me: Mapping[str, Any], opener=None) -> dict[str, Any]:
    """Ask PassBook itself what became of request `rid`; {} when it does not say."""
    try:
        question, status, sent = _post({"kind": "status", "of": rid}, owner, STATUS_SECONDS, me, opener=opener, tries=4)
        deadline = time.monotonic() + STATUS_SECONDS
        while status == 200 and sent.get("ok") and time.monotonic() < deadline:
            seen_status, seen = _look(question, owner, me, opener=opener)
            if seen_status != 200:
                break
            if seen.get("status") == "answered" and seen.get("answer"):
                return _opened(seen, question, owner, me)
            time.sleep(POLL)
    except pa.AgentError:
        pass
    return {}


def _explain(rid: str, owner: Mapping[str, Any], me: Mapping[str, Any], relay_says: str, opener=None) -> dict[str, Any]:
    """No answer yet: say what is really happening, from PassBook's own word where it gives it.

    An agent used to say "waiting for you to allow this" whatever the reason was. On 2026-12-22 one told its owner to
    allow, and then to restart PassBook for, two requests that a standing yes had already let through."""
    said = _ask_where(rid, owner, me, opener=opener) if relay_says not in ("pending", "") else {}
    about = said.pop("about", None)
    now = str(about.get("now") or "") if isinstance(about, Mapping) else ""
    if now == "answered":
        _forget_request(rid)
        return said
    if now == "never-arrived" or (relay_says == "gone" and not now):
        _forget_request(rid)
        if now:
            return {"ok": False, "code": "never-arrived",
                    "error": "PassBook never received this request, so it did not run. Send it again."}
        return {"ok": False, "code": "outcome-unknown",
                "error": "PassBook no longer has that request. If it changes anything, check whether it went through "
                         "before you send it again."}
    if relay_says == "pending":
        now = "not-picked-up"
    elif relay_says == "":
        now = "relay-unreachable"
    elif not now:
        now = "too-old-to-say" if "does not know that kind" in str(said.get("error") or "") else "no-word"
    where = str(owner.get("ownerLabel") or "").strip()
    return {"ok": False, "state": "pending", "now": now, "requestId": rid,
            "error": waiting_words(now, "PassBook" + (f" on {where}" if where else ""), rid)}


def waiting_words(now: str, passbook_there: str, rid: str) -> str:
    """What an agent is told, and tells its owner, about a request with no answer yet. relay/src/connector.ts says the
    same, and a test holds the two together."""
    again = f" Then call credential_status (requestId {rid})."
    nothing = "Nothing is waiting for its owner, so do not ask them to allow anything."
    return {
        "card": (f"The request is on the screen in {passbook_there} now, waiting for its owner to answer. It shows on that "
                 "computer only: tell them which one." + again),
        "signin": (f"{passbook_there} is locked and is asking its owner to sign in. Tell them to sign in there; this "
                   "request comes next." + again),
        "working": f"{passbook_there} has this request and is working on it. {nothing}" + again,
        "not-picked-up": (f"{passbook_there} has not picked this up. {nothing} That computer is asleep or offline, or "
                          "PassBook is not running there: tell its owner to open PassBook on it. A request picked up "
                          "within ten minutes still runs." + again),
        "relay-unreachable": ("PassBook's relay cannot be reached from here, so there is no word on this request yet. "
                              "Do not send it again." + again),
        "too-old-to-say": (f"{passbook_there} is an older version that cannot say whether it is asking its owner. If they "
                           "see no request on that computer, nothing is waiting for them and the answer was lost: ask them "
                           "to update PassBook there." + again),
    }.get(now, f"{passbook_there} took this request and has not said what became of it. Ask its owner whether a request "
               "is on the screen of that computer. If there is none, nothing is waiting for them." + again)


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


TRANSACTION = ("key", "network", "to", "function", "args", "data", "value_eth")


def transact(request: Mapping[str, Any], *, wait_seconds: float = pa.DEFAULT_WAIT, opener=None) -> dict[str, Any]:
    """Propose one transaction (passbook_tx). PassBook checks it; nothing is worked out here."""
    return _send({"kind": "transact", "reason": str(request.get("reason") or "")[:500],
                  **{name: request[name] for name in TRANSACTION if request.get(name) is not None}},
                 wait_seconds, opener=opener)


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
    with _changing() as state:
        state.clear()
        state.update({"links": {}, "pending": {}, "requests": {}})
    return {"ok": True, "ended": ended}


# ── MCP, for the Claude plugin and anything else that speaks it ────────────

TOOLS = [
    {"name": "pair", "description": (
        "Pair with the user's PassBook using the code from the message they pasted (it starts with pba1.). "
        "A message that shares one key returns state \"connected\": carry on, there is nothing to tap. Any other returns "
        "a two-digit number and you are NOT connected yet: show the user that number in your reply and ask "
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
        "you never see the key. The user may be asked to allow it in PassBook first. If the answer is pending, tell the "
        "user what its `error` says and call credential_status later. Ask them to allow something only when `now` is "
        "`card`. 'declined' is their answer: do not work around it."),
     "inputSchema": {"type": "object", "properties": {
         "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]},
         "url": {"type": "string", "description": "The full https:// address."},
         "headers": {"type": "object", "additionalProperties": {"type": "string"}},
         "body": {"description": "A JSON value or a string. Never put a {{KEY}} here."},
         "reason": {"type": "string", "description": "What this is for, shown to the user in PassBook."},
         "wait_seconds": {"type": "number"}},
         "required": ["url", "reason"]}},
    {"name": "transaction_send", "description": (
        "Propose one transaction on Base for a key that is a wallet's private key. PassBook tries it on the network first, "
        "shows the user what it would really do, and signs and sends it only if they allow it. You never get the key or a signed "
        "copy. Name the contract in `to`, the call in `function` (e.g. \"mint(address,uint256)\") and `args`; or put a call you "
        "were given in `data`. Give `value_eth` to send ETH. One that would fail, or that lets someone take tokens with no limit, "
        "is not put to the user. A daily limit they gave earlier for the same call is used without asking. state \"sent\" means it "
        "went out and is not confirmed yet: never send it again. If the answer is pending, tell the user what its `error` says and "
        "call credential_status later. 'declined' is their answer: do not work around it."),
     "inputSchema": {"type": "object", "properties": {
         "key": {"type": "string", "description": "The name of the wallet's key, from list_credentials."},
         "to": {"type": "string", "description": "The contract or wallet, as a full 0x address. Names like alice.eth are not looked up."},
         "function": {"type": "string", "description": "The call, with its argument types. Leave out to send only ETH."},
         "args": {"type": "array", "items": {}, "description": "Its arguments in order. Write large whole numbers as text."},
         "data": {"type": "string", "description": "The call's bytes as 0x hex, instead of function and args."},
         "value_eth": {"type": "string", "description": "ETH to send with it, as text, like \"0.01\"."},
         "network": {"type": "string", "enum": ["base", "base-sepolia"], "description": "base unless said otherwise; base-sepolia is a test network."},
         "reason": {"type": "string", "description": "What this is for. The user reads it, marked as your words."},
         "wait_seconds": {"type": "number"}},
         "required": ["key", "to", "reason"]}},
    {"name": "credential_status", "description": (
        "The answer to a credential_use or transaction_send that was still waiting, or what PassBook is doing with it now."),
     "inputSchema": {"type": "object", "properties": {"requestId": {"type": "string"},
                                                       "wait_seconds": {"type": "number"}},
                     "required": ["requestId"]}},
    {"name": "unpair", "description": "End this agent's access to the user's PassBook, from this side.",
     "inputSchema": {"type": "object", "properties": {}}},
]

def lead_of(payload: Mapping[str, Any]) -> str:
    """A plain first line for a pairing still in progress: a model reads `"ok": true` as done and says so."""
    pairing = payload.get("pairing")
    if isinstance(pairing, Mapping):
        there = pairing.get("ownerLabel") or "the other computer"
        what = {"declined": "was declined", "expired": "ran out of time and is not connected",
                "connecting": "is NOT CONNECTED YET: PassBook there is still connecting it"}.get(
            str(pairing.get("state")),
            f"is NOT CONNECTED YET: the user has not tapped {pairing.get('number')} there")
        return (f"This answer came from PassBook on {payload.get('passbook')}, which this agent was already paired with. "
                f"The new pairing with {there} {what}. Do not say that it went through.")
    if payload.get("state") == "connecting":
        return (f"NOT CONNECTED YET. PassBook on {payload.get('ownerLabel') or 'your computer'} is still connecting this "
                "shared key. The user has nothing to tap. Call pair_status in a few seconds.")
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
    "PassBook lets you use the user's API keys without ever seeing them. When the user "
    "gives you a PassBook message with a pba1. code, call pair with it, even if you are paired already. If it returns "
    "connected, carry on. If it returns a number, show it to the user and "
    "ask them to tap it in PassBook, then call pair_status. You are paired only when it says connected; never "
    "tell the user you are connected before that. To call an API, call credential_use with the key as {{KEY_NAME}} in an auth header. "
    "To send a transaction from a wallet's key, call transaction_send. "
    "If an answer is pending, tell the user what its error says, and ask them to allow a request only when `now` is "
    "`card`: otherwise there is nothing on their screen to allow. "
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
    if name == "transaction_send":
        return transact(arguments, wait_seconds=float(arguments.get("wait_seconds") or pa.DEFAULT_WAIT))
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
                          and payload.get("state") not in IN_PROGRESS else {})})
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
