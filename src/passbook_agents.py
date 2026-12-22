# SPDX-License-Identifier: Apache-2.0
"""Pair any agent with this PassBook, so it can use keys it never sees.

An agent in any app (Claude, Claude Duet, ChatGPT, a cloud agent with a terminal) is given a message by
its owner. The message carries a one-time code. The agent pairs through PassBook's relay, its owner taps
the number the agent shows and confirms with Touch ID, and from then on the agent sends requests that
PassBook makes with the key filled in. The key never leaves this machine.

**The code.** `pba1.<invite id>.<secret>[.<relay>]`. The relay sees only the id. The 16-byte secret is in
the message and nowhere else. The relay segment is the relay's origin in base64url, left out for the
default one.

**The handshake** (relay routes in relay/src/agents.ts):

  1. PassBook opens an invite                                    POST /api/passbook/agent-invites
  2. the agent makes its own Ed25519 (signing, its did:key) and X25519 (sealing) keys and a random 32-byte
     value `a`, and joins with its sealing key, its name, commit = H("passbook-agent-commit:v1\\n" ‖ a)
     and mac = HMAC(secret, join fields)                       POST /api/passbook/agent-invites/:id/join
  3. PassBook checks that mac (so the joiner read the message), picks its own random value `o`, and
     reveals it with its sealing key and a mac of its own (so the agent knows it is the PassBook that
     wrote the message, not the relay)                         POST /api/passbook/agent-invites/:id/reveal
  4. the agent checks that mac and reveals `a`, which must match its commit
                                                               POST /api/passbook/agent-invites/:id/nonce
  5. both sides derive a two-digit number from both keys and both random values. Neither side chose its
     value after seeing the other's, so neither can steer the number (Hive's number, device-access.ts,
     hashes only the asker's key, and notes the gap). The agent shows its owner the number; PassBook shows
     three choices; one wrong tap ends it.
  6. on the right tap and Touch ID (or the vault password), PassBook seals an acceptance to the agent
                                                               POST /api/passbook/agent-invites/:id/answer

**Every call afterwards.** The agent seals a request to PassBook's sealing key (ephemeral X25519, HKDF,
AES-GCM, bound to both parties and the request id) and signs it inside the box, so the relay can neither
read nor forge one. PassBook's service opens it here, and runs it as `passbook use` runs: the request card
with the agent's name on it, the spans its owner picks, Touch ID, a key only in authentication headers, no
redirects, the value scrubbed from the answer (passbook_managed_use, passbook_broker `review_operation`).
The answer goes back sealed to the agent.

What the relay learns: which agent talks to which PassBook, when, and how much. Never a key, a request,
an answer, or the code's secret.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import threading
import time
import traceback
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

import passbook
import passbook_link as link

CODE_SHAPE = re.compile(r"^pba1\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{22})(?:\.([A-Za-z0-9_-]{4,200}))?$")
DID_SHAPE = re.compile(r"^did:key:z[1-9A-HJ-NP-Za-km-z]{40,60}$")
INVITE_ID = re.compile(r"^[A-Za-z0-9_-]{22}$")
B64_32 = re.compile(r"^[A-Za-z0-9_-]{43}$")
BOX_PREFIX = "pbbox1."
STATE_FILENAME = "passbook-agents.json"
PAIRED_PREFIX = "paired "
REQUEST_SKEW_SECONDS = 600
# The longest boxes the relay carries, relay/src/agents.ts MAX_BOX and MAX_ANSWER, and a test holds them together: any
# box, and the answer to an agent's request. Sealing encodes twice, so 36,000 bytes of answer fill the first. The second
# has room for all PassBook reads from a service (passbook_grant MAX_OUTPUT).
MAX_BOX = 65_536
MAX_ANSWER = 1_500_000
# The longest answer an agent opens when its request does not say (`room`): every agent before 1.10.95, and chat apps.
AGENT_ROOM = 200_000
DEFAULT_WAIT = 170
# How long PassBook keeps a paired agent's card up, however short the agent's own wait is. The agent is not a command
# held open: it hears "waiting" and reads the answer later (`credential_status`). Under the ten minutes a saved request
# lasts (passbook_managed_authorize LIFETIME_MS), so a yes always finds its request.
OWNER_WAIT = 540
RECENT_SEEN = 500
# The relay drops a request after an hour (relay/src/agents.ts REQUEST_TTL_MS): an answer is worth delivering until then.
ANSWER_SECONDS = 55 * 60
KEPT_ANSWERS = 200
KEPT_ANSWERS_SIZE = 32_000_000  # as sealed, all of them together


class AgentError(link.LinkError):
    """Something about pairing or an agent's request went wrong. The message is safe to show a person."""

    def __init__(self, message: str = "", code: str = "") -> None:
        super().__init__(message)
        self.code = code


# ── small pieces both sides use ────────────────────────────────────────────


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(str(text) + "=" * (-len(str(text)) % 4))


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _mac(secret: bytes, *parts: str) -> str:
    return b64(hmac.new(secret, "\n".join(parts).encode("utf-8"), hashlib.sha256).digest())


def join_mac(secret: bytes, invite_id: str, agent_did: str, agent_seal: str, commit: str) -> str:
    return _mac(secret, "passbook-agent-join:v1", invite_id, agent_did, agent_seal, commit)


def reveal_mac(secret: bytes, invite_id: str, owner_did: str, owner_seal: str, owner_nonce: str,
               agent_did: str, agent_seal: str, commit: str) -> str:
    return _mac(secret, "passbook-agent-reveal:v1", invite_id, owner_did, owner_seal, owner_nonce,
                agent_did, agent_seal, commit)


def commit_of(nonce: bytes) -> str:
    return b64(hashlib.sha256(b"passbook-agent-commit:v1\n" + nonce).digest())


def number_of(invite_id: str, agent_did: str, agent_seal: str, owner_did: str, owner_seal: str,
              agent_nonce: str, owner_nonce: str) -> tuple[int, list[int]]:
    """The number both sides show, and the three choices PassBook offers (the number among them)."""
    digest = hashlib.sha256("\n".join(("passbook-agent-number:v1", invite_id, agent_did, agent_seal, owner_did,
                                       owner_seal, agent_nonce, owner_nonce)).encode("utf-8")).digest()
    number = 10 + int.from_bytes(digest[0:4], "big") % 90
    decoys: list[int] = []
    stream = digest[9:]
    index = 0
    while len(decoys) < 2:
        if index + 2 <= len(stream):
            candidate = 10 + int.from_bytes(stream[index:index + 2], "big") % 90
            index += 2
        else:  # pragma: no cover - 23 bytes of stream almost never run out; stay deterministic if they do
            candidate = 10 + (number + 31 * (len(decoys) + 1)) % 90
        if candidate != number and candidate not in decoys:
            decoys.append(candidate)
    slot = digest[8] % 3
    choices = list(decoys)
    choices.insert(slot, number)
    return number, choices


def parse_code(code: str) -> tuple[str, bytes, str]:
    """(invite id, secret, relay origin or "" for the default) from a pairing code, or AgentError."""
    match = CODE_SHAPE.match(str(code or "").strip())
    if not match:
        raise AgentError("That is not a PassBook pairing code. It starts with pba1. and comes from the message "
                         "PassBook gave you.", "bad-code")
    invite_id, secret, relay = match.group(1), unb64(match.group(2)), ""
    if match.group(3):
        try:
            relay = unb64(match.group(3)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            raise AgentError("That pairing code is damaged. Copy the whole message again.", "bad-code") from None
        parsed = urllib.parse.urlsplit(relay)
        local = parsed.hostname in {"127.0.0.1", "localhost"}
        if parsed.scheme not in ({"https", "http"} if local else {"https"}) or not parsed.hostname \
                or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise AgentError("That pairing code names a relay PassBook does not use.", "bad-code")
        relay = relay.rstrip("/")
    return invite_id, secret, relay


def make_code(invite_id: str, secret: bytes, relay: str, default_relay: str) -> str:
    code = f"pba1.{invite_id}.{b64(secret)}"
    if relay and relay.rstrip("/") != default_relay.rstrip("/"):
        code += "." + b64(relay.rstrip("/").encode("utf-8"))
    return code


def default_relay() -> str:
    import passbook_web_link as web_link
    return web_link.DEFAULT_RELAYS[0]


# ── the sealed box ─────────────────────────────────────────────────────────


def _crypto():
    return link._require_crypto()


def _raw_public(key) -> bytes:
    crypto = _crypto()
    return key.public_key().public_bytes(encoding=crypto.serialization.Encoding.Raw,
                                         format=crypto.serialization.PublicFormat.Raw)


def _box_key(shared: bytes, recipient_seal: str) -> bytes:
    crypto = _crypto()
    return crypto.HKDF(algorithm=crypto.hashes.SHA256(), length=32, salt=None,
                       info=("passbook-agent-box:v1\n" + recipient_seal).encode("utf-8")).derive(shared)


def _aad(from_did: str, to_did: str, rid: str) -> bytes:
    return "\n".join(("passbook-agent-box:v1", from_did, to_did, rid)).encode("utf-8")


def seal_box(payload: Mapping[str, Any], *, sign_private, from_did: str, to_did: str, to_seal: str,
             rid: str) -> str:
    """Seal `payload` to `to_seal`, signed inside by `from_did`. Only the holder of that sealing key opens it,
    and only a box `from_did` signed passes `open_box`, so the relay that carries it can do neither."""
    crypto = _crypto()
    body = {name: value for name, value in payload.items() if name != "sig"}
    signed = canonical({"from": from_did, "to": to_did, "rid": rid, "body": body}).encode("utf-8")
    sealed_body = {**body, "sig": b64(sign_private.sign(signed))}
    ephemeral = crypto.x25519.X25519PrivateKey.generate()
    shared = ephemeral.exchange(crypto.x25519.X25519PublicKey.from_public_bytes(unb64(to_seal)))
    nonce = os.urandom(12)
    ciphertext = crypto.AESGCM(_box_key(shared, to_seal)).encrypt(
        nonce, canonical(sealed_body).encode("utf-8"), _aad(from_did, to_did, rid))
    return BOX_PREFIX + b64(canonical({"e": b64(_raw_public(ephemeral)), "n": b64(nonce),
                                       "c": b64(ciphertext)}).encode("utf-8"))


def open_box(box: str, *, seal_private, my_seal: str, from_did: str, to_did: str, rid: str) -> dict[str, Any]:
    crypto = _crypto()
    if not isinstance(box, str) or not box.startswith(BOX_PREFIX) or len(box) > MAX_ANSWER:
        raise AgentError("That message could not be read.", "bad-box")
    try:
        outer = json.loads(unb64(box[len(BOX_PREFIX):]))
        shared = seal_private.exchange(crypto.x25519.X25519PublicKey.from_public_bytes(unb64(outer["e"])))
        plain = crypto.AESGCM(_box_key(shared, my_seal)).decrypt(
            unb64(outer["n"]), unb64(outer["c"]), _aad(from_did, to_did, rid))
        body = json.loads(plain)
        signature = unb64(body.pop("sig"))
        signed = canonical({"from": from_did, "to": to_did, "rid": rid, "body": body}).encode("utf-8")
        crypto.ed25519.Ed25519PublicKey.from_public_bytes(link.public_from_did(from_did)).verify(signature, signed)
    except Exception:  # noqa: BLE001 - every failure here is the same answer: not a box from them
        raise AgentError("That message was not sealed by the party it claims to be from.", "bad-box") from None
    if not isinstance(body, dict):
        raise AgentError("That message could not be read.", "bad-box")
    return body


def _most(count: int, fits: Callable[[int], bool]) -> int:
    """The largest n up to `count` that `fits`, or 0."""
    low, high = 0, count
    while low < high:
        middle = (low + high + 1) // 2
        low, high = (middle, high) if fits(middle) else (low, middle - 1)
    return low


def fit_answer(answer: Mapping[str, Any], fits: Callable[[Mapping[str, Any]], bool]) -> dict[str, Any]:
    """The fullest version of `answer` that `fits`, saying what was left out. Key names lose their notes before any
    name is dropped, and a response loses the end of its body, then its headers, but never its status: an agent that
    is told a call failed when it went through may make it twice. What still does not fit is an error it reads."""
    if fits(answer):
        return dict(answer)
    result = answer.get("result")
    if isinstance(answer.get("credentials"), list):
        rows = [{"name": row.get("name")} for row in answer["credentials"]]
        short = {**answer, "total": answer.get("total") or len(rows), "notesLeftOut": True,
                 "say": ("The notes are left out because the whole list is too long to send. Search for part of a key's "
                         "name to read its note, and before using it. If there are fewer names here than `total`, "
                         "search finds the rest.")}
        kept = _most(len(rows), lambda count: fits({**short, "credentials": rows[:count]}))
        if kept:
            return {**short, "credentials": rows[:kept]}
    elif isinstance(answer.get("keys"), list):  # a pairing's names are a courtesy: the scope is kept by PassBook
        names = answer["keys"]
        return {**answer, "keys": names[:_most(len(names), lambda count: fits({**answer, "keys": names[:count]}))]}
    elif isinstance(result, Mapping):
        body = result.get("body")
        text = body if isinstance(body, str) else "" if body is None else canonical(body)
        for left_out in ((), ("headers",)):
            kept = {name: value for name, value in result.items() if name not in left_out}
            cut = lambda count: {**answer, "result": {**kept, "body": text[:count], "truncated": True}}  # noqa: B023, E731
            if fits(cut(0)):
                return cut(_most(len(text), lambda count: fits(cut(count))))  # noqa: B023
    return {"ok": False, "code": "too-long",
            "error": ("PassBook has an answer to this, but it is too long to send to you. If the request changes "
                      "anything, it may have gone through: check before you send it again.")}


def seal_answer(answer: Mapping[str, Any], *, me: Mapping[str, Any], to_did: str, to_seal: str, rid: str,
                most: int = MAX_BOX) -> str:
    """Seal PassBook's answer to an agent, in a box the relay carries. Every answer goes through here: the relay
    refuses a longer box, and the agent would then wait for an answer that never comes."""
    return fit_and_seal(answer, me=me, to_did=to_did, to_seal=to_seal, rid=rid, most=most)[1]


def fit_and_seal(answer: Mapping[str, Any], *, me: Mapping[str, Any], to_did: str, to_seal: str,
                 rid: str, most: int = MAX_BOX) -> tuple[dict[str, Any], str]:
    """(the answer as it was made to fit a box of `most` characters, that answer sealed)."""
    def seal(version: Mapping[str, Any]) -> str:
        return seal_box({"kind": "result", "rid": rid, **version}, sign_private=me["_sign_private"],
                        from_did=me["did"], to_did=to_did, to_seal=to_seal, rid=rid)
    try:
        fitted = fit_answer(answer, lambda version: len(seal(version)) <= most)
    except UnicodeEncodeError:  # half of a character pair, which an API's JSON can carry and UTF-8 cannot
        whole = json.loads(json.dumps(answer, ensure_ascii=False).encode("utf-8", "replace"))
        fitted = fit_answer(whole, lambda version: len(seal(version)) <= most)
    return fitted, seal(fitted)


# ── talking to the relay ───────────────────────────────────────────────────

Caller = Callable[..., "tuple[int, dict[str, Any]]"]


def relay_call(relay: str, method: str, path: str, body: Mapping[str, Any] | None, me: Mapping[str, Any],
               *, opener=None) -> tuple[int, dict[str, Any]]:
    import passbook_join
    try:
        return passbook_join._call(relay, method, path, body, me, opener=opener)
    except passbook_join.JoinError as error:
        raise AgentError(str(error), "relay-unreachable") from None


def _refused(answer: Mapping[str, Any], fallback: str) -> AgentError:
    return AgentError(str(answer.get("error") or fallback), str(answer.get("code") or ""))


# ── this PassBook's side ───────────────────────────────────────────────────


def state_path(root: Path | None = None) -> Path:
    return (Path(root) if root is not None else passbook.root()) / STATE_FILENAME


_STATE_LOCK = threading.Lock()


@contextlib.contextmanager
def _changing(root: Path | None):
    """Read, change and write the state as one step. The service and the command lines the window runs both write this
    file, so a lock inside one process is not enough: an agent accepted by one could be overwritten by the other."""
    with _STATE_LOCK, passbook.store_lock(state_path(root)):
        state = _read_state(root)
        yield state
        _write_state(state, root)


def _damaged(root: Path | None) -> Path:
    return state_path(root).with_name(STATE_FILENAME + ".damaged")


def _read_state(root: Path | None = None) -> dict[str, Any]:
    """The state, or an empty one when there is no file. A file that is there and cannot be read raises: taken for
    empty, the next write would forget every paired agent."""
    path = state_path(root)
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(state, dict):
            raise ValueError("not a state")
    except FileNotFoundError:
        state = {}
    except ValueError:
        # Damaged: put aside, never deleted. Its agents are then unknown here, and are told to pair again.
        with contextlib.suppress(OSError):
            os.replace(path, _damaged(root))
        _log(root, "PassBook", "the list of paired agents was damaged and has been put aside")
        state = {}
    for name in ("invites", "agents", "seen", "open", "ending"):
        if not isinstance(state.get(name), dict):
            state[name] = {}
    return state


def _write_state(state: Mapping[str, Any], root: Path | None = None) -> None:
    path = state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".{os.getpid()}.tmp")
    # 0600 from the start: an open invite's secret is in here for its fifteen minutes.
    handle = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        json.dump(state, stream, indent=2, sort_keys=True)
    os.replace(temporary, path)


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _stamp(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def _owner(root: Path | None) -> dict[str, Any]:
    return link.identity(root=root)


def _owner_seal(me: Mapping[str, Any]) -> str:
    return b64(me["seal_public"])


def _scope_names(scope: Any, root: Path | None = None) -> list[str]:
    names = list(passbook.key_names())
    if scope == "all" or not isinstance(scope, list):
        return sorted(names)
    return sorted(name for name in names if name in set(scope))


def connector_url(relay: str) -> str:
    """A connector address of its own for a chat app that cannot run commands: the relay makes that agent's keys
    the first time the address is used, and keeps them sealed under the address, which it does not store."""
    return f"{relay.rstrip('/')}/mcp/{b64(os.urandom(24))}"


def message_for(code: str, owner_label: str, connector: str = "") -> str:
    """What its owner pastes into the agent's chat. Plain, and the same for every agent."""
    third = (f"3. Otherwise, ask me to add this connector in this app's settings (Connectors, Add custom "
             f"connector): {connector}\n   Then use step 1.\n" if connector else
             "3. Otherwise, ask me to add the PassBook connector to this app, then use step 1.\n")
    return (
        f"PassBook pairing request from {owner_label}.\n"
        "Pair with PassBook so you can use my API keys without ever seeing them.\n\n"
        "Do the first of these you can:\n"
        "1. If you have the PassBook plugin or connector, call its pair tool with this code.\n"
        "2. If you can run commands, run:\n"
        f"   uvx --from git+https://github.com/LiamVisionary/passbook passbook agent pair {code}\n"
        + third + "\n"
        f"Code: {code}\n"
        "It works once, for 15 minutes. After pairing, show me the number you get, and I will tap it in PassBook."
    )


def invite(*, keys: Any = "all", relay: str = "", root: Path | None = None, opener=None) -> dict[str, Any]:
    """Open an invite on the relay and keep its secret here. Returns the code and the message to paste."""
    import passbook_join
    if keys != "all":
        wanted = [str(key).strip() for key in (keys or []) if str(key).strip()]
        known = set(passbook.key_names())
        unknown = [key for key in wanted if key not in known]
        if not wanted:
            raise AgentError("Choose at least one key the agent may use.", "no-keys")
        if unknown:
            raise AgentError("This PassBook has no key named " + ", ".join(sorted(unknown)) + ".", "unknown-key")
        keys = sorted(set(wanted))
    chosen = passbook_join.relay_url(relay)
    me = _owner(root)
    label = passbook_join.machine_label()
    status, answer = relay_call(chosen, "POST", "/api/passbook/agent-invites", {"label": label}, me, opener=opener)
    if status != 200 or not answer.get("ok") or not INVITE_ID.match(str(answer.get("inviteId") or "")):
        raise _refused(answer, "The PassBook relay did not open a pairing. Try again in a moment.")
    invite_id = str(answer["inviteId"])
    secret = os.urandom(16)
    code = make_code(invite_id, secret, chosen, default_relay())
    with _changing(root) as state:
        now = time.time()
        state["invites"] = {key: value for key, value in state["invites"].items()
                            if float(value.get("expires") or 0) > now}
        state["invites"][invite_id] = {
            "secret": b64(secret), "relay": chosen, "keys": keys, "label": label,
            "expiresAt": str(answer.get("expiresAt") or ""), "expires": now + 15 * 60, "status": "open",
        }
    connector = connector_url(chosen)
    return {"ok": True, "inviteId": invite_id, "code": code, "connectorUrl": connector,
            "message": message_for(code, label, connector),
            "expiresAt": str(answer.get("expiresAt") or ""), "keys": keys}


def _invite_record(invite_id: str, root: Path | None) -> dict[str, Any]:
    if not INVITE_ID.match(str(invite_id or "")):
        raise AgentError("That pairing was not found.", "not-found")
    record = _read_state(root)["invites"].get(invite_id)
    if not record:
        raise AgentError("That pairing has ended. Start again from Give an agent access.", "not-found")
    return record


def _save_invite(invite_id: str, record: Mapping[str, Any], root: Path | None) -> None:
    with _changing(root) as state:
        state["invites"][invite_id] = dict(record)


def _drop_invite(invite_id: str, root: Path | None) -> None:
    with _changing(root) as state:
        state["invites"].pop(invite_id, None)


def invite_status(invite_id: str, *, root: Path | None = None, opener=None) -> dict[str, Any]:
    """Where a pairing is, moving it on as far as this side can: check the agent's join and reveal this side's
    value; check the agent's reveal and work out the three numbers. Polled by the window."""
    record = _invite_record(invite_id, root)
    me = _owner(root)
    relay = record["relay"]
    status, seen = relay_call(relay, "GET", f"/api/passbook/agent-invites/{invite_id}", None, me, opener=opener)
    if status != 200 or not seen.get("ok"):
        raise _refused(seen, "PassBook could not reach the pairing. Try again in a moment.")
    state = str(seen.get("status") or "")
    secret = unb64(record["secret"])
    agent_name = str(seen.get("agentName") or "")[:60]
    if state in {"expired", "declined"}:
        _drop_invite(invite_id, root)
        return {"ok": True, "status": state, "agentName": agent_name}
    if state in {"joined", "revealed", "matching"}:
        agent_did, agent_seal = str(seen.get("agentDid") or ""), str(seen.get("agentSeal") or "")
        commit, mac = str(seen.get("commit") or ""), str(seen.get("mac") or "")
        good = (DID_SHAPE.match(agent_did) and B64_32.match(agent_seal) and B64_32.match(commit)
                and hmac.compare_digest(mac, join_mac(secret, invite_id, agent_did, agent_seal, commit)))
        if not good:
            # Somebody joined who never read the message: the relay itself, or whoever learned the id.
            relay_call(relay, "POST", f"/api/passbook/agent-invites/{invite_id}/answer", {"declined": True}, me,
                       opener=opener)
            _drop_invite(invite_id, root)
            return {"ok": True, "status": "declined", "agentName": agent_name,
                    "error": "Something that had not read your message tried to connect, so PassBook ended it."}
        record.update(agentDid=agent_did, agentSeal=agent_seal, commit=commit, agentName=agent_name)
        if state == "joined":
            nonce = record.get("ownerNonce") or b64(os.urandom(32))
            record["ownerNonce"] = nonce
            _save_invite(invite_id, record, root)
            seal = _owner_seal(me)
            body = {"seal": seal, "nonce": nonce,
                    "mac": reveal_mac(secret, invite_id, me["did"], seal, nonce, agent_did, agent_seal, commit)}
            status, revealed = relay_call(relay, "POST", f"/api/passbook/agent-invites/{invite_id}/reveal", body, me,
                                          opener=opener)
            if status != 200 or not revealed.get("ok"):
                raise _refused(revealed, "PassBook could not answer the agent. Try again in a moment.")
            state = "revealed"
        elif state == "matching":
            agent_nonce = str(seen.get("agentNonce") or "")
            if not B64_32.match(agent_nonce) or commit_of(unb64(agent_nonce)) != commit or not record.get("ownerNonce"):
                relay_call(relay, "POST", f"/api/passbook/agent-invites/{invite_id}/answer", {"declined": True}, me,
                           opener=opener)
                _drop_invite(invite_id, root)
                return {"ok": True, "status": "declined", "agentName": agent_name,
                        "error": "The agent's answer did not match what it promised, so PassBook ended it."}
            number, choices = number_of(invite_id, agent_did, agent_seal, me["did"], _owner_seal(me),
                                        agent_nonce, record["ownerNonce"])
            record.update(agentNonce=agent_nonce, number=number, choices=choices, status="matching")
            _save_invite(invite_id, record, root)
            return {"ok": True, "status": "matching", "agentName": agent_name, "choices": choices,
                    "expiresAt": record.get("expiresAt", "")}
        record["status"] = state
        _save_invite(invite_id, record, root)
    return {"ok": True, "status": state, "agentName": agent_name, "expiresAt": record.get("expiresAt", "")}


def decline(invite_id: str, *, root: Path | None = None, opener=None) -> dict[str, Any]:
    """End a pairing: the agent is told no, and its code stops working."""
    try:
        record = _invite_record(invite_id, root)
    except AgentError:
        return {"ok": True, "status": "declined"}
    try:
        relay_call(record["relay"], "POST", f"/api/passbook/agent-invites/{invite_id}/answer", {"declined": True},
                   _owner(root), opener=opener)
    except AgentError:
        pass  # it runs out on the relay by itself; this side has already forgotten the secret
    _drop_invite(invite_id, root)
    return {"ok": True, "status": "declined"}


def check(invite_id: str, number: int, *, root: Path | None = None, opener=None) -> dict[str, Any]:
    """The owner tapped `number`: say whether it is the one both sides derived. A wrong one ends the pairing at
    once, so it is one tap, never a guess per tap. Nothing is accepted here: that is `approve`, after Touch ID."""
    record = _invite_record(invite_id, root)
    if record.get("status") != "matching" or "number" not in record:
        raise AgentError("This agent has not finished connecting yet.", "not-ready")
    if int(number) != int(record["number"]):
        decline(invite_id, root=root, opener=opener)
        return {"ok": True, "match": False}
    return {"ok": True, "match": True}


def approve(invite_id: str, number: int, *, root: Path | None = None, opener=None) -> dict[str, Any]:
    """The owner tapped `number` and was checked (Touch ID or the vault password, by the caller). Accept the
    agent if it is the number both sides derived; on any other number, end the pairing."""
    record = _invite_record(invite_id, root)
    if record.get("status") != "matching" or "number" not in record:
        raise AgentError("This agent has not finished connecting yet.", "not-ready")
    if int(number) != int(record["number"]):
        decline(invite_id, root=root, opener=opener)
        raise AgentError("That was not the number the agent showed, so it was not connected.", "wrong-number")
    me = _owner(root)
    names = _scope_names(record.get("keys", "all"), root)
    payload = {"kind": "paired", "owner": me["did"], "ownerLabel": record.get("label", "PassBook"),
               "scope": record.get("keys", "all"), "keys": names, "at": _stamp(_now())}
    box = seal_answer(payload, me=me, to_did=record["agentDid"], to_seal=record["agentSeal"], rid=invite_id)
    agent = {"did": record["agentDid"], "name": record.get("agentName") or "An agent", "seal": record["agentSeal"],
             "keys": record.get("keys", "all"), "relay": record["relay"], "pairedAt": _stamp(_now()),
             "lastUsed": ""}
    # Known here before the relay links it: its first request can arrive the moment it does, and a request from an
    # agent this PassBook does not know ends that agent's link (`_end_unknown`).
    with _changing(root) as state:
        before = state["agents"].get(agent["did"])
        state["agents"][agent["did"]] = agent
        state["ending"].pop(agent["did"], None)  # ended before and paired again: the new link is not to be closed
    try:
        status, answer = relay_call(record["relay"], "POST", f"/api/passbook/agent-invites/{invite_id}/answer",
                                    {"answer": box}, me, opener=opener)
        if status != 200 or not answer.get("ok"):
            raise _refused(answer, "PassBook could not finish connecting the agent. Try again.")
    except AgentError:
        with _changing(root) as state:
            state["agents"].pop(agent["did"], None)
            if before:
                state["agents"][agent["did"]] = before
        raise
    _drop_invite(invite_id, root)
    _LOOK_NOW.set()
    return {"ok": True, "agent": _public_agent(agent)}


def _public_agent(agent: Mapping[str, Any]) -> dict[str, Any]:
    keys = agent.get("keys", "all")
    return {"did": agent["did"], "name": agent.get("name", ""), "keys": keys if isinstance(keys, list) else "all",
            "pairedAt": agent.get("pairedAt", ""), "lastUsed": agent.get("lastUsed", "")}


def agents(*, root: Path | None = None) -> list[dict[str, Any]]:
    return [_public_agent(agent) for agent in sorted(_read_state(root)["agents"].values(),
                                                     key=lambda item: item.get("pairedAt", ""))]


def end(did: str, *, root: Path | None = None, opener=None) -> dict[str, Any]:
    """End an agent's access: forgotten here, and its mailbox closed on the relay."""
    if not DID_SHAPE.match(str(did or "")):
        raise AgentError("That is not an agent PassBook knows.", "not-found")
    with _changing(root) as state:
        agent = state["agents"].pop(did, None)
        state["seen"].pop(did, None)
        state["open"] = {key: value for key, value in state["open"].items() if value.get("did") != did}
        if agent:
            state["ending"][did] = agent["relay"]
    if agent:
        _finish_endings(root, opener=opener)
    return {"ok": True, "ended": bool(agent)}


def _finish_endings(root: Path | None, opener=None) -> None:
    """Close the relay mailbox of every agent ended here. One the relay did not hear about is tried again by the
    service: the agent is forgotten here either way, but it is only told so by the relay."""
    done = []
    for did, relay in _read_state(root)["ending"].items():
        with contextlib.suppress(AgentError):
            status, _ = relay_call(relay, "DELETE", f"/api/passbook/agents/{did}", None, _owner(root), opener=opener)
            if status in (200, 404):
                done.append(did)
    if done:
        with _changing(root) as state:
            for did in done:
                state["ending"].pop(did, None)


# ── a paired agent's request, answered by this machine's service ───────────


def paired_name(agent: Mapping[str, Any]) -> str:
    import passbook_access as access
    return access.agent_name(PAIRED_PREFIX + str(agent.get("name") or "agent"))


def _list_answer(agent: Mapping[str, Any], root: Path | None, search: str = "") -> dict[str, Any]:
    import passbook_mcp
    entries = passbook_mcp._tool_list_credentials({"search": search}, {"root": root, "client": paired_name(agent)})
    allowed = set(_scope_names(agent.get("keys", "all"), root))
    keep = []
    for entry in entries.get("credentials") or []:
        if entry.get("name") in allowed:
            keep.append({name: entry[name] for name in ("name", "note", "group", "service") if entry.get(name)})
    # Said here, by the PassBook that will do it, and not in the agent's own instructions: an agent that wrote this
    # header to a PassBook from before it could sign would have the secret itself sent in it.
    import passbook_aws
    aws = {"aws": passbook_aws.HOW} if any("SECRET_ACCESS_KEY" in row["name"].upper() for row in keep) else {}
    return {"ok": True, "credentials": keep, "scope": "all" if agent.get("keys", "all") == "all" else "chosen", **aws}


HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,80}$")


def _use_answer(agent: Mapping[str, Any], request: Mapping[str, Any], root: Path | None,
                use: Callable[..., dict[str, Any]] | None = None) -> dict[str, Any]:
    import passbook_grant
    method = str(request.get("method") or "GET").upper()
    url = str(request.get("url") or "")
    headers = request.get("headers") if isinstance(request.get("headers"), Mapping) else {}
    headers = {str(name): str(value) for name, value in headers.items()}
    if not all(HEADER_NAME.match(name) for name in headers):
        return {"ok": False, "error": "A header name in that request is not allowed."}
    found = passbook_grant.placeholders(*headers.values())
    keys = sorted({str(key) for key in (request.get("keys") or [])} | set(found))
    if not keys:
        import passbook_aws
        if passbook_aws.target(url):
            return {"ok": False, "error": passbook_aws.HOW}
        return {"ok": False, "error": "Name the key to use as {{KEY_NAME}} in an authentication header, "
                                      "for example Authorization: Bearer {{OPENAI_API_KEY}}."}
    allowed = set(_scope_names(agent.get("keys", "all"), root))
    outside = [key for key in keys if key not in allowed]
    if outside:
        return {"ok": False, "code": "not-shared",
                "error": "This agent was not given " + ", ".join(outside) + ". Its owner can pair it again with "
                         "that key, from Give an agent access in PassBook."}
    operation: dict[str, Any] = {
        "keys": keys,
        "operation": f"{method} {urllib.parse.urlsplit(url).hostname or ''}{urllib.parse.urlsplit(url).path}"[:100],
        "destination": url,
        "parameters": {"url": url, "method": method, "headers": headers},
        "reason": str(request.get("reason") or "")[:500],
        "idempotencyKey": str(request.get("rid") or "")[:200],
        "agentName": paired_name(agent),
    }
    if "body" in request and request["body"] is not None:
        operation["parameters"]["body"] = request["body"]
    run = use or _authorize_here
    answer = run(operation, OWNER_WAIT, vouched=paired_name(agent), root=root)
    return _trim(answer)


def _authorize_here(operation: Mapping[str, Any], wait_seconds: float, *, vouched: str,
                    root: Path | None) -> dict[str, Any]:
    """`passbook use`, from inside this service: the same request card and the same call, with the paired agent
    named as only this process can name it."""
    import passbook_broker
    import passbook_integrations
    import passbook_managed_cli

    home = passbook_broker.store_root(root)

    def transport(envelope: dict[str, Any]) -> dict[str, Any]:
        payload = {name: value for name, value in envelope.items() if name not in ("vouchedAgent", "_caller")}
        if payload.get("action") == "authorize-begin":
            payload["vouchedAgent"] = vouched
            payload["_caller"] = {}
        elif payload.get("action") == "authorize-use":
            _now_doing("sent", root)  # written down first: after a restart, this one may have gone through
        answer = passbook_integrations.handle(payload, home, passbook_broker)
        if payload.get("action") == "authorize-begin" and answer.get("ok"):
            _now_doing("signin" if answer.get("review") == "signin" else "asked", root)
        return answer

    with passbook_broker.active_call():
        return passbook_managed_cli.authorize_use(dict(operation), wait_seconds, transport=transport, own_name=False)


def _trim(answer: Mapping[str, Any]) -> dict[str, Any]:
    """What goes back to the agent: the result, never PassBook's own bookkeeping. `seal_answer` makes it fit."""
    return {name: answer[name] for name in ("ok", "state", "error", "code", "result") if name in answer}


def answer_request(agent: Mapping[str, Any], payload: Mapping[str, Any], *, root: Path | None = None,
                   use: Callable[..., dict[str, Any]] | None = None) -> dict[str, Any]:
    kind = payload.get("kind")
    if kind == "list":
        return _list_answer(agent, root, str(payload.get("search") or "")[:100])
    if kind == "use":
        return _use_answer(agent, payload, root, use=use)
    if kind == "status":
        return _status_answer(agent, str(payload.get("of") or ""), root)
    return {"ok": False, "error": "PassBook does not know that kind of request."}


def _fresh(payload: Mapping[str, Any]) -> bool:
    try:
        at = datetime.fromisoformat(str(payload.get("at")).replace("Z", "+00:00"))
    except ValueError:
        return False
    return abs((_now() - at).total_seconds()) <= REQUEST_SKEW_SECONDS


# ── one request, from taken to delivered ───────────────────────────────────
#
# An agent that hears nothing tells its owner to allow a request that is not on any screen. That is how every failure
# here looked from the outside (2026-12-14 to 2026-12-22), so each request is followed until its answer is delivered:
#
#   _WORKING       in this process, and what it is doing: the relay offers a taken request again after two minutes, and
#                  one that is still being worked on is not started twice
#   _ANSWERS       answers of the last hour, so one lost on the way is sent again and the request never runs again
#   state["open"]  on disk, taken and not yet answered: what a restarted service finds and answers for

_WORK_LOCK = threading.Lock()
_WORKING: dict[tuple[str, str], str] = {}
_ANSWERS: dict[tuple[str, str], tuple[float, dict[str, Any], int, int]] = {}  # when, what, the room it has, its size
_HERE = threading.local()


def _now_doing(what: str, root: Path | None) -> None:
    """Note what the request on this thread is at: "asked", "signin" or "sent". Only "sent" outlives the process."""
    key = getattr(_HERE, "request", None)
    if not key:
        return
    with _WORK_LOCK:
        if key in _WORKING:
            _WORKING[key] = what
    if what == "sent":
        _HERE.sent = True
        with _changing(root) as state:
            if "|".join(key) in state["open"]:
                state["open"]["|".join(key)]["sent"] = True


def _keep_answer(key: tuple[str, str], answer: Mapping[str, Any], room: int, size: int) -> None:
    with _WORK_LOCK:
        _ANSWERS.pop(key, None)  # kept again, it is the newest
        _ANSWERS[key] = (time.time(), dict(answer), room, size)
        old = time.time() - 3600
        for stale in [name for name, held in _ANSWERS.items() if held[0] < old]:
            _ANSWERS.pop(stale)
        while len(_ANSWERS) > KEPT_ANSWERS or (len(_ANSWERS) > 1
                                               and sum(held[3] for held in _ANSWERS.values()) > KEPT_ANSWERS_SIZE):
            _ANSWERS.pop(next(iter(_ANSWERS)))


def _kept_answer(key: tuple[str, str]) -> dict[str, Any] | None:
    with _WORK_LOCK:
        held = _ANSWERS.get(key)
    return dict(held[1]) if held else None


def _room(payload: Mapping[str, Any]) -> int:
    """The longest answer to send this agent: what its request says it opens. A list of keys stays short, because
    every name fits without the notes and an agent reads the whole of it."""
    if payload.get("kind") == "list":
        return MAX_BOX
    said = payload.get("room")
    return min(MAX_ANSWER, max(MAX_BOX, said)) if type(said) is int else AGENT_ROOM


def _take(did: str, rid: str, root: Path | None) -> dict[str, Any] | None:
    """Record a request as taken. None when it is new; otherwise what to tell the agent about a request that was
    taken before and has no answer here. It is never run a second time: the relay cannot replay one."""
    name = f"{did}|{rid}"
    with _changing(root) as state:
        seen = list(state["seen"].get(did) or [])
        if rid in seen:
            return _lost(state["open"].get(name))
        seen.append(rid)
        state["seen"][did] = seen[-RECENT_SEEN:]
        old = time.time() - 3600
        state["open"] = {key: value for key, value in state["open"].items() if float(value.get("at") or 0) > old}
        state["open"][name] = {"did": did, "at": time.time()}
        if did in state["agents"]:
            state["agents"][did]["lastUsed"] = _stamp(_now())
    return None


def _lost(record: Mapping[str, Any] | None) -> dict[str, Any]:
    if record is not None and not record.get("sent"):
        return {"ok": False, "code": "interrupted",
                "error": "PassBook restarted before this request was sent, so it did not run. Send it again."}
    return {"ok": False, "code": "outcome-unknown",
            "error": ("PassBook restarted and no longer has the answer to this request. It may have gone through: if it "
                      "changes anything, check before you send it again.")}


def _finished(key: tuple[str, str], root: Path | None) -> None:
    with _changing(root) as state:
        state["open"].pop("|".join(key), None)


def _status_answer(agent: Mapping[str, Any], of: str, root: Path | None) -> dict[str, Any]:
    """Where one of this agent's requests is, from what is really on the screen, so the agent never has to guess. A
    finished one comes back with its answer again."""
    key = (str(agent["did"]), of)
    with _WORK_LOCK:
        doing = _WORKING.get(key)
    held = _kept_answer(key)
    if held is not None:
        return {**held, "about": {"id": of, "now": "answered"}}
    if doing is None:
        state = _read_state(root)
        if of in (state["seen"].get(key[0]) or []):
            return {**_lost(state["open"].get("|".join(key))), "about": {"id": of, "now": "answered"}}
        return {"ok": True, "about": {"id": of, "now": "never-arrived"}}
    if doing == "asked" and not _card_open(agent):
        doing = "working"
    return {"ok": True, "about": {"id": of, "now": {"asked": "card", "signin": "signin"}.get(doing, "working")}}


def _card_open(agent: Mapping[str, Any]) -> bool:
    import passbook_broker
    name = paired_name(agent)
    return any(item.get("agent") == name for item in passbook_broker.pending())


def _end_unknown(did: str, relay: str, me: Mapping[str, Any], root: Path | None, opener=None) -> None:
    """The relay carries requests from an agent this PassBook does not know: ended here while the relay was away, or
    lost with a damaged list. Its link is ended there too, so it is told to pair again instead of waiting for ever."""
    if not DID_SHAPE.match(did) or did in _read_state(root)["agents"]:
        return
    _log(root, "an agent this PassBook does not know", "its access was ended on the relay, so it is told to pair again")
    with contextlib.suppress(AgentError):
        relay_call(relay, "DELETE", f"/api/passbook/agents/{did}", None, me, opener=opener)


def collect(*, root: Path | None = None, opener=None, use=None, run_async: bool = True) -> int:
    """Take waiting requests off the relay and answer each. Returns how many were taken."""
    state = _read_state(root)
    if state["ending"]:
        _finish_endings(root, opener=opener)
    relays = {agent["relay"] for agent in state["agents"].values()}
    if not relays and _damaged(root).exists():
        relays = {default_relay()}  # its agents still send: each is told to pair again (`_end_unknown`)
    if not relays:
        return 0
    me = _owner(root)
    taken = 0
    for relay in sorted(relays):
        try:
            status, answer = relay_call(relay, "GET", "/api/passbook/agents/requests", None, me, opener=opener)
        except AgentError:
            _log(root, "PassBook", "the relay could not be reached to collect requests", every=900)
            continue  # one unavailable relay must not starve the others
        if status != 200 or not answer.get("ok"):
            _log(root, "PassBook", f"the relay refused to hand over requests (HTTP {int(status)})", every=900)
            continue
        for item in answer.get("requests") or []:
            did, rid = str(item.get("agentDid") or ""), str(item.get("id") or "")
            if not INVITE_ID.match(rid):
                continue
            # Paired since this round began: looked for again before it is called unknown.
            agent = state["agents"].get(did) or _read_state(root)["agents"].get(did)
            if not agent:
                _end_unknown(did, relay, me, root, opener=opener)
                continue
            taken += 1
            job = (agent, rid, str(item.get("box") or ""), me, relay)
            if run_async:
                threading.Thread(target=_answer_one, args=job, kwargs={"root": root, "opener": opener, "use": use},
                                 daemon=True, name="passbook-agent-request").start()
            else:
                _answer_one(*job, root=root, opener=opener, use=use)
    return taken


FAILURE_LOG = "passbook-agents.log"
FAILURE_LOG_BYTES = 256_000


def _where(error: BaseException) -> str:
    """What failed and on which lines of PassBook, innermost last. Never the error's message: it can carry data."""
    frames = [frame for frame in traceback.extract_tb(error.__traceback__)
              if Path(frame.filename).name.startswith("passbook")]
    path = " < ".join(f"{Path(frame.filename).name}:{frame.lineno}" for frame in reversed(frames[-4:]))
    return type(error).__name__ + (f" at {path}" if path else "")


_LOGGED: dict[str, float] = {}


def _log(root: Path | None, who: str, what: str, *, every: float = 0) -> None:
    """One line in passbook-agents.log, which only this computer's owner reads. `every`: at most once in that many
    seconds, for something that repeats. Never raises."""
    if every:
        if time.time() - _LOGGED.get(what, 0) < every:
            return
        _LOGGED[what] = time.time()
    try:
        log = state_path(root).with_name(FAILURE_LOG)
        if log.exists() and log.stat().st_size > FAILURE_LOG_BYTES:
            log.write_text("", encoding="utf-8")
        descriptor = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8") as sink:
            sink.write(f"{_stamp(_now())}  {who}  {what}\n")
    except OSError:
        pass


def failure_answer(error: BaseException, agent: Mapping[str, Any], root: Path | None) -> dict[str, Any]:
    """A request PassBook itself failed on: the agent is told it was PassBook, and where, and nothing ran.
    Seen 2026-12-14: three paired requests came back "PassBook could not complete this request." and nothing
    on either side said why. The same line goes to a log only this computer's owner reads."""
    where = _where(error)
    _log(root, paired_name(agent), where)
    if getattr(_HERE, "sent", False):
        return {"ok": False, "code": "passbook-error",
                "error": f"PassBook failed on its own side ({where}) after sending this. It may have gone through: if it "
                         "changes anything, check before you send it again."}
    return {"ok": False, "code": "passbook-error",
            "error": f"PassBook failed on its own side ({where}), so nothing was sent. This is a fault in PassBook, "
                     "not in the request or the key: tell its owner, who can see it in " + FAILURE_LOG + "."}


def _answer_one(agent: Mapping[str, Any], rid: str, box: str, me: Mapping[str, Any], relay: str, *,
                root: Path | None, opener=None, use=None) -> None:
    """Answer one request and see the answer delivered. Every way out of here answers the agent."""
    import passbook_broker
    key = (str(agent["did"]), rid)
    with _WORK_LOCK:
        if key in _WORKING:
            return  # offered again while its card is still up, or its answer is still on its way
        _WORKING[key] = "working"
    _HERE.request, _HERE.sent, _HERE.room = key, False, AGENT_ROOM
    try:
        with passbook_broker.active_call():
            result = _kept_answer(key)
            if result is None:
                result = _result_of(agent, rid, box, me, root=root, use=use)
            else:
                with _WORK_LOCK:
                    _HERE.room = _ANSWERS[key][2] if key in _ANSWERS else AGENT_ROOM
            result, sealed = _sealed(result, agent, rid, me, root, _HERE.room)
            _keep_answer(key, result, _HERE.room, len(sealed))
            # A lost POST used to strand the agent for ever. Only the same answer is retried, never the action.
            delivered = _deliver(result, sealed, agent, rid, me, relay, (0, .5, 1, 2, 4, 8), root=root, opener=opener)
        if not delivered:  # away from the network: keep trying, without holding up an update of PassBook
            delays = [30.0] * int(ANSWER_SECONDS // 30)
            delivered = _deliver(result, sealed, agent, rid, me, relay, delays, root=root, opener=opener)
        if delivered:
            _finished(key, root)
    except Exception as error:  # noqa: BLE001 - the relay offers it again in two minutes, and the answer is kept
        _log(root, paired_name(agent), "an answer was not delivered: " + _where(error))
    finally:
        _HERE.request = None
        with _WORK_LOCK:
            _WORKING.pop(key, None)


def _result_of(agent: Mapping[str, Any], rid: str, box: str, me: Mapping[str, Any], *, root: Path | None,
               use=None) -> dict[str, Any]:
    try:
        payload = open_box(box, seal_private=me["_seal_private"], my_seal=_owner_seal(me), from_did=agent["did"],
                           to_did=me["did"], rid=rid)
        if payload.get("rid") != rid:
            raise AgentError("That message was not sealed by the party it claims to be from.", "bad-box")
        _HERE.room = _room(payload)
    except AgentError:
        _log(root, paired_name(agent), "a request could not be opened")
        return {"ok": False, "code": "unreadable",
                "error": "PassBook could not open this request, so nothing was sent. If it happens again, ask its owner "
                         "for a new message from Give an agent access and pair again."}
    try:
        before = _take(agent["did"], rid, root)
        if before is not None:
            return before
        if not _fresh(payload):
            # Sent while this computer was asleep or away: answered, so the agent is not left waiting, and not run,
            # because a request is only ever run close to when it was asked.
            return {"ok": False, "code": "stale",
                    "error": "PassBook was not reachable when this was sent, so it did not run. Send it again."}
        return answer_request(agent, payload, root=root, use=use)
    except Exception as error:  # noqa: BLE001 - the agent is told no, never left waiting on a crash
        return failure_answer(error, agent, root)


def _sealed(result: Mapping[str, Any], agent: Mapping[str, Any], rid: str, me: Mapping[str, Any],
            root: Path | None, most: int = MAX_BOX) -> tuple[dict[str, Any], str]:
    where = {"me": me, "to_did": agent["did"], "to_seal": agent["seal"], "rid": rid, "most": most}
    try:
        return fit_and_seal(result, **where)
    except Exception as error:  # noqa: BLE001 - an answer that cannot be sealed is still answered
        return fit_and_seal(failure_answer(error, agent, root), **where)


def _deliver(result: Mapping[str, Any], sealed: str, agent: Mapping[str, Any], rid: str, me: Mapping[str, Any],
             relay: str, delays: Iterable[float], *, root: Path | None, opener=None) -> bool:
    """Give the relay an answer, trying again after each of `delays`. True once there is nothing more to do."""
    path = f"/api/passbook/agents/{agent['did']}/requests/{rid}/answer"

    def post(box: str) -> int:
        try:
            return int(relay_call(relay, "POST", path, {"answer": box}, me, opener=opener)[0])
        except AgentError:
            return 0

    for turn, delay in enumerate(delays):
        if delay:
            time.sleep(delay)
        # A slow connection can fail to carry a long answer in the time one call has, so every third try is a short one.
        box = _sealed(result, agent, rid, me, root)[1] if len(sealed) > MAX_BOX and turn % 3 == 2 else sealed
        status = post(box)
        if status in (400, 413) and len(box) > MAX_BOX:
            # A relay older than this PassBook, or one keeping many long answers for it already: the start of the
            # answer, marked as cut short, is what it takes.
            _log(root, paired_name(agent), "the relay takes only short answers, so a long one was cut", every=3600)
            sealed = _sealed(result, agent, rid, me, root)[1]
            status = post(sealed)
        if status in (200, 404, 409, 410):
            return True  # delivered, already answered, or nobody is left to read it
        if status in (400, 413):
            # The relay will never take this one. Seen 2026-12-22: counted as delivered, it left the agent telling
            # its owner to allow a request that had been allowed and had run.
            _log(root, paired_name(agent), f"the relay refused an answer of {len(sealed)} characters (HTTP {status})")
            result = {"ok": False, "code": "answer-refused",
                      "error": "PassBook has an answer to this and its relay would not carry it. If the request changes "
                               "anything, it may have gone through: check before you send it again."}
            sealed = _sealed(result, agent, rid, me, root)[1]
        elif status:
            _log(root, paired_name(agent), f"the relay did not take an answer (HTTP {status})", every=300)
    return False


_LOOK_NOW = threading.Event()  # set when an agent is paired: its first request is seconds away


def serve(stop: threading.Event | None = None, *, root: Path | None = None) -> None:
    """The service's loop: look for paired agents' requests while any agent is paired. Never raises. An agent takes a
    request nobody collected in PICKUP_SECONDS (passbook_agent_client) to mean this is not running, so every wait
    here is well under that."""
    busy_until = 0.0
    while not (stop and stop.is_set()):
        try:
            if collect(root=root):
                busy_until = time.time() + 300
            # With no agent paired this only reads a local file: nothing is asked of the relay.
            delay = 2.0 if time.time() < busy_until else 6.0
        except Exception as error:  # noqa: BLE001 - tried again later
            _log(root, "PassBook", "requests could not be collected: " + _where(error), every=900)
            delay = 6.0
        if _LOOK_NOW.wait(delay):
            _LOOK_NOW.clear()
            busy_until = time.time() + 300
