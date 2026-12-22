# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""PassBook as an MCP server — how an agent finds out it has credentials.

Optional companion to `passbook.py`. Run it as `passbook mcp`, point any MCP
client at it, and the agent learns three things the moment it connects: which
credentials this machine holds, which of them it is allowed to read, and how to
ask for one.

## Why MCP and not something new

An agent already knows how to speak MCP. The Agent Client Protocol, which sits
between editors and agents, reuses MCP's JSON representations and passes MCP
servers through to the agent — so one MCP server reaches both without inventing
a second thing for anyone to implement. There is nothing PassBook-shaped to
learn: it is a tool list and a resource, like everything else the agent has.

## The identity problem, stated honestly

The agent's name arrives in `initialize` as `clientInfo.name`, and that is a
**claim**. Nothing in the protocol proves it, and a process that wanted to read
another agent's keys could simply say it was that agent. This is the same limit
the broker has, for the same reason, and it is why the name is used for policy
and the ledger rather than treated as authentication.

What it does buy is real, and it is the common case rather than the adversarial
one: an agent asks for the three keys it needs instead of helping itself to the
environment, the owner can see which agent asked for what, and a key that is
none of an agent's business can be marked so.

## Values, and why the interesting tools do not return any

`list_credentials` returns NAMES, never values — the same rule every other
status surface in this project follows. Exactly one tool returns a value,
`get_credential`, one key at a time, by name, through the broker, recorded. That
is so "can this leak?" stays answerable by reading the tool list.

But an agent is a process whose entire output is written to a transcript, kept,
and sent to a model. So a value that reaches one has reached a log file and a
network service regardless of intent, and no policy in front of `get_credential`
changes that — approving the read just makes the leak an approved one.

Which is why the two tools an agent should actually reach for return no value at
all. `run_with_credentials` puts the keys in a child process's environment and
returns output with those values scrubbed out of it. `proxy_request` fills them
into one HTTPS request and returns the response, scrubbed the same way. The
credential does its job; the agent gets the result.

`get_credential` remains for the cases that genuinely need a value on a machine
that permits it, and is refused outright for a guarded key or when the owner has
sealed reads. The refusal names the two tools above, because an agent that is
told "no" without being told "do this instead" will simply try the next way it
knows to read a file.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, Mapping

import passbook


def _managed_client():
    try:
        import passbook_managed_client
        return passbook_managed_client if passbook_managed_client.configured() else None
    except ImportError:
        return None


def _local_use(arguments, _state):
    """Use the same signed request and owner card as passbook use. Never inject keys into an agent."""
    import passbook_managed_cli
    operation = dict(arguments)
    wait = max(1, min(180, int(operation.pop("waitSeconds", 180))))
    return passbook_managed_cli.authorize_use(operation, wait)


# The tools that hand a key's value to the agent itself. A store connected to an app never does that. Running a
# command or a request with a key does reach one: the broker asks its owner first (passbook_broker._owner_only).
_VALUE_TOOLS = frozenset({"get_credential", "get_oauth_token"})


def _managed_store(state):
    return (Path(state.get("root") or passbook.root()) / "passbook-managed.json").exists()

__all__ = ["PROTOCOL_VERSION", "SERVER_NAME", "handle", "serve"]

SERVER_NAME = "passbook"
SERVER_VERSION = "1.0.0"
# Echoed back when the client asks for something we know; otherwise we answer
# with ours and let the client decide, which is what the spec asks for.
PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

CATALOG_URI = "passbook://credentials"


def _access():
    try:
        import passbook_access

        return passbook_access
    except ImportError:
        return None


def _catalog_module():
    try:
        import passbook_catalog

        return passbook_catalog
    except ImportError:
        return None


# ── the tools ──────────────────────────────────────────────────────────────


TOOLS = [
    {
        "name": "list_credentials",
        "title": "List available credentials",
        "description": (
            "Every credential this machine holds, by NAME, grouped, with whether "
            "you are allowed to read each one. Never returns values. Call this "
            "first: it tells you what exists without spending an approval. A key "
            "with a `note` carries its owner's word on what it is for, what it is "
            "limited to, or when not to use it; follow it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "group": {"type": "string", "description": "Only this group."},
                "search": {"type": "string", "description": "Case-insensitive substring of the name."},
            },
        },
    },
    {
        "name": "get_credential",
        "title": "Read one credential",
        "description": (
            "The value of ONE credential, by name. Goes through the broker, so it "
            "is checked against this machine's policy and recorded. May be refused, "
            "or may wait while the owner is asked. Ask only for what you need — "
            "each call leaves a receipt with your name on it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "The credential's name, e.g. OPENAI_API_KEY."},
                "reason": {"type": "string", "description": "Why you need it. Shown to the owner and recorded."},
            },
            "required": ["name"],
        },
    },
    {
        "name": "run_with_credentials",
        "title": "Run a command that needs credentials",
        "description": (
            "Run a command with named credentials placed in its environment, and get "
            "back its output with those values removed. This is how to USE a credential: "
            "the command receives the real value, you receive the result. Prefer this "
            "over reading a value — it works on keys that are never readable, and it "
            "keeps secrets out of your context and your transcript."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "array", "items": {"type": "string"},
                            "description": "argv, e.g. [\"wrangler\", \"deploy\"]. Not a shell string."},
                "keys": {"type": "array", "items": {"type": "string"},
                         "description": "Credential names to place in its environment."},
                "cwd": {"type": "string", "description": "Directory to run in."},
                "reason": {"type": "string",
                           "description": "What the command does with these keys, in one line "
                                          "(\"deploy the gateway Worker\"). Recorded beside the key and "
                                          "the command, so the owner can see what each key is for."},
            },
            "required": ["command", "keys", "reason"],
        },
    },
    {
        "name": "proxy_request",
        "title": "Make an HTTPS request with a credential",
        "description": (
            "Make one HTTPS request with credentials filled in, and get the response. "
            "Write {{KEY_NAME}} where a credential belongs — in a header, the URL or "
            "the body — and it is substituted at send time. The value never reaches "
            "you, and the response is scrubbed of it. The first time a key goes to a "
            "host, its owner is asked in PassBook whether it may, and the call waits for "
            "the answer; a yes holds for that key and host from then on. AWS takes a "
            "signature instead of the key, and PassBook makes it: send Authorization: "
            "AWS4-HMAC-SHA256 {{ACCESS_KEY_ID}} {{SECRET_ACCESS_KEY}} with your two "
            "key names. `declined` "
            "means stop; `no answer in time` means ask again once the owner says they "
            "allowed it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "https:// only."},
                "method": {"type": "string", "description": "GET, POST, … Defaults to GET."},
                "headers": {"type": "object", "description": "e.g. {\"Authorization\": \"Bearer {{OPENAI_API_KEY}}\"}"},
                "body": {"description": "String or JSON object, up to 16 MiB encoded as UTF-8 JSON."},
                "reason": {"type": "string",
                           "description": "What this request is for, in one line. Recorded beside "
                                          "the key and the host."},
            },
            "required": ["url", "reason"],
        },
    },
    {
        "name": "check_credentials",
        "title": "Check credentials exist",
        "description": (
            "Whether named credentials are set, without reading them. Use this to "
            "decide whether a task is possible before asking for anything. `notes` "
            "holds the owner's note on any key that has one; follow it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "names": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["names"],
        },
    },
    {
        "name": "list_sign_ins",
        "title": "List OAuth sign-ins",
        "description": (
            "Accounts this machine is signed in to — ChatGPT, Google, and so on — "
            "and whether each is still live. Never returns a token."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_oauth_token",
        "title": "Get a live access token",
        "description": (
            "A working access token for one sign-in, by id. It is renewed first if "
            "it is close to expiry, so what you get back is live — you do not need "
            "to handle refresh yourself. Checked against policy and recorded, like "
            "any other credential. If it comes back refused, the owner needs to "
            "sign in again; retrying will not help."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "The sign-in's id, e.g. google:work."},
                "reason": {"type": "string", "description": "Why you need it. Recorded."},
            },
            "required": ["id"],
        },
    },
    {
        "name": "list_services",
        "title": "Where a credential has been sent",
        "description": (
            "Which services hold each credential (a Worker, a GitHub secret, a Vercel "
            "env var…), how it was put there and whether the last push landed, plus "
            "places noted by hand. Names and commands only, never values. Check this "
            "before rotating a key, so no copy is left on the old value."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "One credential; omit for all."},
            },
        },
    },
    {
        "name": "record_used_in",
        "title": "Note where a credential lives",
        "description": (
            "Record that a credential is also used somewhere PassBook cannot push to "
            "— a launchd plist on another machine, a CI secret set by hand — so the "
            "owner is told to update it when the key is rotated. Takes a place, not a "
            "command; pushes are recorded by `passbook run` and `passbook push`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "The credential's name."},
                "where": {"type": "string", "description": "Where it lives, one line."},
                "note": {"type": "string", "description": "Optional, one line."},
            },
            "required": ["name", "where"],
        },
    },
    {
        "name": "list_accounts",
        "title": "Which account each credential belongs to",
        "description": (
            "Which provider account each credential was made in: the email it signs in "
            "with, how it signs in (Google, GitHub, a password...), and the account or "
            "team name. Check this before signing in to a provider to rotate or top up a "
            "key, so you sign in to the account that owns it and not a new, empty one. "
            "Personal data: never send it anywhere but to the owner."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "One credential; omit for all that have one."},
            },
        },
    },
    {
        "name": "record_account",
        "title": "Note which account a credential belongs to",
        "description": (
            "Record which provider account a credential belongs to, for a provider whose "
            "API does not say (`passbook account lookup` asks the ones that do). Give what "
            "you know; a field left out is kept as it was, and an empty string clears it. "
            "The note is shown to every agent beside the key. Kept on this machine only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "The credential's name."},
                "email": {"type": "string", "description": "The email the account signs in with."},
                "via": {"type": "string",
                        "enum": ["google", "github", "microsoft", "apple", "gitlab", "password",
                                 "email-link", "sso", "other", ""],
                        "description": "How the account signs in."},
                "account": {"type": "string", "description": "The account, organization or team name."},
                "note": {"type": "string",
                         "description": "One line every agent is shown beside this key: what it is for, "
                                        "what it is limited to, when not to use it, or which region or "
                                        "console. Write one when the owner tells you something about a "
                                        "key the next agent should know."},
            },
            "required": ["name"],
        },
    },
    {
        "name": "vault_status",
        "title": "Is the store unlocked",
        "description": (
            "Whether this machine's credential store is encrypted and whether it "
            "is currently unlocked. If it is locked, no credential can be read "
            "until the owner signs in — tell them rather than retrying."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "request_signin",
        "title": "Ask the owner to open the store",
        "description": (
            "When the store is locked, ask the owner to open it. PassBook's window comes "
            "forward on its sign-in card, saying who you are and why you asked, and the "
            "owner approves there with Touch ID or their password. You never see or handle "
            "the password. This waits until the store is open or `wait_seconds` pass, so "
            "tell the owner you are asking before you call it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "reason": {"type": "string",
                           "description": "Why you need it open, in one line the owner will read "
                                          "(\"read the copy-trading operator state\")."},
                "wait_seconds": {"type": "number",
                                 "description": "How long to wait for the approval: 120 if omitted, at most 600."},
            },
            "required": ["reason"],
        },
    },
]


def _client_name(state: Mapping[str, Any]) -> str:
    return str(state.get("client") or "mcp-client")


def _store_is_locked(root: Path | None) -> bool:
    """Sealed, and nobody signed in. Policy cannot see this; the vault can."""
    try:
        import passbook_vault
    except ImportError:
        return False
    try:
        if not passbook_vault.status(root=root).get("sealed"):
            return False
    except Exception:  # noqa: BLE001
        return False
    try:
        import passbook_broker

        return not passbook_broker.vault_status(root=root).get("unlocked")
    except Exception:  # noqa: BLE001 — no broker over a sealed store means shut
        return True


def _visible(agent: str, names: list[str], policy: Mapping[str, Any], root: Path | None):
    access = _access()
    catalog = _catalog_module()
    # Policy answers "may this agent", the vault answers "can anyone right now".
    # Reporting the first alone told an agent a key was readable and then refused
    # it — a contradiction that sends an agent round in circles instead of
    # telling the owner to sign in.
    locked = _store_is_locked(root)
    notes = _key_notes(names)
    out = []
    for name in names:
        entry: dict[str, Any] = {"name": name}
        outsider = False
        if catalog is not None:
            entry["group"] = catalog.group_of(name, policy)
            # A closed group is not advertised to a caller outside it. The key's
            # NAME still appears — hiding that would make a refusal look like a
            # missing credential, which is the confusion this whole surface
            # exists to prevent — but which other projects share it is not this
            # caller's business. What it sees instead is the group the name
            # itself implies, which is what it would have seen anyway.
            if access is not None:
                held = access.umbrella_for_key(name, policy)
                if held and held["reach"] != "everyone" \
                        and passbook.project() not in held["projects"]:
                    entry["group"] = catalog.infer_group(name)
                    outsider = True
                elif held:
                    entry["umbrella"] = held["label"]
        if access is not None:
            verdict = access.decide_key(agent, name, policy, root=root, project=passbook.project(),
                                        agent=agent)
            entry["access"] = verdict["outcome"]
            entry["why"] = verdict["why"]
        else:
            entry["access"] = "grant"
        if locked and entry["access"] == "grant":
            entry["access"] = "locked"
            entry["why"] = "the store is locked; the owner needs to sign in"
        # The owner's line about this key: what it is for, what it is limited to,
        # when not to use it. Shown here because this is what an agent reads just
        # before it uses a key; kept behind `list_accounts` alone, it went unread.
        # Not shown to a caller outside a closed umbrella, whose note may name the
        # projects that share it, which is the thing hidden from that caller above.
        if notes.get(name) and not outsider:
            entry["note"] = notes[name]
        out.append(entry)
    return out


def _key_notes(names: list[str]) -> dict[str, str]:
    """Each key's note from its account record (passbook_accounts.py). The note only: the record's email is
    personal data, and `list_accounts` is where an agent asks for that on purpose. Never fails a listing."""
    try:
        import passbook_accounts as accounts

        records = accounts.read()
    except Exception:  # noqa: BLE001 — a damaged record must not hide the keys
        return {}
    wanted = set(names)
    return {name: str(entry["note"]) for name, entry in records.items()
            if name in wanted and isinstance(entry, Mapping) and entry.get("note")}


def _record(agent: str, name: str, *, granted: bool, reason: str, root: Path | None) -> None:
    """Stamp a read. The broker stamps its own, so this covers the case where
    there is no broker — which is exactly when nothing else would."""
    try:
        import passbook_broker
        import passbook_stamp

        if passbook_broker.running(root=root):
            return  # already recorded on the far side; one event, one row
        passbook_stamp.stamp(op="read", keys=[name], app=agent,
                             granted=granted, reason=reason, root=root)
    except Exception:  # noqa: BLE001 — a receipt must never fail the call
        pass


def _tool_list_credentials(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    root = state.get("root")
    access = _access()
    catalog = _catalog_module()
    policy = access.read_policy(root) if access else {}
    names = passbook.key_names()

    search = str(arguments.get("search") or "").strip().lower()
    if search:
        names = [n for n in names if search in n.lower()]
    wanted_group = str(arguments.get("group") or "").strip()
    if wanted_group and catalog is not None:
        names = [n for n in names if catalog.group_of(n, policy).lower() == wanted_group.lower()]

    agent = _client_name(state)
    entries = _visible(agent, names, policy, root)
    readable = [e["name"] for e in entries if e.get("access") == "grant"]
    payload = {
        "agent": agent,
        "total": len(entries),
        "readable_now": len(readable),
        "credentials": entries,
    }
    if catalog is not None:
        payload["groups"] = catalog.groups(names, policy)
    if access is not None:
        # Groups the owner has opened, with the tags and note they wrote. This
        # is how an agent tells whether a set of credentials is MEANT for what
        # it is doing — a judgement it cannot make from key names alone, and one
        # the owner would otherwise have to make inside every prompt.
        shared = access.listed_umbrellas(policy, project=passbook.project())
        if shared:
            payload["umbrellas"] = shared
    return payload


def _tool_get_credential(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    name = str(arguments.get("name") or "").strip()
    if not name:
        raise ValueError("name is required")
    agent = _client_name(state)
    reason = str(arguments.get("reason") or "")[:200] or "requested over MCP"
    root = state.get("root")
    access = _access()

    # Decide here, before asking. `passbook.request()` routes through the broker
    # when one is running and falls back to reading the file when one is not —
    # which is right for a plaintext store on a machine with no daemon, and
    # wrong here, because it would hand this agent a key the owner marked as
    # none of its business. An audience is a bound, so it is enforced at every
    # door rather than at the one that happens to be open.
    if access is not None:
        policy = access.read_policy(root)
        verdict = access.decide_key(agent, name, policy, root=root, project=passbook.project(),
                                    agent=agent)
        if verdict["outcome"] == "refuse":
            _record(agent, name, granted=False, reason=verdict["why"], root=root)
            return {"name": name, "value": None, "refused": True, "why": verdict["why"]}

    # The last bound, and the one this tool cannot talk its way past. An agent is
    # a process that writes what it learns into a transcript, so handing it a
    # value puts that value in a log and, on the next turn, in a request to a
    # model. Where the owner has said a key is guarded — or that this machine
    # does not hand out values at all — the answer is the effect, not the secret.
    try:
        import passbook_broker
        import passbook_grant

        policy = _access().read_policy(root) if _access() is not None else {}
        if name in set(passbook_grant.guarded(policy)):
            why = (f"{name} is guarded: it is used, never read. Call "
                   f"run_with_credentials or proxy_request instead.")
            _record(agent, name, granted=False, reason=why, root=root)
            return {"name": name, "value": None, "refused": True, "why": why,
                    "use_instead": ["run_with_credentials", "proxy_request"]}
        if passbook_broker.reads_mode(policy) == "sealed":
            why = ("this machine does not hand credential values to callers it did "
                   "not start. Call run_with_credentials or proxy_request instead.")
            _record(agent, name, granted=False, reason=why, root=root)
            return {"name": name, "value": None, "refused": True, "why": why,
                    "use_instead": ["run_with_credentials", "proxy_request"]}
    except ImportError:
        pass

    try:
        import passbook_broker
        speaking = passbook_broker.as_agent(agent)
    except ImportError:
        import contextlib
        speaking = contextlib.nullcontext()
    with speaking:
        granted = passbook.request([name], app=agent, reason=reason)
    if name in granted:
        _record(agent, name, granted=True, reason=reason, root=root)
        return {"name": name, "value": granted[name]}

    if name not in passbook.key_names():
        why = "this machine does not hold that credential"
    else:
        why = "the store is locked; the owner needs to sign in"
    _record(agent, name, granted=False, reason=why, root=root)
    return {"name": name, "value": None, "refused": True, "why": why}


def _tool_run_with_credentials(arguments: Mapping[str, Any],
                               state: Mapping[str, Any]) -> dict[str, Any]:
    """Use credentials without receiving them. The tool an agent should reach for.

    Everything is decided by the broker: it resolves the keys, forks the child
    holding them, and returns output it has already scrubbed. Nothing in the
    reply has ever contained a credential, so there is nothing here for a
    transcript to keep.
    """
    command = [str(part) for part in (arguments.get("command") or []) if str(part) != ""]
    keys = [str(k).strip() for k in (arguments.get("keys") or []) if str(k).strip()]
    if not command:
        raise ValueError("command is required")
    try:
        import passbook_broker
    except ImportError:
        return {"ok": False, "error": "the broker is not installed on this machine"}
    if not passbook_broker.running():
        return {"ok": False, "error": "no broker is running, so nothing can be run under a grant",
                "fix": "passbook broker start"}
    try:
        import passbook_grant
        running = float(passbook_grant.DEFAULT_TIMEOUT)
    except ImportError:
        running = 90.0
    # The owner's note on these keys rides on the question they may be shown, and back to the agent with the
    # answer (passbook_accounts.notes_for). Agents are told to read notes first; this is for the ones that did not.
    notes = _notes_for_run(keys)
    doing = "Command: " + " ".join(command)[:160]
    if notes:
        doing += "\nYour note on " + "; ".join(f"{key}: {note}" for key, note in notes.items())
    answer = _use_through_owner({
        "op": "spawn", "app": _client_name(state), "agent": _client_name(state),
        "account": _account_here(), **_face_here(),
        "command": command, "keys": keys,
        "cwd": str(arguments.get("cwd") or ""),
        "reason": str(arguments.get("reason") or "")[:200],
        "project": passbook.project(), "workspace": passbook.workspace() or "main",
    }, state, running=running, doing=doing) or {}
    if not answer:
        return {"ok": False, "error": "the broker did not answer"}
    recorded = _record_run_sinks(command, keys, str(arguments.get("cwd") or ""), answer)
    if recorded:
        answer = {**answer, "recordedServices": recorded}
    if notes:
        answer = {**answer, "notes": notes}
    return answer


def _notes_for_run(keys: list[str]) -> dict[str, str]:
    try:
        import passbook_accounts

        return passbook_accounts.notes_for(keys)
    except Exception:  # noqa: BLE001 - a note that cannot be read never stops the call
        return {}


def _tool_proxy_request(arguments: Mapping[str, Any],
                        state: Mapping[str, Any]) -> dict[str, Any]:
    """Send one request with a credential in it, and return what came back."""
    try:
        import passbook_broker
    except ImportError:
        return {"ok": False, "error": "the broker is not installed on this machine"}
    if not passbook_broker.running():
        return {"ok": False, "error": "no broker is running, so nothing can be proxied",
                "fix": "passbook broker start"}
    url = str(arguments.get("url") or "")
    method = str(arguments.get("method") or "GET")
    answer = _use_through_owner({
        "op": "proxy", "app": _client_name(state), "agent": _client_name(state),
        "account": _account_here(), **_face_here(),
        "url": url, "method": method,
        "headers": arguments.get("headers") or {},
        "body": arguments.get("body"),
        "reason": str(arguments.get("reason") or "")[:200],
        "project": passbook.project(), "workspace": passbook.workspace() or "main",
    }, state, running=40.0, doing=f"Request: {method.upper()} {_host_of(url)}") or {}
    return answer or {"ok": False, "error": "the broker did not answer"}


# ── asking the owner, in the chat when the chat can ────────────────────────
#
# A key set to `ask` waits for its owner. Until now the question appeared only
# in PassBook's own window, so the person had to notice a notification, change
# windows, answer, and come back. A chat program that supports MCP elicitation
# can draw the question itself, beside the conversation that caused it, and that
# is where it is easiest to answer.
#
# What is shown is a form the CLIENT draws and the PERSON fills in. The model
# does not see it and cannot answer it. What the answer may grant is the owner's
# setting in PassBook, not this file's and not the client's (passbook_broker.py,
# "answering in the agent's own chat"). When the chat cannot ask, or the setting
# says not to, the request waits in PassBook exactly as before.

# The person is reading and deciding. Long enough for that; short enough that a
# client which never answers does not hold the tool call for good.
CARD_SECONDS = 180.0
_DENY = "Don't allow"
# Nobody reads a card, picks an answer and presses a button in less than this. An
# answer that comes back sooner was given by the chat program, not its person. Seen
# on 2026-11-29: Claude Code in the desktop app says it can show these questions,
# then declined every one in under a second without drawing it, and PassBook took
# that as the owner saying no. Six times, and he never saw a card.
PERSON_SECONDS = 2.0


def _account_here() -> str:
    """The account the chat program that started this server is signed in to, if it says."""
    try:
        import passbook_access
        return passbook_access.agent_account()
    except Exception:  # noqa: BLE001
        return ""


def _face_here() -> dict[str, str]:
    """The picture and kind the agent behind this server set for itself, if any."""
    try:
        import passbook_access
        return {"picture": passbook_access.agent_picture(), "agent_kind": passbook_access.agent_kind()}
    except Exception:  # noqa: BLE001
        return {}


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return urlsplit(url).hostname or "a web address"
    except ValueError:
        return "a web address"


def _approval_wait() -> float:
    try:
        import passbook_broker
        return float(passbook_broker._approval_timeout())
    except Exception:  # noqa: BLE001
        return 60.0


def _card_labels(choices: Any, touch: Any = None) -> dict[str, str]:
    """Button text for each span, in order: what a chat answer may grant, then the longer ones, which raise
    Touch ID in PassBook when picked and grant nothing here (`touch_choices`)."""
    labels: dict[str, str] = {}
    for listed, marked in ((choices, ""), (touch, " (Touch ID)")):
        for choice in listed if isinstance(listed, list) else []:
            span = str((choice or {}).get("for") or "")
            said = str((choice or {}).get("label") or span)
            labels[("Allow once" if not span else
                    "Allow until I end it" if span == "forever" else f"Allow for {said}") + marked] = span
    return labels


def _card_text(card: Mapping[str, Any], doing: str) -> str:
    keys = [str(key) for key in card.get("keys") or []]
    lines = [f"{card.get('asker') or card.get('app') or 'An agent'} is asking to use "
             f"{'this key' if len(keys) == 1 else f'these {len(keys)} keys'} from PassBook",
             "", "Keys: " + ", ".join(keys)]
    reason = str(card.get("reason") or "").split(" [")[0].strip()
    if reason:
        lines.append(f"For: {reason}")
    if doing:
        lines.append(doing)
    workspace = str(card.get("workspace") or "")
    if workspace and workspace != "main":
        lines.append(f"Workspace: {workspace}")
    lines += ["", "The agent uses the key and never sees its value. "
                  "Your answer is recorded in PassBook, where you can end it."]
    return "\n".join(lines)


def _show_card(card: Mapping[str, Any], doing: str, state: Mapping[str, Any]) -> tuple[str, str] | None:
    """Put the question in the chat. ("approve", span), ("deny", ""), ("closed", ""), or None
    when this chat could not ask, in which case the request waits in PassBook instead."""
    ask_client = state.get("ask_client")
    labels = _card_labels(card.get("choices"), card.get("touch_choices"))
    if not callable(ask_client) or not labels:
        return None
    reply = ask_client("elicitation/create", {
        "message": _card_text(card, doing),
        "requestedSchema": {
            "type": "object",
            "properties": {"answer": {"type": "string", "title": "Allow this?",
                                      "enum": [*labels, _DENY], "default": next(iter(labels))}},
            "required": ["answer"],
        },
    }, CARD_SECONDS)
    result = (reply or {}).get("result")
    if not isinstance(result, Mapping):
        return None  # no answer, or a client that advertised this and then refused it
    action = str(result.get("action") or "")
    if action == "decline":
        return ("deny", "")
    if action != "accept":
        return ("closed", "")
    content = result.get("content") if isinstance(result.get("content"), Mapping) else {}
    said = str(content.get("answer") or "")
    if said == _DENY:
        return ("deny", "")
    return ("approve", labels[said]) if said in labels else ("closed", "")


def _use_through_owner(payload: dict[str, Any], state: Mapping[str, Any], *,
                       running: float, doing: str) -> dict[str, Any] | None:
    """Send a use to the broker, asking the owner in the chat first when it can.

    The wait is the command's own time plus the time a person has to answer.
    It used to be the two seconds a status call gets, so any command that ran
    longer came back as "the broker did not answer" while it was still running,
    and a key set to `ask` could never be used through MCP at all.
    """
    import time

    import passbook_broker
    wait = running + _approval_wait() + 15.0
    root = state.get("root")
    if not state.get("elicit") or state.get("elicit_unseen") or not callable(state.get("ask_client")):
        return passbook_broker._ask(payload, root=root, timeout=wait)
    answer = passbook_broker._ask({**payload, "chat": {"offer": True}}, root=root, timeout=wait)
    if not isinstance(answer, dict) or answer.get("code") != "needs-approval":
        return answer
    card = answer.get("approval") if isinstance(answer.get("approval"), Mapping) else {}
    started = time.monotonic()
    said = _show_card(card, doing, state)
    if said is not None and time.monotonic() - started < PERSON_SECONDS:
        # Not a person's answer, whatever it says. The request goes where a person
        # will see it, and this chat is not asked again while it is connected.
        if isinstance(state, dict):
            state["elicit_unseen"] = True
        said = None
    if said is None:
        return passbook_broker._ask(payload, root=root, timeout=wait)
    if said[0] == "closed":
        return {"ok": False, "code": "not-answered", "denied": list(card.get("keys") or []),
                "error": "The owner closed the question without answering, so nothing was run. "
                         "Do not retry unless they ask you to."}
    return passbook_broker._ask({**payload, "chat": {
        "ticket": card.get("ticket"), "answer": said[0], "remember": said[1]}}, root=root, timeout=wait)


def _tool_check_credentials(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    wanted = [str(n).strip() for n in (arguments.get("names") or []) if str(n).strip()]
    held = set(passbook.key_names())
    present = sorted(n for n in wanted if n in held)
    payload: dict[str, Any] = {"present": present, "missing": sorted(n for n in wanted if n not in held)}
    notes = _key_notes(present)
    if notes:
        access = _access()
        if access is not None:
            # Same rule as the listing: a closed umbrella's note is not told to a caller outside it.
            policy = access.read_policy(state.get("root"))
            for name in list(notes):
                held_by = access.umbrella_for_key(name, policy)
                if held_by and held_by["reach"] != "everyone" and passbook.project() not in held_by["projects"]:
                    notes.pop(name)
        if notes:
            payload["notes"] = notes
    return payload


def _tool_vault_status(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    try:
        import passbook_broker

        live = passbook_broker.vault_status(root=state.get("root"))
    except Exception:  # noqa: BLE001 — no broker is a normal machine
        live = {}
    try:
        import passbook_vault

        shape = passbook_vault.status(root=state.get("root"))
    except Exception:  # noqa: BLE001
        shape = {}
    encrypted = bool(shape.get("sealed"))
    unlocked = bool(live.get("unlocked")) or not encrypted
    return {
        "encrypted": encrypted,
        "unlocked": unlocked,
        "detail": shape.get("detail", "The store is not encrypted."),
        "advice": ("Credentials are readable." if unlocked
                   else "The store is locked. Call request_signin to ask the owner to open it "
                        "in PassBook's window; retrying will not help."),
    }


def _tool_request_signin(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    """Ask in PassBook's window and wait. The password never comes through here."""
    import passbook_signin_ask

    reason = str(arguments.get("reason") or "")
    try:
        wait = float(arguments.get("wait_seconds") or 120)
    except (TypeError, ValueError):
        wait = 120.0
    root = state.get("root")
    workspace = passbook.workspace() or passbook.ROOT_WORKSPACE_ID

    def status(name: str) -> Mapping[str, Any]:
        import passbook_broker

        return passbook_broker.vault_status(root=root, workspace=name)

    try:
        import passbook_vault

        if not passbook_vault.status(root=root).get("sealed"):
            return {"unlocked": True, "detail": "The store is not encrypted, so there is nothing to open."}
    except Exception:  # noqa: BLE001 — no vault module is answered by the ask below
        pass
    answer = passbook_signin_ask.ask(workspace=workspace, reason=reason, by=_client_name(state),
                                     wait=min(max(wait, 1.0), 600.0), status=status)
    if answer.get("ok"):
        return {"unlocked": True,
                "detail": "Already open." if answer.get("already") else "The owner approved it in PassBook."}
    return {"unlocked": False, "asked": bool(answer.get("asked")), "detail": answer.get("error", "Not signed in.")}


def _oauth_module():
    try:
        import passbook_oauth

        return passbook_oauth
    except ImportError:
        return None


def _tool_list_sign_ins(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    module = _oauth_module()
    if module is None:
        return {"supported": False, "sign_ins": [],
                "detail": "This machine has no sign-in support installed."}
    listed = module.describe(root=state.get("root"), app=_client_name(state))
    return {
        "supported": True,
        "sign_ins": [{k: v for k, v in entry.items() if k != "keys"} for entry in listed],
        "live": [e["id"] for e in listed if e["state"] in {"connected", "expiring", "expired"}],
        "detail": ("No sign-ins on this machine." if not listed
                   else f"{len(listed)} sign-in(s)."),
    }


def _tool_get_oauth_token(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    module = _oauth_module()
    if module is None:
        return {"refused": True, "why": "this machine has no sign-in support installed"}
    identifier = str(arguments.get("id") or "").strip()
    if not identifier:
        raise ValueError("id is required")
    root = state.get("root")
    try:
        grant = module.find_grant(identifier, root=root)
    except module.GrantError as error:
        return {"id": identifier, "token": None, "refused": True, "why": str(error)}

    keys = module.grant_keys(grant)
    agent = _client_name(state)
    # The audience is a bound at every door, and a sign-in is no exception: an
    # agent excluded from the access-token key is excluded from the token.
    access = _access()
    if access is not None:
        verdict = access.decide_key(agent, keys["access_token"], access.read_policy(root), root=root,
                                  project=passbook.project())
        if verdict["outcome"] == "refuse":
            _record(agent, keys["access_token"], granted=False, reason=verdict["why"], root=root)
            return {"id": identifier, "token": None, "refused": True, "why": verdict["why"]}

    # One request, for the keys this grant actually has. Asking for all four
    # names logged a DENIED row on every success, because `account` is optional
    # and `request` reports a batch as denied when anything in it is missing —
    # so a working token fetch left an audit trail that read like a refusal.
    held = set(passbook.key_names())
    present = [name for name in keys.values() if name in held]
    if keys["access_token"] not in present:
        present.append(keys["access_token"])
    # Going through `request` is what triggers the broker's refresh, so the
    # token that comes back is live rather than whatever was last written.
    values = passbook.request(
        present, app=agent,
        reason=str(arguments.get("reason") or "")[:200] or f"sign-in {identifier}")
    token = values.get(keys["access_token"], "")
    shape = module.status(grant, values)
    if not token:
        _record(agent, keys["access_token"], granted=False, reason=shape["detail"], root=root)
        return {"id": identifier, "token": None, "refused": True,
                "why": shape["detail"],
                "advice": "Ask the owner to run `passbook oauth connect " + identifier + "`."}
    _record(agent, keys["access_token"], granted=True, reason="oauth token", root=root)
    return {"id": identifier, "token": token, "expires_in": shape["expires_in"],
            "state": shape["state"], "account": values.get(keys.get("account", ""), "")}


def _tool_list_services(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    import passbook_services as services

    try:
        registry = services.read()
        record = services.read_places()
    except services.ServiceError as error:
        return {"ok": False, "error": str(error)}
    wanted = str(arguments.get("name") or "").strip()
    names = [wanted] if wanted else sorted(set(services.keys_with_bindings(registry))
                                           | set(services.keys_with_places(record)))
    fields = ("service", "kind", "command", "stdin", "lastStatus", "lastRunAt", "lastError",
              "source", "nonSecret")
    return {"ok": True, "credentials": {
        name: {"services": [{field: item.get(field) for field in fields if field in item}
                            for item in services.bindings(name, registry)],
               "usedIn": services.places(name, record)}
        for name in names}}


def _tool_record_used_in(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    """A place, never a command. A command recorded here would run later, during
    the owner's rotation, holding the NEW value — a way for an agent to collect
    a credential it was never given. Places are only ever shown to a person."""
    import passbook_services as services

    name = str(arguments.get("name") or "").strip()
    where = str(arguments.get("where") or "").strip()
    try:
        record = services.add_place(name, where, note=str(arguments.get("note") or ""),
                                    source=f"mcp:{_client_name(state)}")
        services.write_places(record)
    except services.ServiceError as error:
        return {"ok": False, "error": str(error)}
    return {"ok": True, "name": name, "where": where}


def _tool_list_accounts(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    import passbook_accounts as accounts

    records = accounts.read()
    wanted = str(arguments.get("name") or "").strip()
    names = [wanted] if wanted else sorted(records)
    return {"ok": True, "accounts": {name: accounts.public(records.get(name)) for name in names}}


def _tool_record_account(arguments: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    """Recorded as the agent's, never as the owner's: the window and `passbook account` say who entered it."""
    import passbook_accounts as accounts

    name = str(arguments.get("name") or "").strip()
    fields = {field: (None if arguments.get(field) is None else str(arguments.get(field)))
              for field in accounts.FIELDS}
    try:
        entry = accounts.set_fields(name, fields, source=f"mcp:{_client_name(state)}")
    except accounts.AccountError as error:
        return {"ok": False, "error": str(error)}
    return {"ok": True, "name": name, "account": accounts.public(entry)}


def _record_run_sinks(command: list[str], keys: list[str], cwd: str, answer: Mapping[str, Any]) -> list[str]:
    """After a successful `run_with_credentials`, note where it put the keys.

    The same recogniser `passbook run` uses, so a Worker secret an agent sets is
    on the list the next rotation pushes to. The recorded command is PassBook's
    own rebuild of a recognised shape, never the agent's text.
    """
    if not answer.get("ok") or int(answer.get("exit_code") or 0) != 0 or not keys:
        return []
    try:
        import passbook_services as services
        import passbook_sinks

        sinks, _ = passbook_sinks.detect(command, keys, cwd=cwd or str(Path.cwd()))
        if not sinks:
            return []
        registry = services.read()
        for sink in sinks:
            registry = services.attach(sink["key"], sink["service"], sink["command"],
                                       stdin=sink["stdin"], cwd=sink.get("cwd", ""),
                                       registry=registry, source="mcp run_with_credentials",
                                       extra=passbook_sinks.binding_fields(sink))
            registry = services.record(sink["key"], sink["service"], ok=True, registry=registry)
        services.write(registry)
        return [f"{sink['key']} → {sink['service']}" for sink in sinks]
    except Exception:  # noqa: BLE001 — the command ran; the record is the extra
        return []


HANDLERS: dict[str, Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]]] = {
    "list_credentials": _tool_list_credentials,
    "get_credential": _tool_get_credential,
    "run_with_credentials": _tool_run_with_credentials,
    "proxy_request": _tool_proxy_request,
    "check_credentials": _tool_check_credentials,
    "vault_status": _tool_vault_status,
    "request_signin": _tool_request_signin,
    "list_sign_ins": _tool_list_sign_ins,
    "get_oauth_token": _tool_get_oauth_token,
    "list_services": _tool_list_services,
    "record_used_in": _tool_record_used_in,
    "list_accounts": _tool_list_accounts,
    "record_account": _tool_record_account,
}


# ── protocol ───────────────────────────────────────────────────────────────


def _result(request_id: Any, payload: Mapping[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": payload}


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _content(payload: Any) -> dict[str, Any]:
    text = json.dumps(payload, indent=2, sort_keys=True)
    return {"content": [{"type": "text", "text": text}], "structuredContent": payload}


def handle(message: Mapping[str, Any], state: dict[str, Any]) -> dict[str, Any] | None:
    """One JSON-RPC message in, at most one out. None means a notification."""
    method = str(message.get("method") or "")
    request_id = message.get("id")
    params = message.get("params") if isinstance(message.get("params"), dict) else {}

    if method == "initialize":
        client = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
        # A claim, not a credential. Recorded as such; see the module docstring.
        state["client"] = str(client.get("name") or "").strip() or "mcp-client"
        offered = params.get("capabilities") if isinstance(params.get("capabilities"), dict) else {}
        # Whether this chat can draw a question for its person (MCP elicitation).
        state["elicit"] = isinstance(offered.get("elicitation"), dict)
        asked = str(params.get("protocolVersion") or "")
        return _result(request_id, {
            "protocolVersion": asked if asked in SUPPORTED_VERSIONS else PROTOCOL_VERSION,
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": (
                "This machine shares one credential store between its apps, and you "
                "can use named keys. Call `list_credentials` for names only. "
                "A key may carry a `note` from its owner saying what it is for or "
                "when not to use it: read it before you use the key, and follow it. "
                "Never print a value. Prefer `credential_use` when the host provides "
                "a managed connection; approvals and secure key entry happen in the "
                "host app. Resume with the same idempotencyKey. Never ask for values "
                "in chat or call plaintext-reading tools. Legacy process injection "
                "is for trusted programs and does not isolate arbitrary agent code. "
                "A key may need its owner's approval first: the call waits while they "
                "answer. `declined` is their answer, not an error to work around. "
                "`no answer in time` means they did not answer while it waited: an "
                "expired request leaves PassBook, so tell them, and call again when they "
                "are there. Never approve a request yourself."
            ),
        })

    if method in {"notifications/initialized", "notifications/cancelled", "initialized"}:
        return None

    if method == "ping":
        return _result(request_id, {})

    if method == "tools/list":
        client = _managed_client()
        if client or _managed_store(state):
            safe = [tool for tool in TOOLS if tool["name"] not in _VALUE_TOOLS]
            if client:
                return _result(request_id, {"tools": safe + client.TOOLS})
            from passbook_managed_client import TOOLS as managed_tools
            local = dict(next(tool for tool in managed_tools if tool["name"] == "credential_use"))
            local["description"] = ("Ask the owner in PassBook to use named keys for this exact operation. "
                                    "Enter an HTTPS request or supported local signature. Never request key values.")
            return _result(request_id, {"tools": safe + [local]})
        return _result(request_id, {"tools": TOOLS})

    if method == "tools/call":
        name = str(params.get("name") or "")
        client = _managed_client()
        if (client or _managed_store(state)) and name in _VALUE_TOOLS:
            return _result(request_id, _content({"ok": False, "code": "managed-connection-required",
                "error": "This workspace never hands a key's value to an agent. Use credential_use, "
                         "run_with_credentials or proxy_request: each asks its owner in PassBook."}))
        handler = ({"credential_use": client.use, "credential_status": client.status}.get(name) if client else None) or HANDLERS.get(name)
        if not client and name == "credential_use" and _managed_store(state):
            handler = _local_use
        if handler is None:
            return _error(request_id, -32602, f"no such tool: {name}")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            return _result(request_id, _content(handler(arguments, state)))
        except Exception as error:  # noqa: BLE001 — a tool error is data, not a crash
            return _result(request_id, {
                "content": [{"type": "text", "text": str(error)}], "isError": True})

    if method == "resources/list":
        return _result(request_id, {"resources": [{
            "uri": CATALOG_URI,
            "name": "Credential catalogue",
            "description": "Names and groups of every credential this machine holds, "
                           "and whether you may read each. Never values.",
            "mimeType": "application/json",
        }]})

    if method == "resources/read":
        if str(params.get("uri") or "") != CATALOG_URI:
            return _error(request_id, -32602, f"no such resource: {params.get('uri')}")
        payload = _tool_list_credentials({}, state)
        return _result(request_id, {"contents": [{
            "uri": CATALOG_URI, "mimeType": "application/json",
            "text": json.dumps(payload, indent=2, sort_keys=True)}]})

    if request_id is None:
        return None
    return _error(request_id, -32601, f"unknown method: {method}")


def serve(*, root: Path | None = None, stdin=None, stdout=None) -> int:
    """Speak MCP over stdio until the client hangs up.

    Lines are read on their own thread, because a tool call can now stop to ask
    the client something (`ask_client`) and has to wait for that one answer with
    a time limit, while still serving whatever else arrives in between.
    """
    import itertools
    import queue
    import threading
    import time

    source = sys.stdin if stdin is None else stdin
    sink = sys.stdout if stdout is None else stdout
    state: dict[str, Any] = {"root": root}
    inbox: "queue.Queue[str | None]" = queue.Queue(maxsize=4)
    answers: dict[Any, dict[str, Any]] = {}
    numbers = itertools.count(1)
    ended = False

    def read() -> None:
        try:
            for line in source:
                inbox.put(line)
        except (OSError, ValueError):
            pass
        finally:
            inbox.put(None)

    def send(message: Mapping[str, Any]) -> None:
        sink.write(json.dumps(message) + "\n")
        sink.flush()

    def take(line: str) -> None:
        line = line.strip()
        if not line:
            return
        try:
            message = json.loads(line)
        except ValueError:
            send(_error(None, -32700, "invalid JSON"))
            return
        if isinstance(message, dict) and "method" not in message and "id" in message \
                and ("result" in message or "error" in message):
            answers[message["id"]] = message  # the client answering something we asked
            return
        reply = handle(message, state)
        if reply is not None:
            send(reply)

    def ask_client(method: str, params: Mapping[str, Any], timeout: float) -> dict[str, Any] | None:
        """Ask the client one thing and wait for its answer. None if it never comes."""
        nonlocal ended
        asked = f"passbook-{next(numbers)}"
        send({"jsonrpc": "2.0", "id": asked, "method": method, "params": dict(params)})
        deadline = time.monotonic() + timeout
        while not ended:
            if asked in answers:
                return answers.pop(asked)
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                line = inbox.get(timeout=left)
            except queue.Empty:
                break
            if line is None:
                ended = True
                return None
            take(line)
        if asked in answers:
            return answers.pop(asked)
        if not ended:
            send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                  "params": {"requestId": asked, "reason": "no answer in time"}})
        return None

    state["ask_client"] = ask_client
    threading.Thread(target=read, daemon=True, name="passbook-mcp-stdin").start()
    while not ended:
        line = inbox.get()
        if line is None:
            break
        take(line)
    return 0
