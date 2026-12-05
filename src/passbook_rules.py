# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""The rules a signed-in broker enforces, kept where only the owner can change them.

Optional companion to `passbook_access.py` and `passbook_broker.py`.

## The hole this closes

Who may use a key, whether agents ask first, which keys are guarded, whether
values are handed out at all: all of it is `passbook-policy.json`, a file in the
owner's home folder. Every program running as the owner can write that file, and
the broker read it afresh for each request. So the rules stopped whoever chose to
keep to them. An agent told "waiting for approval" could set its own rule to
`always`, or delete the file, which reads as "allow everything". The record of
standing approvals, `passbook-sessions.json`, was the same: one appended line
was an approval nobody gave.

A review found it (2026-11-29). The first repairs made the command refuse when
it could tell an agent was running it, which is the command being honest about
where it runs. This is the part that does not depend on anybody's honesty.

## How

What a program running as the owner does not have is the vault's data key. It
lives in the signed-in broker and nowhere else.

- **A sealed copy.** While the machine store's vault is open, the broker enforces
  the rules in `passbook-policy.sealed.json`: the policy, and a MAC over it under
  a key derived from the data key. It holds that copy in memory from sign-in, so
  nothing done to either file while it runs changes what is enforced.
- **The policy file becomes a proposal.** Commands still write it. A file that
  differs from the sealed copy is a change waiting for its owner, not a rule.
- **Putting a change in force takes proof of the owner**: the vault's password,
  a passkey, or its recovery code, checked by the broker. Those are the things a
  program running as the owner does not have. A claim about who is asking is not
  one of them.
- **Or Touch ID in PassBook's own window.** The window asks for it and then runs
  `policy --accept --touch-id`. The broker cannot see the prompt; it takes that
  only from a command the signed PassBook app started itself, as the system
  reports the caller's parent. That is the footing a standing approval given in
  the window already stands on (Liam, 2026-12-05: this screen should offer what
  the others do).
- **A ticket for a few minutes.** After one proof the broker can hand back a
  random ticket that stands in for it for fifteen minutes, so somebody changing
  several rules in the window is asked once. It is given only to a caller that
  just proved itself and is kept in that process's memory.
- **Standing approvals carry the same MAC**, one per row. A row the broker did
  not write is ignored while it is signed in.

## What this does not do, said plainly

- **A locked vault has no key, so nothing is enforced from the sealed copy.** A
  sealed value cannot be read then either; what is readable without signing in
  was never behind these rules.
- **Deleting the sealed copy.** With none to read, the next sign-in takes the
  policy file as the rules, and says so, in the record and to whoever signed in.
  It cannot tell a first run from a copy that was removed. So a change planted
  that way waits for the owner's next sign-in and is announced by it; it is
  never in force while the broker that was running keeps running.
- **A machine that opens its own vault** (a device factor, "stay open") hands the
  data key to anything running as the owner. There the rules can be re-sealed by
  whatever can fetch that key, as the vault itself can be opened by it.
- **The broker is a program the owner's account runs.** Something that can
  replace it, or the command line the window calls, is outside what a file's MAC
  can answer.
- **Touch ID is the app's word, not a secret.** The password, a passkey and the
  recovery code open the vault in the broker. Touch ID does not: it rests on the
  code signature of the app that asked for it. Something that can make the signed
  app run a command of its choosing is past this check, as it is past a standing
  approval given in the window. Where signatures cannot be asked about (not
  macOS), Touch ID is refused here and the password is asked for.

This file is the format and the comparisons, with no I/O beyond reading and
writing the sealed copy. The broker holds the key and decides.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Any, Mapping

__all__ = [
    "SEAL_FILENAME", "canonical", "changes", "digest", "open_sealed", "row_seal",
    "seal_path", "write_sealed",
]

SEAL_FILENAME = "passbook-policy.sealed.json"
SPEC = 1
# How many changed things a summary names before it counts the rest.
_LISTED = 40


def seal_path(root: Path) -> Path:
    return Path(root) / SEAL_FILENAME


def canonical(policy: Mapping[str, Any]) -> str:
    """One spelling of a policy, so two that say the same thing compare equal."""
    return json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(policy: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(policy).encode("utf-8")).hexdigest()


def _mac(key: bytes, purpose: str, text: str) -> str:
    return hmac.new(key, f"passbook/rules/{purpose}\n{text}".encode("utf-8"), hashlib.sha256).hexdigest()


def write_sealed(root: Path, policy: Mapping[str, Any], key: bytes) -> Path:
    """Keep `policy` as the rules in force, under the broker's key. Atomic, owner-only."""
    path = seal_path(root)
    text = json.dumps({"v": SPEC, "at": int(time.time()), "policy": policy,
                       "mac": _mac(key, "policy", canonical(policy))},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = str(path) + f".tmp{os.getpid()}"
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(text)
    os.replace(temporary, path)
    return path


def open_sealed(root: Path, key: bytes) -> dict[str, Any] | None:
    """The sealed rules, or None when there are none this key vouches for.

    Missing, unreadable, and written under another key are one answer on
    purpose: the caller's question is "is there a copy I can trust", and a copy
    that fails its MAC is not one.
    """
    try:
        held = json.loads(seal_path(root).read_text(encoding="utf-8"))
        policy, mac = held["policy"], str(held["mac"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(policy, dict) or not hmac.compare_digest(mac, _mac(key, "policy", canonical(policy))):
        return None
    return policy


def row_seal(row: Mapping[str, Any], key: bytes) -> str:
    """The MAC a standing approval carries: over every field but the seal itself."""
    return _mac(key, "session", canonical({name: value for name, value in row.items() if name != "seal"}))


# ── what a waiting change would change ─────────────────────────────────────


def _flat(value: Any, path: str, out: dict[str, str]) -> None:
    if isinstance(value, Mapping) and value:
        for name in value:
            _flat(value[name], f"{path}.{name}" if path else str(name), out)
        return
    if isinstance(value, (list, tuple)):
        out[path] = ", ".join(str(item) for item in value) or "(none)"
        return
    out[path] = "(none)" if value in (None, "", {}) else str(value)


# Said the way the window says it. The card used to read `chat: once → off` and
# `default.mode: ask → always`, which is the file's spelling, not anybody's
# (Liam, 2026-11-30: "how will most end users know??").
_MODE_WORDS = {"always": "use it without asking", "ask": "ask me first", "window": "only at set times",
               "never": "never", "(none)": "the usual"}
_CHAT_WORDS = {"off": "never", "once": "in the chat", "short": "in the chat",
               "full": "in the chat", "(none)": "in the chat"}
_READS_WORDS = {"open": "apps may read values", "sealed": "only into commands PassBook runs",
                "(none)": "apps may read values"}
_GUARD_WORDS = {"commands": "commands it may go into", "destinations": "sites it may be sent to"}


def _said(where: str, old: str, new: str) -> str:
    part = where.split(".")

    def arrow(words: Mapping[str, str]) -> str:
        return f"{words.get(old, old)} → {words.get(new, new)}"

    if where == "default.mode":
        return f"Every app: {arrow(_MODE_WORDS)}"
    if where == "agents.mode":
        return f"Coding agents: {arrow(_MODE_WORDS)}"
    if where == "chat":
        return f"Answering in an agent's chat: {arrow(_CHAT_WORDS)}"
    if where == "reads":
        return f"Reading values: {arrow(_READS_WORDS)}"
    if len(part) == 4 and part[0] == "apps" and part[2:] == ["default", "mode"]:
        return f"{part[1]}: {arrow(_MODE_WORDS)}"
    if len(part) == 3 and part[0] == "guards":
        return f"{part[1]}, {_GUARD_WORDS.get(part[2], part[2])}: {arrow({'(none)': 'none'})}"
    return f"{where}: {arrow({'(none)': 'none'})}"


def changes(enforced: Mapping[str, Any], proposed: Mapping[str, Any]) -> list[str]:
    """Each thing a waiting change would alter, in words: `what: before → after`. Names and settings only.

    A policy holds no value of any key, so nothing here can either. Long ones
    are cut: this is read by a person deciding whether to type a password.
    """
    before: dict[str, str] = {}
    after: dict[str, str] = {}
    _flat(enforced, "", before)
    _flat(proposed, "", after)
    lines = []
    for where in sorted({*before, *after}):
        old, new = before.get(where, "(none)"), after.get(where, "(none)")
        if old == new:
            continue
        clip = lambda text: text if len(text) <= 60 else text[:57] + "…"  # noqa: E731
        lines.append(_said(where, clip(old), clip(new)))
    if len(lines) > _LISTED:
        lines = lines[:_LISTED] + [f"and {len(lines) - _LISTED} more"]
    return lines
