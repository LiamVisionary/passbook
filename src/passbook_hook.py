# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Asking for a key in Claude Code's own permission prompt.

Liam, 2026-11-30: "i dont want to always have to open passbook or press a
passbook notification." An agent's `passbook run` on a key set to ask used to
wait on the PassBook window. The chat that asked showed nothing at all, and the
MCP form never appeared either: Claude Code in the desktop app declines MCP
questions in under a second without drawing them (seen 2026-11-29, again
2026-11-30).

Claude Code runs PreToolUse hooks before every Bash command. This is one. When
the command is a `passbook run` whose keys would wait on their owner, it asks
the broker for a prompt ticket and answers Claude Code with "ask": Claude Code
then shows its own Allow/Deny prompt in the chat, with what is asking, which keys
and why. The command it shows carries the ticket in its environment
(`updatedInput`), so Allow runs exactly that command, and `run` spends the ticket
on its way to the broker (passbook_broker.carry_chat_ticket).

What an Allow here may grant is once, for that command (passbook_access,
"answering in the agent's own chat"). Anything longer is answered in PassBook.

What this does not do is make the agent unable to cheat. The hook, the chat and
the agent's commands run as the same person, so an agent that set out to could
ask the broker for a ticket itself. Liam chose this knowing that (2026-11-30);
every answer is recorded, and `passbook policy --chat off` stops it.

Whatever goes wrong, this prints nothing and Claude Code carries on as it would
without the hook: the run then asks in PassBook, as before.
"""

from __future__ import annotations

import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any, Mapping, TextIO

# Modes in which an "ask" would not reach a person. bypassPermissions is not
# documented to show a hook's "ask", and dontAsk turns every prompt into a "no".
# In those the run asks in PassBook instead.
_NO_PROMPT_MODES = {"bypassPermissions", "dontAsk"}

# `passbook run`'s flags that take a value (passbook_cli, the `run` parser).
_VALUE_FLAGS = {"--app", "--reason", "--why", "--only", "--keep", "--used-in",
                "--push-command", "--note", "--capture-host"}
_SHOWN_KEYS = 5


def _segments(command: str) -> list[list[str]]:
    """The shell line as simple commands: words between ; && || | & ( ) and redirects."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    out: list[list[str]] = [[]]
    for token in lexer:
        if token and all(ch in "();<>|&" for ch in token):
            out.append([])
        else:
            out[-1].append(token)
    return [words for words in out if words]


def find_run(command: str) -> dict[str, Any] | None:
    """The first `passbook run` in a shell line: its keys, app, reason and argv, or None."""
    try:
        segments = _segments(command)
    except ValueError:
        return None  # unbalanced quotes: not something to guess about
    for words in segments:
        for at, word in enumerate(words):
            name = Path(word).name
            if name == "passbook-run":
                rest = words[at + 1:]
            elif name == "passbook" and at + 1 < len(words) and words[at + 1] == "run":
                rest = words[at + 2:]
            else:
                continue
            found: dict[str, Any] = {"keys": [], "app": "", "reason": "", "argv": []}
            index = 0
            while index < len(rest):
                word = rest[index]
                if word == "--":
                    index += 1
                    break
                flag, _, inline = word.partition("=")
                if flag in _VALUE_FLAGS:
                    if inline or "=" in word:
                        value = inline
                    else:
                        index += 1
                        value = rest[index] if index < len(rest) else ""
                    if flag == "--only":
                        found["keys"].extend(k.strip() for k in value.split(",") if k.strip())
                    elif flag == "--app":
                        found["app"] = value.strip()
                    elif flag in ("--reason", "--why"):
                        found["reason"] = value.strip()
                    index += 1
                    continue
                if word.startswith("--"):
                    index += 1  # --capture, --push-stdin
                    continue
                break
            found["argv"] = rest[index:]
            found["keys"] = list(dict.fromkeys(found["keys"]))
            return found
    return None


def _exact(command: str) -> bool:
    """Whether the words `run` will be handed are the words read here (no expansion)."""
    return not any(ch in command for ch in "$`*?[~")


def _prompt_text(card: Mapping[str, Any], argv: list[str]) -> str:
    keys = [str(key) for key in card.get("keys") or []]
    shown = ", ".join(keys[:_SHOWN_KEYS]) + (f" +{len(keys) - _SHOWN_KEYS} more" if len(keys) > _SHOWN_KEYS else "")
    who = str(card.get("asker") or card.get("app") or "An agent")
    account = str(card.get("account") or "")
    lines = [f"🔑 PassBook: {who}{f' ({account})' if account else ''} wants {shown}"]
    reason = str(card.get("reason") or "").split(" [")[0].strip()
    if reason:
        lines.append(f"For: {reason}")
    elif argv:
        lines.append(f"For: running {Path(argv[0]).name}")
    workspace = str(card.get("workspace") or "")
    if workspace and workspace != "main":
        lines.append(f"Workspace: {workspace}")
    lines.append("Allow runs this command once with the key. It never sees the value. "
                 "Longer access is answered in PassBook.")
    return "\n".join(lines)


def decide(payload: Mapping[str, Any], *, broker=None) -> dict[str, Any] | None:
    """Claude Code's answer for this PreToolUse event, or None to say nothing."""
    if str(payload.get("hook_event_name") or "") != "PreToolUse" or payload.get("tool_name") != "Bash":
        return None
    if str(payload.get("permission_mode") or "") in _NO_PROMPT_MODES:
        return None
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), Mapping) else {}
    command = str(tool_input.get("command") or "")
    if "passbook" not in command or "PASSBOOK_CHAT_TICKET" in command:
        return None
    run = find_run(command)
    if not run or not run["keys"] or not run["argv"]:
        return None  # no --only: the whole store, which the window is better at showing

    import passbook
    import passbook_access as access

    if broker is None:
        import passbook_broker as broker
    # The hook runs inside Claude Code, whether or not its environment says so. Said for
    # this question only: this process's own environment is left as it was.
    environ = {**os.environ}
    environ.setdefault("PASSBOOK_AGENT", "claude-code")
    agent = access.agent_runtime(environ) or "claude-code"
    cwd = str(payload.get("cwd") or "")
    try:
        project = passbook.project(cwd=Path(cwd)) if cwd else passbook.project()
    except Exception:  # noqa: BLE001
        project = ""
    app = run["app"] or os.environ.get("PASSBOOK_APP", "").strip() or "passbook-run"
    answer = broker.chat_offer(run["keys"], app=app, reason=run["reason"], project=project,
                               agent=agent, command=run["argv"] if _exact(command) else None,
                               environ=environ, transcript=str(payload.get("transcript_path") or ""),
                               tool_use_id=str(payload.get("tool_use_id") or ""))
    card = (answer or {}).get("card")
    if not isinstance(card, Mapping) or not card.get("ticket"):
        return None
    updated = dict(tool_input)
    updated["command"] = f"export PASSBOOK_CHAT_TICKET={card['ticket']}\n{command}"
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "ask",
        "permissionDecisionReason": _prompt_text(card, run["argv"]),
        "updatedInput": updated,
    }}


def main(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    """`passbook hook claude-code`. Always exits 0; prints JSON only when it asks."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    try:
        payload = json.loads(stdin.read() or "{}")
        said = decide(payload) if isinstance(payload, dict) else None
    except Exception:  # noqa: BLE001 - a hook that fails must not stop the agent's command
        said = None
    if said:
        stdout.write(json.dumps(said) + "\n")
        stdout.flush()
    return 0
