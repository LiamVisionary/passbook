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
then shows its own Allow/Deny prompt in the chat, headed with the keys and why.
The broker holds the ticket for that chat and that command, and when Allow runs
it, `run` says which chat it is in (passbook_broker.carry_chat_ticket).

What an Allow here may grant is once, for that command (passbook_access,
"answering in the agent's own chat"). Anything longer is answered in PassBook.

What this does not do is make the agent unable to cheat. The hook, the chat and
the agent's commands run as the same person, so an agent that set out to could
ask the broker for a ticket itself. Liam chose this knowing that (2026-11-30);
every answer is recorded, and `passbook policy --chat off` stops it.

A key with a note from its owner (what it is for, when not to use it) is
stopped once a chat before anything else, with the note in front of the agent,
and the owner's question carries the note too (`_note_gate`, 2026-12-03).

Whatever goes wrong, this prints nothing and Claude Code carries on as it would
without the hook: the run then asks in PassBook, as before.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
import time
from pathlib import Path
from typing import Any, Mapping, TextIO

# Modes in which an "ask" would not reach a person. bypassPermissions is not
# documented to show a hook's "ask", and dontAsk turns every prompt into a "no".
# dontAsk is left alone: the run asks in PassBook. bypassPermissions still has a
# person in the chat, and the agent can put Claude Code's question card in front
# of them, so there the question card is used and only the prompt is skipped.
# Until 1.10.50 bypassPermissions skipped the chat altogether, and every request
# from those chats went to the window and mostly ran out of time (Liam,
# 2026-12-01: "I'm not seeing it in the chat").
_NO_PROMPT_MODES = {"bypassPermissions", "dontAsk"}
_SILENT_MODES = {"dontAsk"}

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


# What Claude Code shows, from the top. Claude Code joins the lines of a reason
# into one paragraph and fades it out after two, so the key goes in the line it
# draws largest (the command's description, which the agent wrote) and the
# reason is one short sentence. The first card said everything and showed the
# ticket: "very ugly" (Liam, 2026-11-30).
MARK = "🔑"


def _keys_shown(keys: list[str]) -> str:
    return ", ".join(keys[:_SHOWN_KEYS]) + (f" +{len(keys) - _SHOWN_KEYS}" if len(keys) > _SHOWN_KEYS else "")


def prompt_title(card: Mapping[str, Any], said: str, argv: list[str]) -> str:
    """The line at the top of Claude Code's card: the key, once, and what for."""
    keys = [str(key) for key in card.get("keys") or []]
    reason = str(card.get("reason") or "").split(" [")[0].strip() or said.strip() \
        or (f"run {Path(argv[0]).name}" if argv else "")
    title = f"{MARK} {_keys_shown(keys)} · once"
    return f"{title} · {reason}" if reason else title


def _prompt_text(card: Mapping[str, Any], notes: Mapping[str, str] | None = None) -> str:
    workspace = str(card.get("workspace") or "")
    where = f" (workspace {workspace})" if workspace and workspace != "main" else ""
    if notes:
        # The owner's own note leads: it is what this Allow should be weighed against.
        return f"PassBook{where} · your note on {notes_said(notes)}"
    return f"PassBook{where}: the agent never sees the key."


# PassBook's own MCP tools that use a key. Claude Code's desktop app declines PassBook's MCP form unseen, so a
# call to one of these is asked about with the same question card as `passbook run` (Liam, 2026-12-02: "No card
# appeared. I got a Passbook macOS notification."). The server is whatever the owner named it ("passbook").
_MCP_TOOL = re.compile(r"^mcp__([A-Za-z0-9_-]*passbook[A-Za-z0-9_-]*)__(run_with_credentials|proxy_request)$")
# The name Claude Code gives itself over MCP, which is the app a call from its PassBook server goes by.
MCP_CLIENT = "claude-code"
_MCP_AGAIN = "call the same tool again with exactly the same arguments"


def mcp_call(tool_name: str, tool_input: Mapping[str, Any]) -> dict[str, Any] | None:
    """Keys, reason and what a PassBook MCP call does, read as the server and the broker read them."""
    found = _MCP_TOOL.match(str(tool_name or ""))
    if not found:
        return None
    reason = str(tool_input.get("reason") or "")[:200]
    if found.group(2) == "run_with_credentials":
        argv = [str(part) for part in (tool_input.get("command") or []) if str(part) != ""] \
            if isinstance(tool_input.get("command"), list) else []
        keys = sorted({str(key).strip() for key in (tool_input.get("keys") or []) if str(key).strip()}) \
            if isinstance(tool_input.get("keys"), list) else []
        if not argv or not keys:
            return None
        import passbook_broker
        return {"keys": keys, "reason": reason, "sha": passbook_broker.command_sha(argv)}
    import passbook_broker
    import passbook_grant
    url = str(tool_input.get("url") or "")
    body = tool_input.get("body")
    body_text = "" if body is None else (body if isinstance(body, str) else json.dumps(body))
    headers = tool_input.get("headers") if isinstance(tool_input.get("headers"), Mapping) else {}
    keys = passbook_grant.placeholders(url, body_text, *[str(v) for v in headers.values()])
    if not keys:
        return None
    return {"keys": keys, "reason": reason,
            "sha": passbook_broker.proxy_sha(str(tool_input.get("method") or "GET"), url)}


# The owner's note on a key: what it is for, or when not to use it (passbook_accounts.notes_for). On 2026-12-03 an
# agent asked for OPENAI_API_KEY to try a model builder, and the question card said nothing of the key's note ("Never
# use where Liam's ChatGPT subscription can do it ... API bills per call"); Liam approved "1 week" twice before he
# saw what it was for. Liam: "you should always read a note before accessing the key if there is a note included in
# it." So a noted key is stopped the first time a chat asks for it, with the note in front of the agent and the
# choice to stop there, and the owner's question carries the note too. Running the same command again is the
# agent's acknowledgement; a changed note is shown again.
NOTES_READ = "hook-notes-read.json"
_NOTES_KEPT = 14 * 24 * 3600  # long enough for any chat; the file stays small


def key_notes(keys: list[str], project: str | None = None) -> dict[str, str]:
    """The owner's notes on these keys, in their order. Never fails."""
    try:
        import passbook_accounts

        found = passbook_accounts.notes_for(keys, project=project)
    except Exception:  # noqa: BLE001
        return {}
    return {key: found[key] for key in keys if found.get(key)}


def _note_mark(chat: str, key: str, note: str) -> str:
    import hashlib

    return hashlib.sha256(f"{chat}\n{key}\n{note}".encode("utf-8")).hexdigest()[:32]


def _notes_file(root: Path | None = None) -> Path:
    if root is None:
        import passbook

        root = passbook.root()
    return Path(root) / NOTES_READ


def unread_notes(notes: Mapping[str, str], chat: str, *, root: Path | None = None) -> dict[str, str]:
    """The notes this chat has not been shown yet (or has, before they changed)."""
    try:
        seen = json.loads(_notes_file(root).read_text(encoding="utf-8")).get("read") or {}
    except (OSError, ValueError, AttributeError):
        seen = {}
    return {key: note for key, note in notes.items() if _note_mark(chat, key, note) not in seen}


def mark_notes_read(notes: Mapping[str, str], chat: str, *, root: Path | None = None,
                    now: float | None = None) -> None:
    """Remember that this chat was shown these notes. Kept by a hash: no key name, chat or note is written."""
    now = time.time() if now is None else now
    target = _notes_file(root)
    try:
        seen = json.loads(target.read_text(encoding="utf-8")).get("read") or {}
        seen = {mark: at for mark, at in seen.items() if isinstance(at, (int, float)) and now - at < _NOTES_KEPT}
    except (OSError, ValueError, AttributeError):
        seen = {}
    for key, note in notes.items():
        seen[_note_mark(chat, key, note)] = now
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_suffix(f".{os.getpid()}.tmp")
        descriptor = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump({"read": seen}, handle)
        os.replace(temporary, target)
    except OSError:
        pass  # not remembered: the note is shown again next time, which is the safe way to be wrong


def notes_said(notes: Mapping[str, str]) -> str:
    """The notes as one line: 'OPENAI_API_KEY: "Never use ..."'."""
    return "; ".join(f"{key}: \"{note.strip()}\"" for key, note in notes.items())


def note_first(notes: Mapping[str, str], again: str = "run exactly the same command again, unchanged") -> str:
    """What the agent is told the first time it asks for a noted key in this chat. Nothing has run."""
    which = "this key" if len(notes) == 1 else "these keys"
    return (f"PassBook: nothing was run. The owner left a note on {which}, which you must read before using "
            f"it: {notes_said(notes)}. If what you are doing goes against the note, do not use the key and do "
            "not ask for it: stop and tell the owner, and do the job the way the note says. Only if it does "
            f"not, {again}; that says you have read the note.")


def _note_gate(keys: list[str], payload: Mapping[str, Any], again: str) -> tuple[dict[str, str], dict | None]:
    """The notes on these keys, and Claude Code's answer when this chat has not been shown them yet."""
    cwd = str(payload.get("cwd") or "")
    try:
        import passbook

        project = passbook.project(cwd=Path(cwd)) if cwd else passbook.project()
    except Exception:  # noqa: BLE001
        project = None
    notes = key_notes(keys, project)
    chat = str(payload.get("session_id") or payload.get("transcript_path") or "")
    if not notes or not chat:
        return notes, None  # with no chat to remember it by, the note still rides on the question below
    unread = unread_notes(notes, chat)
    if not unread:
        return notes, None
    mark_notes_read(unread, chat)
    return notes, _decision("deny", note_first(unread, again))


def answers_in(tool_input: Mapping[str, Any], response: Any) -> dict[str, str]:
    """PassBook's questions in an AskUserQuestion call and what was picked for each, {question: label}.

    Claude Code's docs give no shape for this tool's response, so both seen forms are read: an `answers` map,
    and the text the agent is given ("question"="label"). A question with no answer found maps to "".
    """
    asked = [str(q.get("question") or "") for q in (tool_input.get("questions") or [])
             if isinstance(q, Mapping) and str(q.get("header") or "").strip() == "PassBook"]
    found: dict[str, str] = {}
    held = response.get("answers") if isinstance(response, Mapping) else None
    if isinstance(held, Mapping):
        found.update({str(k): str(v) for k, v in held.items()})
    text = response if isinstance(response, str) else json.dumps(response) if response is not None else ""
    for question in asked:
        if question not in found:
            match = re.search(re.escape(f'"{question}"="') + r'([^"]{1,80})"', text)
            if match:
                found[question] = match.group(1)
    return {question: found.get(question, "") for question in asked}


def answered(payload: Mapping[str, Any], *, broker=None) -> None:
    """PostToolUse on AskUserQuestion: tell PassBook at once, so a week raises Touch ID without waiting for the
    agent's next turn (passbook_broker._chat_answered). Says nothing to Claude Code."""
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), Mapping) else {}
    picked = answers_in(tool_input, payload.get("tool_response"))
    if not picked:
        return
    if broker is None:
        import passbook_broker as broker
    session = str(payload.get("session_id") or "")
    for question, said in picked.items():
        broker.chat_answered(session, question, said)


def decide(payload: Mapping[str, Any], *, broker=None) -> dict[str, Any] | None:
    """Claude Code's answer for this PreToolUse event, or None to say nothing."""
    if str(payload.get("hook_event_name") or "") == "PostToolUse" and payload.get("tool_name") == "AskUserQuestion":
        answered(payload, broker=broker)
        return None
    if str(payload.get("hook_event_name") or "") != "PreToolUse":
        return None
    mode = str(payload.get("permission_mode") or "")
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), Mapping) else {}
    if payload.get("tool_name") != "Bash":
        try:
            called = mcp_call(str(payload.get("tool_name") or ""), tool_input)
        except Exception:  # noqa: BLE001 - a hook that fails says nothing
            called = None
        if not called:
            return None
        # The note comes first, in every mode and whether or not the key would wait on its owner: a key
        # allowed for a week is the one whose note nobody reads again.
        notes, stop = _note_gate(called["keys"], payload, again=_MCP_AGAIN)
        if stop:
            return stop
        return None if mode in _SILENT_MODES else _decide_mcp(payload, {**called, "notes": notes}, broker=broker)
    command = str(tool_input.get("command") or "")
    if "passbook" not in command:
        return None
    run = find_run(command)
    if not run or not run["keys"] or not run["argv"]:
        return None  # no --only: the whole store, which the window is better at showing
    notes, stop = _note_gate(run["keys"], payload, again="run exactly the same command again, unchanged")
    if stop:
        return stop
    if mode in _SILENT_MODES:
        return None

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
                               tool_use_id=str(payload.get("tool_use_id") or ""),
                               session=str(payload.get("session_id") or ""), question=True,
                               prompt=mode not in _NO_PROMPT_MODES)
    step = str((answer or {}).get("step") or "")
    said = str((answer or {}).get("said") or "")
    if step == "allow":
        return _decision("allow", f"PassBook: answered in this chat ({said}).")
    if step == "deny":
        return _decision("deny", f"PassBook: its owner answered \"{said}\". Nothing was run. "
                                 "Do not run it again unless they ask you to.")
    if step == "window":
        return _decision("allow", f"PassBook: {said} is confirmed in PassBook with Touch ID, which it asks for "
                                  "now. The command waits for that answer.")
    card = (answer or {}).get("card")
    if not isinstance(card, Mapping) or not card.get("ticket"):
        return None
    if step != "question" and mode in _NO_PROMPT_MODES:
        return None  # Claude Code's own prompt would not be shown: PassBook's window asks
    if step == "question":
        return _decision("deny", question_instructions(card, run["reason"] or str(tool_input.get("description") or ""),
                                                       notes=notes))
    # The command runs exactly as the agent wrote it: the broker holds the ticket for
    # this chat and this command, and `run` says which chat it is in. Only the title
    # changes, and that is also how HivemindOS knows a key request when it sees one.
    updated = dict(tool_input)
    updated["description"] = prompt_title(card, str(tool_input.get("description") or ""), run["argv"])
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "ask",
        "permissionDecisionReason": _prompt_text(card, notes),
        "updatedInput": updated,
    }}


def _decide_mcp(payload: Mapping[str, Any], called: Mapping[str, Any], *, broker=None) -> dict[str, Any] | None:
    """The question card for a PassBook MCP call. Claude Code's plain prompt is never used for these: the MCP
    server cannot name the chat it runs in, so its answer is found by the processes above it instead."""
    import passbook
    import passbook_access as access
    import passbook_lineage

    # The answer is found by the processes above this hook. Where they cannot be read (Windows), an answer here
    # could never be spent, so the call is left to ask in PassBook as before.
    if not passbook_lineage.table():
        return None
    if broker is None:
        import passbook_broker as broker
    environ = {**os.environ}
    environ.setdefault("PASSBOOK_AGENT", "claude-code")
    agent = access.agent_runtime(environ) or "claude-code"
    cwd = str(payload.get("cwd") or "")
    try:
        project = passbook.project(cwd=Path(cwd)) if cwd else passbook.project()
    except Exception:  # noqa: BLE001
        project = ""
    answer = broker.chat_offer(called["keys"], app=MCP_CLIENT, reason=called["reason"], project=project,
                               agent=agent, environ=environ, transcript=str(payload.get("transcript_path") or ""),
                               tool_use_id=str(payload.get("tool_use_id") or ""),
                               session=str(payload.get("session_id") or ""), question=True, prompt=False,
                               mcp=True, command_hash=called["sha"])
    step = str((answer or {}).get("step") or "")
    said = str((answer or {}).get("said") or "")
    if step == "allow":
        return _decision("allow", f"PassBook: answered in this chat ({said}).")
    if step == "deny":
        return _decision("deny", f"PassBook: its owner answered \"{said}\". Nothing was run. "
                                 "Do not call it again unless they ask you to.")
    if step == "window":
        return _decision("allow", f"PassBook: {said} is confirmed in PassBook with Touch ID, which it asks for "
                                  "now. The call waits for that answer.")
    card = (answer or {}).get("card")
    if step == "question" and isinstance(card, Mapping) and card.get("ticket"):
        return _decision("deny", question_instructions(card, called["reason"], again=_MCP_AGAIN,
                                                       notes=called.get("notes")))
    return None


def _decision(what: str, why: str) -> dict[str, Any]:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": what,
                                   "permissionDecisionReason": why}}


# Durations (Liam, 2026-11-30: "we need the duration buttons too man"). Claude
# Code's permission card has two buttons; its question card takes four. So the
# first time, the agent is told to ask with that card, exactly as below, and to
# run the same command again; the broker reads the answer from the transcript.
OPTION_WORDS = {"Allow once": "This command, one time",
                "1 hour": "This agent may use it for an hour",
                "1 week": "Touch ID comes up to confirm",
                "Don't allow": "Nothing runs"}


def question_instructions(card: Mapping[str, Any], reason: str,
                          again: str = "run exactly the same command again, unchanged",
                          notes: Mapping[str, str] | None = None) -> str:
    keys = [str(key) for key in card.get("keys") or []]
    who = str(card.get("asker") or "This agent")
    question = f"{MARK} Let {who} use {', '.join(keys)}?" + (f" For: {reason.strip()}" if reason.strip() else "")
    # The owner answers with their own note in front of them (2026-12-03: "1 week", twice, on a key whose note
    # said not to use it for this). Only the notes on keys this question is about.
    shown = {key: note for key, note in (notes or {}).items() if key in keys}
    if shown:
        question += f" · Your note on {notes_said(shown)}"
    options = [{"label": label, "description": OPTION_WORDS.get(label, "")}
               for label in (card.get("question") or {}).get("options") or OPTION_WORDS]
    asked = {"questions": [{"question": question, "header": str((card.get("question") or {}).get("header")
                                                                or "PassBook"),
                            "multiSelect": False, "options": options}]}
    return ("PassBook: this needs its owner's answer before it runs. Ask them now with the AskUserQuestion "
            "tool, using exactly this input: " + json.dumps(asked, ensure_ascii=False)
            + f" Then {again}, whatever they answer. "
              "Never answer it yourself and do not run anything else with these keys first.")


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
