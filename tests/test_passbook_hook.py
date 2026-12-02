# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""PassBook's Claude Code hook: a `passbook run` on a key set to ask becomes Claude
Code's own permission prompt, in the chat that asked.

The broker's half (what a prompt ticket may do) is held in
test_passbook_owner_answers.py. These hold the hook's half: which commands it
speaks up for, what the prompt says, and that it says nothing at all whenever it
cannot be sure, so Claude Code carries on as it would without it.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_hook as hook  # noqa: E402


@pytest.mark.parametrize("line, keys, argv", [
    ("passbook run --only A -- curl x", ["A"], ["curl", "x"]),
    ("passbook run --only A,B --reason 'deploy it' -- wrangler deploy", ["A", "B"], ["wrangler", "deploy"]),
    ("passbook run --only=A --only B npm test", ["A", "B"], ["npm", "test"]),
    ("cd site && /Users/me/.local/bin/passbook run --only A -- make && echo done", ["A"], ["make"]),
    ("passbook-run --only A -- curl x | jq .", ["A"], ["curl", "x"]),
    ("FOO=1 passbook run --capture --only A -- curl x > out.json", ["A"], ["curl", "x"]),
])
def test_it_reads_the_run_out_of_a_shell_line(line, keys, argv):
    found = hook.find_run(line)
    assert found and found["keys"] == keys and found["argv"] == argv


def test_it_reads_the_reason_and_app():
    found = hook.find_run('passbook run --app deployer --why "ship the site" --only A -- npx wrangler')
    assert found["app"] == "deployer" and found["reason"] == "ship the site"


@pytest.mark.parametrize("line", [
    "passbook list", "echo passbook run", "passbook run 'unbalanced", "grep -r 'passbook run' .",
])
def test_it_leaves_other_commands_alone(line):
    found = hook.find_run(line)
    assert found is None or not found["keys"]


class _Broker:
    def __init__(self, answer):
        self.answer = answer
        self.asked: list[dict] = []

    def chat_offer(self, keys, **said):
        self.asked.append({"keys": keys, **said})
        return self.answer


@pytest.fixture(autouse=True)
def _a_store_of_its_own(tmp_path, monkeypatch):
    """The hook reads the owner's notes on keys from the store's account record, and remembers which chat was
    shown them beside it. Never the developer's own."""
    monkeypatch.setenv("HIVE_HOME", str(tmp_path / "hive"))
    monkeypatch.delenv("PASSBOOK_PROJECT", raising=False)


@pytest.fixture(autouse=True)
def _nothing_leaks_into_this_process(monkeypatch):
    """Found by the full suite: the hook once set PASSBOOK_AGENT in its own process, and
    every test after it ran as an agent. Whatever it says about itself stays in its question."""
    monkeypatch.delenv("PASSBOOK_AGENT", raising=False)
    yield
    assert "PASSBOOK_AGENT" not in __import__("os").environ


_CARD = {"ok": True, "needed": True, "card": {
    "ticket": "T1cket_-", "keys": ["PEXELS_API_KEY"], "asker": "Claude Code", "account": "me@example.com",
    "reason": "fetch a photo [unsigned caller]", "workspace": "main", "choices": [{"for": ""}]}}


def _event(command: str, **extra) -> dict:
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "permission_mode": "auto",
            "cwd": str(Path.cwd()), "tool_input": {"command": command, "description": "Fetch", "timeout": 60000},
            "transcript_path": "/home/me/.claude/projects/x/s.jsonl", "tool_use_id": "toolu_01Abc",
            "session_id": "f8fe751f-5faa-48de-9d66-4b68886fadc9", **extra}


def test_a_key_that_would_wait_becomes_claude_codes_own_prompt():
    broker = _Broker(_CARD)
    line = "passbook run --reason 'fetch a photo' --only PEXELS_API_KEY -- curl https://api.pexels.com"

    said = hook.decide(_event(line), broker=broker)

    out = said["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse" and out["permissionDecision"] == "ask"
    shown = out["updatedInput"]
    assert shown["command"] == line, "the command is shown and run exactly as the agent wrote it"
    assert "T1cket" not in json.dumps(out), "the ticket is never on screen (1.10.44 showed it)"
    assert shown["description"] == "🔑 PEXELS_API_KEY · once · fetch a photo", "the key leads the card"
    assert shown["timeout"] == 60000
    reason = out["permissionDecisionReason"]
    assert "\n" not in reason and len(reason) <= 90, "Claude Code runs lines together and fades the third"
    assert reason == "PassBook: the agent never sees the key.", "the title already says once"
    asked = broker.asked[0]
    assert asked["keys"] == ["PEXELS_API_KEY"] and asked["agent"] == "claude-code"
    assert asked["app"] == "passbook-run" and asked["command"] == ["curl", "https://api.pexels.com"]
    assert asked["transcript"].endswith("s.jsonl") and asked["tool_use_id"] == "toolu_01Abc"
    assert asked["session"] == "f8fe751f-5faa-48de-9d66-4b68886fadc9", "the run is matched to this chat"


def test_with_no_reason_the_title_says_what_the_agent_said():
    said = hook.decide(_event("passbook run --only PEXELS_API_KEY -- curl x"),
                       broker=_Broker({**_CARD, "card": {**_CARD["card"], "reason": ""}}))
    assert said["hookSpecificOutput"]["updatedInput"]["description"] == "🔑 PEXELS_API_KEY · once · Fetch"


def test_a_command_with_expansions_is_not_bound_to_words_it_cannot_know():
    broker = _Broker(_CARD)
    hook.decide(_event('passbook run --only PEXELS_API_KEY -- curl "$URL"'), broker=broker)
    assert broker.asked[0]["command"] is None


def test_long_key_lists_fold():
    card = {**_CARD, "card": {**_CARD["card"], "keys": [f"K{n}" for n in range(8)]}}
    said = hook.decide(_event("passbook run --only K0,K1,K2,K3,K4,K5,K6,K7 -- make"), broker=_Broker(card))
    assert said["hookSpecificOutput"]["updatedInput"]["description"].startswith("🔑 K0, K1, K2, K3, K4 +3 · once")


@pytest.mark.parametrize("event", [
    _event("passbook run --only A -- make", permission_mode="bypassPermissions"),
    _event("passbook run --only A -- make", permission_mode="dontAsk"),
    {**_event("passbook run --only A -- make"), "tool_name": "Read"},
    {**_event("passbook run --only A -- make"), "hook_event_name": "PostToolUse"},
    _event("passbook run -- make"),
    _event("ls -la"),
])
def test_it_says_nothing_when_it_should_not_ask(event):
    broker = _Broker(_CARD)
    assert hook.decide(event, broker=broker) is None


@pytest.mark.parametrize("answer", [
    None,
    {"ok": True, "needed": False},
    {"ok": True, "needed": True, "card": None},
])
def test_it_says_nothing_when_passbook_would_not_ask_in_chat(answer):
    assert hook.decide(_event("passbook run --only A -- make"), broker=_Broker(answer)) is None


def test_in_bypass_mode_the_question_card_is_used_and_the_prompt_is_not():
    """Liam, 2026-12-01: "I'm not seeing it in the chat". A chat in bypassPermissions said nothing
    and every request went to the window. It still has a person in it, so the question card asks;
    only Claude Code's own prompt, which that mode does not show, is skipped."""
    card = {**_CARD, "step": "question", "card": {**_CARD["card"], "question": {
        "header": "PassBook", "options": ["Allow once", "1 hour", "1 week", "Don't allow"]}}}
    broker = _Broker(card)
    said = hook.decide(_event("passbook run --only PEXELS_API_KEY -- curl x", permission_mode="bypassPermissions"),
                       broker=broker)
    assert said["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "AskUserQuestion" in said["hookSpecificOutput"]["permissionDecisionReason"]
    assert broker.asked[0]["prompt"] is False, "the broker is told not to mint a prompt nobody can see"

    broker = _Broker(_CARD)  # the agent never asked: the plain prompt would be next
    assert hook.decide(_event("passbook run --only A -- make", permission_mode="bypassPermissions"),
                       broker=broker) is None, "so PassBook's window asks instead"
    assert hook.decide(_event("passbook run --only A -- make", permission_mode="auto"),
                       broker=_Broker(_CARD)) is not None, "other modes still get the prompt"


def test_it_never_fails_the_agents_command(monkeypatch):
    def broken(*_args, **_kwargs):
        raise RuntimeError("anything at all")

    monkeypatch.setattr(hook, "decide", broken)
    out = io.StringIO()
    assert hook.main(io.StringIO(json.dumps(_event("passbook run --only A -- make"))), out) == 0
    assert out.getvalue() == ""
    assert hook.main(io.StringIO("not json"), out) == 0 and out.getvalue() == ""


def test_the_first_time_the_agent_is_told_to_ask_with_the_question_card():
    card = {**_CARD, "step": "question", "card": {**_CARD["card"], "question": {
        "header": "PassBook", "options": ["Allow once", "1 hour", "1 week", "Don't allow"]}}}
    said = hook.decide(_event("passbook run --reason 'fetch a photo' --only PEXELS_API_KEY -- curl x"),
                       broker=_Broker(card))
    out = said["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny", "the command waits for the answer"
    reason = out["permissionDecisionReason"]
    asked = json.loads(reason[reason.index("{"):reason.rindex("}") + 1])
    question = asked["questions"][0]
    assert question["header"] == "PassBook" and "PEXELS_API_KEY" in question["question"]
    assert "fetch a photo" in question["question"]
    assert [option["label"] for option in question["options"]] == ["Allow once", "1 hour", "1 week", "Don't allow"]
    assert "same command again" in reason and "T1cket" not in reason


@pytest.mark.parametrize("step, said, decision", [
    ("allow", "1 hour", "allow"), ("deny", "Don't allow", "deny"), ("window", "1 week", "allow")])
def test_the_answer_decides_the_second_run(step, said, decision):
    out = hook.decide(_event("passbook run --only PEXELS_API_KEY -- curl x"),
                      broker=_Broker({"ok": True, "needed": True, "step": step, "said": said}))["hookSpecificOutput"]
    assert out["permissionDecision"] == decision and said in out["permissionDecisionReason"]


def test_the_hook_says_it_can_ask_with_the_question_card():
    broker = _Broker(_CARD)
    hook.decide(_event("passbook run --only PEXELS_API_KEY -- curl x"), broker=broker)
    assert broker.asked[0]["question"] is True


# ── PassBook's own MCP tools ───────────────────────────────────────────────

from _platform import needs_a_process_table  # noqa: E402


def test_an_mcp_call_is_left_alone_where_no_process_table_can_be_read(monkeypatch):
    """On Windows the chat's answer could never be spent, so the call asks in PassBook, as before."""
    import passbook_lineage
    from passbook_hook import decide

    monkeypatch.setattr(passbook_lineage, "table", lambda: {})

    class Broker:
        @staticmethod
        def chat_offer(keys, **kwargs):
            raise AssertionError("nothing is asked")

    assert decide({"hook_event_name": "PreToolUse", "tool_name": "mcp__passbook__run_with_credentials",
                   "tool_input": {"command": ["true"], "keys": ["K"]}}, broker=Broker) is None

def test_passbooks_mcp_tools_are_read_as_the_server_reads_them():
    import passbook_broker
    from passbook_hook import mcp_call

    run = mcp_call("mcp__passbook__run_with_credentials",
                   {"command": ["node", "", "deploy.js"], "keys": ["B", "A", " "], "reason": "ship"})
    assert run == {"keys": ["A", "B"], "reason": "ship", "sha": passbook_broker.command_sha(["node", "deploy.js"])}
    proxy = mcp_call("mcp__my-passbook__proxy_request",
                     {"url": "https://api.x.test/v1?k={{API_KEY}}", "method": "post",
                      "headers": {"Authorization": "Bearer {{TOKEN}}"}})
    assert proxy["keys"] == ["API_KEY", "TOKEN"]
    assert proxy["sha"] == passbook_broker.proxy_sha("POST", "https://api.x.test/v1?k={{API_KEY}}")
    for name in ("mcp__passbook__list_credentials", "mcp__other__run_with_credentials", "Bash", "run_with_credentials"):
        assert mcp_call(name, {"command": ["x"], "keys": ["A"]}) is None, name
    assert mcp_call("mcp__passbook__run_with_credentials", {"command": ["x"], "keys": []}) is None
    assert mcp_call("mcp__passbook__proxy_request", {"url": "https://no.keys.test"}) is None


@needs_a_process_table
def test_an_mcp_call_gets_the_question_card_and_is_told_to_call_again():
    from passbook_hook import decide

    asked = {}

    class Broker:
        @staticmethod
        def chat_offer(keys, **kwargs):
            asked.update(keys=keys, **kwargs)
            return {"ok": True, "needed": True, "step": "question",
                    "card": {"ticket": "t", "keys": keys, "asker": "Claude Code",
                             "question": {"header": "PassBook", "options": ["Allow once", "1 hour", "1 week", "Don't allow"]}}}

    said = decide({"hook_event_name": "PreToolUse", "tool_name": "mcp__passbook__run_with_credentials",
                   "permission_mode": "default", "session_id": "s", "tool_use_id": "toolu_1", "transcript_path": "/t",
                   "tool_input": {"command": ["true"], "keys": ["LM_STUDIO_MODEL"], "reason": "test"}}, broker=Broker)
    out = said["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    assert "AskUserQuestion" in out["permissionDecisionReason"]
    assert "call the same tool again with exactly the same arguments" in out["permissionDecisionReason"]
    assert asked["mcp"] is True and asked["prompt"] is False and asked["app"] == "claude-code"
    assert asked["question"] is True and asked["keys"] == ["LM_STUDIO_MODEL"]


@needs_a_process_table
@pytest.mark.parametrize("step, said, decision", [("allow", "Allow once", "allow"), ("window", "1 week", "allow"),
                                                  ("deny", "Don't allow", "deny")])
def test_the_mcp_call_after_the_answer_goes_on_or_stops(step, said, decision):
    from passbook_hook import decide

    class Broker:
        @staticmethod
        def chat_offer(keys, **kwargs):
            return {"ok": True, "needed": True, "step": step, "said": said}

    out = decide({"hook_event_name": "PreToolUse", "tool_name": "mcp__passbook__run_with_credentials",
                  "permission_mode": "default", "tool_input": {"command": ["true"], "keys": ["K"]}},
                 broker=Broker)["hookSpecificOutput"]
    assert out["permissionDecision"] == decision
    if step == "window":
        assert "Touch ID" in out["permissionDecisionReason"]


# ── the owner's note on a key ──────────────────────────────────────────────
#
# 2026-12-03: an agent asked for OPENAI_API_KEY (with MESHY and TRIPO keys) to try a model builder. The question
# card carried no note, and Liam approved "1 week" twice on a key whose note says not to use it where his
# ChatGPT subscription can do the job. "you should always read a note before accessing the key if there is a
# note included in it." The note now reaches the agent before anything runs, and the owner in the question.

NOTE = "Never use where Liam's ChatGPT subscription can do it (images: Codex image_gen); API bills per call."
_TRIAL = ("passbook run --reason 'Tripo builder trial' --only OPENAI_API_KEY,MESHY_AMI_API_KEY "
          "-- ./run-trial.sh")


def _note(key: str = "OPENAI_API_KEY", note: str = NOTE) -> None:
    import passbook_accounts

    passbook_accounts.set_fields(key, {"email": "owner@example.com", "note": note})


def _question_card(keys):
    return {"ok": True, "needed": True, "step": "question", "card": {
        "ticket": "T1cket_-", "keys": keys, "asker": "Claude Code",
        "question": {"header": "PassBook", "options": ["Allow once", "1 hour", "1 week", "Don't allow"]}}}


def test_a_noted_key_shows_the_agent_its_note_before_anything_is_asked_or_run():
    _note()
    broker = _Broker(_question_card(["OPENAI_API_KEY", "MESHY_AMI_API_KEY"]))
    out = hook.decide(_event(_TRIAL), broker=broker)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny", "nothing runs before the note is read"
    reason = out["permissionDecisionReason"]
    assert NOTE in reason and "OPENAI_API_KEY" in reason
    assert "MESHY_AMI_API_KEY" not in reason, "only the keys that have a note are named"
    assert "stop and tell the owner" in reason and "same command again" in reason
    assert "AskUserQuestion" not in reason, "the agent decides on the note before it asks anyone"
    assert "owner@example.com" not in reason, "the note, never the email beside it"
    assert broker.asked == [], "the broker is not even asked until the note has been read"


def test_the_owners_question_carries_their_note():
    _note()
    hook.decide(_event(_TRIAL), broker=_Broker({}))  # the note, read once in this chat
    broker = _Broker(_question_card(["OPENAI_API_KEY", "MESHY_AMI_API_KEY"]))
    out = hook.decide(_event(_TRIAL), broker=broker)["hookSpecificOutput"]
    assert broker.asked, "read once, the run goes on to the owner"
    reason = out["permissionDecisionReason"]
    asked = json.loads(reason[reason.index("{"):reason.rindex("}") + 1])
    question = asked["questions"][0]["question"]
    assert question.startswith("🔑 Let Claude Code use OPENAI_API_KEY, MESHY_AMI_API_KEY? For: Tripo builder trial")
    assert f'Your note on OPENAI_API_KEY: "{NOTE}"' in question


def test_claude_codes_own_prompt_leads_with_the_note():
    _note("PEXELS_API_KEY", "Free tier only.")
    line = "passbook run --reason 'fetch a photo' --only PEXELS_API_KEY -- curl https://api.pexels.com"
    hook.decide(_event(line), broker=_Broker(_CARD))
    out = hook.decide(_event(line), broker=_Broker(_CARD))["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask"
    assert out["permissionDecisionReason"] == 'PassBook · your note on PEXELS_API_KEY: "Free tier only."'


@pytest.mark.parametrize("answer", [
    {"ok": True, "needed": False},          # allowed for a week: the key whose note nobody reads again
    {"ok": True, "needed": True, "step": "allow", "said": "1 hour"},
    None,                                   # no broker
])
def test_the_note_comes_first_even_when_nothing_would_ask(answer):
    _note()
    first = hook.decide(_event(_TRIAL), broker=_Broker(answer))
    assert first["hookSpecificOutput"]["permissionDecision"] == "deny" and NOTE in json.dumps(first)
    hook.decide(_event(_TRIAL), broker=_Broker(answer))  # read: the run goes on as it would have


@pytest.mark.parametrize("mode", ["dontAsk", "bypassPermissions"])
def test_the_note_reaches_the_agent_in_every_mode(mode):
    _note()
    out = hook.decide(_event(_TRIAL, permission_mode=mode), broker=_Broker(None))["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and NOTE in out["permissionDecisionReason"]


def test_a_note_is_shown_once_a_chat_and_again_when_it_changes():
    _note()
    chat_a = "f8fe751f-5faa-48de-9d66-4b68886fadc9"
    chat_b = "0c0ffee0-0000-4000-8000-000000000000"
    assert hook.decide(_event(_TRIAL, session_id=chat_a), broker=_Broker(None)) is not None
    assert hook.decide(_event(_TRIAL, session_id=chat_a), broker=_Broker(None)) is None, "read in this chat"
    assert hook.decide(_event(_TRIAL, session_id=chat_b), broker=_Broker(None)) is not None, "another chat reads it"
    _note(note="Do not use at all this week.")
    said = hook.decide(_event(_TRIAL, session_id=chat_a), broker=_Broker(None))
    assert said and "Do not use at all this week." in said["hookSpecificOutput"]["permissionDecisionReason"]


def test_the_record_of_notes_read_names_nothing():
    import passbook

    _note()
    hook.decide(_event(_TRIAL), broker=_Broker(None))
    written = (passbook.root() / hook.NOTES_READ).read_text(encoding="utf-8")
    for word in ("OPENAI_API_KEY", "ChatGPT", "f8fe751f", "owner@example.com"):
        assert word not in written


def test_a_key_without_a_note_is_not_stopped():
    _note("SOME_OTHER_KEY")
    broker = _Broker(_question_card(["MESHY_AMI_API_KEY"]))
    reason = hook.decide(_event("passbook run --only MESHY_AMI_API_KEY -- ./run.sh"),
                         broker=broker)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "AskUserQuestion" in reason and "note" not in reason.lower()


@needs_a_process_table
def test_an_mcp_call_on_a_noted_key_reads_the_note_first_and_the_owner_sees_it():
    _note()
    event = {"hook_event_name": "PreToolUse", "tool_name": "mcp__passbook__run_with_credentials",
             "permission_mode": "default", "session_id": "s-1", "tool_use_id": "toolu_1", "transcript_path": "/t",
             "tool_input": {"command": ["./run-trial.sh"], "keys": ["OPENAI_API_KEY"], "reason": "trial"}}
    broker = _Broker(_question_card(["OPENAI_API_KEY"]))
    first = hook.decide(event, broker=broker)["hookSpecificOutput"]
    assert first["permissionDecision"] == "deny" and NOTE in first["permissionDecisionReason"]
    assert "call the same tool again" in first["permissionDecisionReason"] and broker.asked == []
    second = hook.decide(event, broker=broker)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "AskUserQuestion" in second and "Your note on OPENAI_API_KEY" in second


def test_passbook_run_says_the_note_before_it_starts(capsys):
    import passbook_cli

    _note()
    passbook_cli._say_key_notes(["MESHY_AMI_API_KEY", "OPENAI_API_KEY"])
    err = capsys.readouterr().err
    assert err == f"passbook: the owner's note on OPENAI_API_KEY: {NOTE}\n"
    passbook_cli._say_key_notes([])
    assert capsys.readouterr().err == "", "a whole-store run does not print every note in the store"


# ── as PassBook's question is answered ─────────────────────────────────────

_ASKED = {"questions": [{"question": "🔑 Let Claude Code use K? For: x", "header": "PassBook", "options": []},
                        {"question": "Which colour?", "header": "Other", "options": []}]}


@pytest.mark.parametrize("response", [
    {"questions": [], "answers": {"🔑 Let Claude Code use K? For: x": "1 week", "Which colour?": "Blue"}},
    'User has answered your questions: "🔑 Let Claude Code use K? For: x"="1 week", "Which colour?"="Blue".',
])
def test_the_answer_to_passbooks_question_is_read_in_either_shape(response):
    from passbook_hook import answers_in

    assert answers_in(_ASKED, response) == {"🔑 Let Claude Code use K? For: x": "1 week"}, "only PassBook's question"
    assert answers_in(_ASKED, None) == {"🔑 Let Claude Code use K? For: x": ""}, "not found: the broker reads the chat"


def test_passbook_is_told_as_the_question_is_answered_and_claude_code_is_told_nothing():
    from passbook_hook import decide

    told = []

    class Broker:
        @staticmethod
        def chat_answered(session, question, said):
            told.append((session, question, said))

    out = decide({"hook_event_name": "PostToolUse", "tool_name": "AskUserQuestion", "session_id": "s1",
                  "tool_input": _ASKED, "tool_response": {"answers": {"🔑 Let Claude Code use K? For: x": "1 week"}}},
                 broker=Broker)
    assert out is None and told == [("s1", "🔑 Let Claude Code use K? For: x", "1 week")]
    assert decide({"hook_event_name": "PostToolUse", "tool_name": "AskUserQuestion", "tool_input": {
        "questions": [{"question": "Which colour?", "header": "Other"}]}, "tool_response": {}}, broker=Broker) is None
    assert len(told) == 1, "a question that is not PassBook's is none of its business"
