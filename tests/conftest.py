# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Keep the suite off the machine it is running on.

`passbook install` writes OUTSIDE its own prefix now: it briefs the coding
agents it finds under HOME and registers an MCP server in their config files.
So overriding `HIVE_HOME` stopped being enough isolation, and two tests that
looked fine wrote into the developer's own ~/.claude/CLAUDE.md and
~/.claude.json — one of them through `install.sh`, where the missing variable
was three layers down.

Both were fixed where they were, and both were found by noticing a changed file
rather than by anything failing. This makes the next one fail instead. It is
deliberately a check rather than a sandbox: forcing HOME for every test would
hide the bug, and the bug is a test that forgot to.
"""

from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# Nothing in the suite may reach a real tailnet. Set on the process so every
# subprocess a test starts inherits it. `add` and `rotate` send what they write
# to the tailnet's collectors, and on 2026-09-25 a full run seeded a developer's
# three real stores with API_KEY, DEPLOY_TOKEN, KEEP_ME and the rest.
os.environ["PASSBOOK_FLEET"] = "off"
# Nor a real provider: `rotate` and `balances` ask a key's provider who owns it (passbook_accounts.py), and
# the suite rotates keys named like real ones (CLOUDFLARE_INFRA_ADMIN_API_KEY) with made-up values.
os.environ["PASSBOOK_OWNER_LOOKUP"] = "off"
# Nor sweep the developer's home folder for copies of the made-up values it replaces (passbook_stale.py);
# the tests that sweep turn it back on with roots of their own.
os.environ["PASSBOOK_STALE"] = "off"
# Nor refuse an answer because it came from the session that asked (passbook_lineage.py). Nearly every
# test here asks and answers from one process, which is exactly what that check refuses. The tests that
# are about the check turn it back on before they start their broker.
os.environ["PASSBOOK_OWNER_CHECK"] = "off"
# Nor hold a change to the policy until its owner proves who they are (passbook_rules.py). Nearly every test
# writes the policy file and expects the next request to obey it, which is exactly what that check stops.
# tests/test_passbook_rules.py turns it back on before it starts its broker.
os.environ["PASSBOOK_RULES_CHECK"] = "off"
# Nor take a caller for the agent whose signed program it runs under (passbook_broker `_with_true_agent`): a
# suite started by Claude Code runs under it, and every request in every test would become Claude Code's.
# tests/test_passbook_signed_answers.py covers that rule with the signatures stood in for.
os.environ["PASSBOOK_SIGNED_AGENTS"] = "off"
# Nor bring PassBook up on the screen of whoever is working at this Mac. A request held by a test's broker opened
# their real PassBook window, once per test: on 2026-12-25 Liam, with the suite running behind him, "keeps focusing
# the damn passbook menu i cant work". A test about launching or notifying takes these off and stands in for the call.
os.environ["PASSBOOK_NO_LAUNCH"] = "1"
os.environ["PASSBOOK_NO_NOTIFY"] = "1"
# And if one forgets to stand in for it, on a Mac `open` and `osascript` are stand-ins that do nothing (they say so
# in PASSBOOK_TEST_SCREEN_LOG), for this process and every one it starts.
if sys.platform == "darwin" and "PASSBOOK_TEST_SCREEN_LOG" not in os.environ:
    _quiet = Path(tempfile.mkdtemp(prefix="passbook-quiet-"))
    os.environ["PASSBOOK_TEST_SCREEN_LOG"] = str(_quiet / "calls.log")
    for _name in ("open", "osascript"):
        (_quiet / _name).write_text(f'#!/bin/sh\necho "{_name} $*" >> "{_quiet / "calls.log"}"\n')
        (_quiet / _name).chmod(0o755)
    os.environ["PATH"] = f"{_quiet}{os.pathsep}{os.environ.get('PATH', '')}"
    atexit.register(shutil.rmtree, _quiet, ignore_errors=True)
# Nor behave differently because the suite itself is being run by a coding agent: a caller says when it
# is one (passbook_access.agent_runtime), and a run started by Claude Code would say so in every test.
for _sign in ("PASSBOOK_AGENT", "CLAUDECODE", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED",
              "CURSOR_TRACE_ID", "GEMINI_CLI"):
    os.environ.pop(_sign, None)



def pytest_configure(config):
    """Compile `src/` once, before any test starts a process that imports it.

    Several hundred tests run the CLI or start a broker in a fresh interpreter, and
    each of those imports passbook_cli.py (eleven thousand lines) and its modules.
    Where PYTHONDONTWRITEBYTECODE is set — on some developers' machines, and always
    in the environment the broker gives itself (passbook_service._SET) — nothing
    caches that compile, so every one of them spent about 0.2 s of CPU compiling the
    same source again: minutes of a full run. The variable only stops Python
    writing bytecode, not reading it, so writing it once here is enough. Python
    still checks each file against its source, so an edit is never run stale.

    Once per run, by the process that starts the run, not again in every worker.
    """
    if hasattr(config, "workerinput"):
        return
    import compileall

    compileall.compile_dir(str(Path(__file__).resolve().parents[1] / "src"), quiet=2, workers=1)


BEGIN = "<!-- BEGIN PASSBOOK -->"
END = "<!-- END PASSBOOK -->"


# The files a PassBook install touches outside its prefix.
def _watched() -> list[tuple[Path, str]]:
    home = Path(os.environ.get("HOME") or os.environ.get("USERPROFILE") or "~").expanduser()
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    try:
        import passbook_brief
    except ImportError:  # the module is optional to the rest of the suite
        return []
    seen = []
    for runtime in passbook_brief.RUNTIMES:
        seen.append((home / runtime.context, "context"))
        if runtime.mcp:
            seen.append((home / runtime.mcp, runtime.mcp_format or "json"))
    return seen


def _fingerprint(paths_and_kinds: list[tuple[Path, str]]) -> dict[str, str]:
    """PassBook's own footprint in each file — not the file's bytes.

    These files belong to running applications that write to them constantly:
    `~/.claude.json` holds session state and Claude Code updates it while the
    suite runs. Hashing the whole file therefore fails random tests for changes
    nothing here made, which is worse than no guard at all — a check that cries
    wolf gets deleted, and then the real leak ships.

    So this reads only the part PassBook would have written: the delimited block
    in a context file, and the `passbook` server in an MCP config.
    """
    import json as _json

    found = {}
    for path, kind in paths_and_kinds:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            found[str(path)] = "absent"
            continue
        if kind == "context":
            start, end = text.find(BEGIN), text.find(END)
            found[str(path)] = text[start:end] if start != -1 and end > start else "absent"
        elif kind == "toml":
            found[str(path)] = _toml_block(text)
        else:
            try:
                data = _json.loads(text) if text.strip() else {}
                entry = (data.get("mcpServers") or {}).get("passbook")
            except (ValueError, AttributeError):
                entry = None
            found[str(path)] = _json.dumps(entry, sort_keys=True) if entry else "absent"
    return found


def _toml_block(text: str) -> str:
    """PassBook's server in a TOML config (Codex's), and nothing after it.

    This read the 200 characters from `[mcp_servers.passbook]` on, which ran past
    the four-line block into whatever came next in the file. Codex rewrites its
    own config while it runs, so an edit Codex made below the block failed
    whichever test was running (test_attach_list_and_detach_round_trip, 2026-12-11,
    in a full run). Now it is what `passbook install` writes, between its markers
    (passbook_brief._TOML_BEGIN/_TOML_END), or a bare table up to the next one.
    """
    import passbook_brief  # importable: _watched put src/ on the path, or there is nothing to watch

    start, end = text.find(passbook_brief._TOML_BEGIN), text.find(passbook_brief._TOML_END)
    if start != -1 and end > start:
        return text[start:end + len(passbook_brief._TOML_END)]
    at = text.find("[mcp_servers.passbook]")
    if at == -1:
        return "absent"
    following = text.find("\n[", at + 1)
    return text[at:following if following != -1 else len(text)]


@pytest.fixture(autouse=True)
def _no_briefing_from_the_suite(monkeypatch):
    """Every PassBook command now briefs on first run, so every test that runs
    one would write into the developer's own agent files.

    Off by default for the suite, and the briefing tests turn it back on for
    themselves inside a temporary home. Same shape as the check below: the
    default is safe, and asking for the real behaviour is explicit.
    """
    monkeypatch.setenv("PASSBOOK_NO_BRIEF", "1")


@pytest.fixture
def briefing_enabled(monkeypatch):
    """For tests that are ABOUT first-run briefing. Use only with a temp HOME."""
    monkeypatch.delenv("PASSBOOK_NO_BRIEF", raising=False)


@pytest.fixture(autouse=True)
def _the_real_machine_is_not_the_fixture():
    """Fail the test that wrote to a real agent's config, naming the file.

    Reported per test rather than once at the end, because "something in the
    suite touched your ~/.claude.json" costs an afternoon and "this test did"
    costs a minute.
    """
    watched = _watched()
    before = _fingerprint(watched)
    yield
    after = _fingerprint(watched)
    changed = [name for name, digest in after.items() if before.get(name) != digest]
    if changed:
        raise AssertionError(
            "this test wrote to a real agent config outside the test home:\n  "
            + "\n  ".join(changed)
            + "\n\n`passbook install` briefs the agents it finds under HOME, so a test "
              "that runs it must set HOME (and USERPROFILE) as well as HIVE_HOME."
        )
