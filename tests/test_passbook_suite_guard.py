# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""The suite's own guard (conftest.py) looks at PassBook's part of an agent's config, and only that.

It fails a test that wrote to a real agent config. A guard that also fails a test for what another
program wrote beside PassBook's part is one that gets switched off, and then the real leak ships.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import conftest  # noqa: E402
import passbook_brief  # noqa: E402

CODEX = """model = "gpt-5"

# BEGIN PASSBOOK MCP
[mcp_servers.passbook]
command = "passbook"
args = ["mcp"]
# END PASSBOOK MCP

[projects."/Users/someone/work"]
trust_level = "trusted"
"""


def _seen(tmp_path: Path, text: str) -> str:
    config = tmp_path / "config.toml"
    config.write_text(text, encoding="utf-8")
    return conftest._fingerprint([(config, "toml")])[str(config)]


def test_what_codex_writes_after_passbooks_block_is_not_passbooks(tmp_path):
    """Codex rewrites its own config while it runs; that failed a test in the middle of a full run."""
    before = _seen(tmp_path, CODEX)
    after = _seen(tmp_path, CODEX.replace('trust_level = "trusted"', 'trust_level = "untrusted"\n[tui]\nx = 1'))
    assert before == after


def test_a_change_to_passbooks_own_block_is_still_seen(tmp_path):
    before = _seen(tmp_path, CODEX)
    assert _seen(tmp_path, CODEX.replace('args = ["mcp"]', 'args = ["mcp", "--other"]')) != before
    assert _seen(tmp_path, CODEX.replace(CODEX[CODEX.index("# BEGIN"):CODEX.index("[projects")], "")) == "absent"


def test_the_guard_reads_the_block_install_writes(tmp_path):
    """The markers are passbook_brief's, so a block written by `passbook install` is what is watched."""
    config = tmp_path / "config.toml"
    config.write_text('model = "gpt-5"\n', encoding="utf-8")
    passbook_brief._toml_register(config, {"command": "passbook", "args": ["mcp"]}, remove=False)
    seen = conftest._fingerprint([(config, "toml")])[str(config)]
    assert seen.startswith(passbook_brief._TOML_BEGIN) and seen.endswith(passbook_brief._TOML_END)
    assert "[mcp_servers.passbook]" in seen


def test_a_bare_table_is_watched_up_to_the_next_one(tmp_path):
    bare = '[mcp_servers.passbook]\ncommand = "passbook"\n\n[other]\nkey = 1\n'
    before = _seen(tmp_path, bare)
    assert _seen(tmp_path, bare.replace("key = 1", "key = 2")) == before
    assert _seen(tmp_path, bare.replace('"passbook"\n', '"elsewhere"\n', 1)) != before
