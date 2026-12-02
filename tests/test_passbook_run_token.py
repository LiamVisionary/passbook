# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""A run's token is the command's own, not the caller's.

The service gives each command it starts a token in `PASSBOOK_GRANT`, a handle on the keys
that run was given. It also sent the token back to whoever asked for the run, who could then
present it for twelve hours and be handed those keys in plaintext, past "Allow once", a guard
and sealed reads alike (review, 2026-12-02).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_grant as grant  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PRINTS_ITS_TOKEN = [sys.executable, "-c",
                    "import os, sys; print('token', os.environ['PASSBOOK_GRANT']); "
                    "print('token', os.environ['PASSBOOK_GRANT'], file=sys.stderr)"]


def test_a_command_that_prints_its_token_has_it_filtered_like_a_key():
    done = grant.spawn(PRINTS_ITS_TOKEN, {"ALPHA": "a-long-enough-value"}, app="test", grant="tok-0123456789abcdef")
    assert done["ok"], done
    assert "tok-0123456789abcdef" not in done["stdout"] + done["stderr"]
    assert "[redacted:PASSBOOK_GRANT]" in done["stdout"] and "[redacted:PASSBOOK_GRANT]" in done["stderr"]


def test_the_streamed_run_filters_it_too():
    import io

    out, err = io.StringIO(), io.StringIO()
    done = grant.stream(PRINTS_ITS_TOKEN, {"ALPHA": "a-long-enough-value"}, app="test",
                        grant="tok-0123456789abcdef", stdout=out, stderr=err)
    assert done["ok"], done
    assert "tok-0123456789abcdef" not in out.getvalue() + err.getvalue()
    assert "[redacted:PASSBOOK_GRANT]" in out.getvalue()


def test_the_service_does_not_hand_the_token_back_to_whoever_asked():
    """Asked of the source: both answers a client receives are built without it."""
    source = (REPO / "src/passbook_broker.py").read_text(encoding="utf-8")
    assert 'answer.pop("grant", None)' in source
    assert 'send({"t": "end", **answer,' not in source
    assert 'if name != "grant"' in source


# ── through a running service ──────────────────────────────────────────────

import pytest  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _platform import broker_marker  # noqa: E402

import passbook  # noqa: E402
import passbook_broker  # noqa: E402


@broker_marker()
def test_whoever_asks_for_a_run_is_not_given_its_token(tmp_path, monkeypatch):
    home = tmp_path / "hive"
    monkeypatch.setenv("HIVE_HOME", str(home))
    for leaked in ("HIVE_ENV_FILES", "APP_SANDBOX_CONTAINER_ID", "HIVE_WORKSPACE"):
        monkeypatch.delenv(leaked, raising=False)
    passbook.ensure(app="test")
    passbook.set_values({"ALPHA": "a-long-enough-value"})
    started = passbook_broker.start()
    if not started.get("ok"):
        pytest.skip(f"the broker would not start here: {started.get('detail')}")
    try:
        answer = passbook_broker._ask({"op": "spawn", "app": "svc", "keys": ["ALPHA"],
                                       "command": PRINTS_ITS_TOKEN}, timeout=30.0)
        assert answer["ok"], answer
        assert "grant" not in answer, "the token came back to the caller"
        assert "[redacted:PASSBOOK_GRANT]" in answer["stdout"]
    finally:
        passbook_broker.stop()
