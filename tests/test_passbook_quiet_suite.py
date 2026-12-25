# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Nothing here takes the keyboard from whoever is using this machine: not the suite (conftest.py), and not a request."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_broker  # noqa: E402


def test_a_held_request_starts_no_window_and_no_banner(monkeypatch):
    monkeypatch.setattr(passbook_broker.subprocess, "run",
                        lambda argv, **_: pytest.fail(f"reached the screen: {argv}"))
    assert passbook_broker._wake_the_window() is False
    passbook_broker.notify("read", "agent", ["API_KEY"])


@pytest.mark.skipif(sys.platform != "darwin", reason="the stand-ins are for a Mac's own commands")
def test_the_macs_own_commands_are_stand_ins_here():
    quiet = str(Path(os.environ["PASSBOOK_TEST_SCREEN_LOG"]).parent)
    assert [str(Path(shutil.which(name)).parent) for name in ("open", "osascript")] == [quiet, quiet]


def _screen(monkeypatch, *, running: bool) -> list[list[str]]:
    """What a request does to the screen, with PassBook open already or not. Every command is stood in for."""
    calls: list[list[str]] = []

    class Done:
        def __init__(self, code):
            self.returncode = code

    def run(argv, **_):
        if argv[0].endswith("pgrep"):
            return Done(0 if running else 1)
        calls.append(list(argv))
        return Done(0)

    monkeypatch.delenv("PASSBOOK_NO_LAUNCH", raising=False)
    monkeypatch.delenv("PASSBOOK_NO_NOTIFY", raising=False)
    monkeypatch.setattr(passbook_broker.sys, "platform", "darwin")
    monkeypatch.setattr(passbook_broker.subprocess, "run", run)
    passbook_broker.notify("read", "agent", ["API_KEY"])
    return calls


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="a Mac's behaviour, stood in for where there are user ids")
def test_a_request_leaves_a_running_passbook_alone_and_starts_one_that_is_not(monkeypatch):
    assert _screen(monkeypatch, running=True) == [], "`open` on a running app shows and focuses its window"
    assert [call[:3] for call in _screen(monkeypatch, running=False)] == [["open", "-g", "-j"]]
