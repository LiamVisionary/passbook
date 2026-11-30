# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Whether a Focus mode hides PassBook's requests from its owner.

On 2026-11-29 a hundred requests were delivered as notifications and none was
seen: a Work Focus let no app through. The files here are shaped like the ones
macOS wrote on that Mac, cut down to what is read.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_focus as focus  # noqa: E402

ME = focus.BUNDLE_ID


def _mode(name: str, ident: str, kind: int = 0) -> dict:
    return {"mode": {"name": name, "modeIdentifier": ident},
            "configuration": {"applicationConfigurationType": kind, "minimumBreakthroughUrgency": 1}}


def _lists(allowed=(), silenced=()) -> dict:
    entry = {"deniedThreads": [], "minimumBreakthroughUrgency": 2, "allowedThreads": []}
    return {"secureConfiguration": {"allowedApplications": {app: dict(entry) for app in allowed},
                                    "silencedApplications": {app: dict(entry) for app in silenced},
                                    "allowedWebApplications": [], "silencedWebApplications": []}}


def _write(base: Path, modes: dict, secure: dict, active=()) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    (base / "ModeConfigurations.json").write_text(json.dumps({"data": [{"modeConfigurations": modes}]}))
    (base / "ModeConfigurationsSecure.json").write_text(json.dumps({"data": [{"secureModeConfigurations": secure}]}))
    (base / "Assertions.json").write_text(json.dumps({"data": [{"storeAssertionRecords": [
        {"assertionDetails": {"assertionDetailsModeIdentifier": ident},
         "assertionSource": {"assertionClientIdentifier": "com.apple.focus.activity-manager"}} for ident in active]}]}))
    return base


def test_a_mode_that_lets_some_apps_through_silences_passbook_until_it_is_one(tmp_path):
    base = _write(tmp_path, {
        "com.apple.focus.work": _mode("Work", "com.apple.focus.work"),
        "com.apple.donotdisturb.mode.default": _mode("Do Not Disturb", "com.apple.donotdisturb.mode.default"),
    }, {
        "com.apple.focus.work": _lists(allowed=["com.tinyspeck.slackmacgap"]),
        "com.apple.donotdisturb.mode.default": _lists(allowed=[ME]),
    }, active=["com.apple.focus.work"])

    report = focus.focus_report(base=base, platform="darwin")

    assert report["readable"] is True
    assert report["blocking"] == ["Work"] and report["active_blocking"] == ["Work"]
    work = report["modes"][0]
    assert work["name"] == "Work" and work["active"] and work["lets_passbook_through"] is False
    assert work["why"] == "not-allowed"
    dnd = report["modes"][1]
    assert dnd["lets_passbook_through"] is True and not dnd["active"]


def test_a_mode_that_silences_some_apps_lets_passbook_through_unless_it_is_listed(tmp_path):
    base = _write(tmp_path, {
        "m.quiet": _mode("Quiet", "m.quiet", kind=1),
        "m.loud": _mode("Loud", "m.loud", kind=1),
    }, {"m.quiet": _lists(silenced=[ME]), "m.loud": _lists(silenced=["com.example.other"])})

    report = focus.focus_report(base=base, platform="darwin")

    assert report["blocking"] == ["Quiet"] and report["active_blocking"] == []
    assert {m["name"]: m["why"] for m in report["modes"]} == {"Loud": "not-silenced", "Quiet": "silenced"}


def test_what_cannot_be_read_is_said_and_never_guessed(tmp_path):
    missing = focus.focus_report(base=tmp_path / "nothing", platform="darwin")
    assert missing["readable"] is False and missing["modes"] == [] and missing["blocking"] == []
    assert "could not read" in focus.describe(missing)[0]

    base = _write(tmp_path / "half", {"m.a": _mode("A", "m.a")}, {})
    half = focus.focus_report(base=base, platform="darwin")
    assert half["modes"][0]["lets_passbook_through"] is None and half["blocking"] == []
    assert "cannot tell" in focus.describe(half)[0]

    (base / "ModeConfigurations.json").write_text("not json")
    assert focus.focus_report(base=base, platform="darwin")["readable"] is False


def test_elsewhere_than_a_mac_there_is_nothing_to_read_and_the_pages_are_offered():
    windows = focus.focus_report(platform="win32")
    assert windows["supported"] is False and windows["settings"] == ["focus", "notifications"]
    assert focus.focus_report(platform="linux")["settings"] == []


def test_only_the_named_pages_can_be_opened(monkeypatch):
    opened = []

    class Done:
        returncode = 0

    monkeypatch.setattr(focus.subprocess, "run", lambda argv, **_: opened.append(argv) or Done())

    assert focus.open_settings("focus", platform="darwin") is True
    assert opened[-1] == ["/usr/bin/open", "x-apple.systempreferences:com.apple.Focus-Settings.extension"]
    assert focus.open_settings("notifications", platform="darwin") is True
    assert opened[-1][1].endswith(f"?id={ME}")
    assert focus.open_settings("https://example.com", platform="darwin") is False
    assert focus.open_settings("focus", platform="linux") is False
    assert len(opened) == 2


def test_the_command_says_it_in_words_and_in_json(tmp_path, monkeypatch, capsys):
    import passbook_cli

    base = _write(tmp_path / "dnd", {"com.apple.focus.work": _mode("Work", "com.apple.focus.work")},
                  {"com.apple.focus.work": _lists()}, active=["com.apple.focus.work"])
    monkeypatch.setattr(focus, "FOCUS_DIR", base)
    monkeypatch.setattr(focus.sys, "platform", "darwin")
    monkeypatch.setenv("PASSBOOK_NO_BRIEF", "1")

    assert passbook_cli.main(["focus"]) == 0
    said = capsys.readouterr().out
    assert "Work (on now): silences PassBook" in said and "passbook focus --open focus" in said

    assert passbook_cli.main(["focus", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["active_blocking"] == ["Work"]


def _prefs(tmp_path: Path, flags) -> Path:
    import plistlib

    path = tmp_path / "group.com.apple.usernoted.plist"
    apps = [{"bundle-id": "com.anthropic.claudefordesktop", "flags": 0x1280200E, "auth": 7}]
    if flags is not None:
        apps.append({"bundle-id": ME, "flags": flags, "auth": 7})
    path.write_bytes(plistlib.dumps({"apps": apps}, fmt=plistlib.FMT_BINARY))
    return path


def test_notifications_switched_off_in_macos_are_seen(tmp_path):
    """2026-11-30: PassBook's entry read 0x0080200e with Allow notifications off, and
    0x0280200e once it was turned on. Off, macOS showed nothing PassBook posted, and the
    notification plugin reported permission as granted all along."""
    assert focus.notifications_allowed(prefs=_prefs(tmp_path, 0x0080200E)) is False
    assert focus.notifications_allowed(prefs=_prefs(tmp_path, 0x0280200E)) is True
    assert focus.notifications_allowed(prefs=_prefs(tmp_path, None)) is None, "never posted: no entry"
    assert focus.notifications_allowed(prefs=tmp_path / "missing.plist") is None

    base = _write(tmp_path / "focus", {}, {})
    report = focus.focus_report(base=base, platform="darwin", prefs=_prefs(tmp_path, 0x0080200E))
    assert report["notifications_allowed"] is False
    said = "\n".join(focus.describe(report))
    assert "switched off" in said and "passbook focus --open notifications" in said
