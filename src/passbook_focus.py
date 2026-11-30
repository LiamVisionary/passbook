# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Whether a request for a key can reach its owner, or a Focus mode will hide it.

When an agent asks for a key, PassBook's window posts a notification and waits.
On 2026-11-29 its owner saw nothing for an evening: a hundred notifications were
delivered, and a Work Focus that let no app through put every one silently into
Notification Center. Nothing in PassBook could tell him.

macOS keeps each Focus mode's settings in two files its owner can read: the modes
and how they treat apps (`ModeConfigurations.json`) and, per mode, which apps are
let through or silenced (`ModeConfigurationsSecure.json`). Which modes are on now
is in `Assertions.json`. This reads them and says, mode by mode, whether
PassBook's notifications get through.

It reads and never writes. There is no supported way for an app to add itself to
a Focus mode, and editing those files would be changing its owner's settings
behind their back, so the answer to "it is silenced" is a button that opens the
right page of System Settings and one line saying what to press there.

What a mode's `applicationConfigurationType` means is read from what macOS writes,
not from documentation (there is none): every mode on the machine this was built
on used 0 with an allowed list, which System Settings shows as "Allow Some Apps".
Any other value is taken as "Silence Some Apps", where an app gets through unless
it is listed as silenced. A file that cannot be read, or reads as something else,
gives `None` ("cannot tell") for that mode, never a guess.

Names only, here as everywhere: this reads app identifiers and mode names, and no
notification's content.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping

__all__ = ["BUNDLE_ID", "SETTINGS", "focus_report", "open_settings", "describe"]

BUNDLE_ID = "app.hivemindos.passbook"
FOCUS_DIR = Path("~/Library/DoNotDisturb/DB")
# Each app's notification settings, as System Settings, Notifications writes them.
NOTIFICATION_PREFS = Path("~/Library/Group Containers/group.com.apple.usernoted/Library/Preferences/"
                          "group.com.apple.usernoted.plist")
# "Allow notifications". Read from what macOS wrote, not from documentation: on
# 2026-11-30 PassBook's entry was 0x0080200e with the switch off, and turning the
# switch on in System Settings changed it to 0x0280200e and nothing else. With it
# off, macOS takes every notification and shows none of them, and the notification
# plugin the window uses reports permission as granted regardless, so this file is
# the only place the window can learn it.
ALLOW_NOTIFICATIONS = 0x02000000

# The pages a person is sent to, by the one word the window and the command use.
SETTINGS = {
    "darwin": {
        "focus": "x-apple.systempreferences:com.apple.Focus-Settings.extension",
        "notifications": f"x-apple.systempreferences:com.apple.Notifications-Settings.extension?id={BUNDLE_ID}",
    },
    "win32": {
        "focus": "ms-settings:quiethours",
        "notifications": "ms-settings:notifications",
    },
}
ALLOW_SOME_APPS = 0


def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _first(document: Any, key: str) -> Mapping[str, Any]:
    """`{"data": [{key: {...}}]}`, which is how all three files are shaped."""
    try:
        found = document["data"][0][key]
    except (KeyError, IndexError, TypeError):
        return {}
    return found if isinstance(found, Mapping) else {}


def _lets_through(plain: Mapping[str, Any], secure: Mapping[str, Any] | None, bundle: str) -> tuple[bool | None, str]:
    """(gets through, why) for one mode. `None` when the settings do not say."""
    config = plain.get("configuration") if isinstance(plain.get("configuration"), Mapping) else {}
    kind = config.get("applicationConfigurationType")
    lists = (secure or {}).get("secureConfiguration") if isinstance((secure or {}).get("secureConfiguration"), Mapping) else None
    if not isinstance(kind, int) or lists is None:
        return None, "unknown"
    allowed = lists.get("allowedApplications")
    silenced = lists.get("silencedApplications")
    if kind == ALLOW_SOME_APPS:
        if not isinstance(allowed, Mapping):
            return None, "unknown"
        return (True, "allowed") if bundle in allowed else (False, "not-allowed")
    if not isinstance(silenced, Mapping):
        return None, "unknown"
    return (False, "silenced") if bundle in silenced else (True, "not-silenced")


def notifications_allowed(*, prefs: Path | None = None, bundle: str = BUNDLE_ID) -> bool | None:
    """Whether macOS shows this app's notifications at all. None when that cannot be read,
    including when the app has never posted one and so has no entry yet."""
    import plistlib

    try:
        with open((prefs or NOTIFICATION_PREFS).expanduser(), "rb") as stream:
            loaded = plistlib.load(stream)
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None
    for entry in ((loaded.get("apps") or []) if isinstance(loaded, Mapping) else []):
        if isinstance(entry, Mapping) and entry.get("bundle-id") == bundle:
            flags = entry.get("flags")
            return bool(int(flags) & ALLOW_NOTIFICATIONS) if isinstance(flags, int) else None
    return None


def focus_report(*, base: Path | None = None, bundle: str = BUNDLE_ID,
                 platform: str | None = None, prefs: Path | None = None) -> dict[str, Any]:
    """Every Focus mode on this Mac, whether it is on now, and whether PassBook gets through it.

    `blocking` names the modes that would hide a request, `active_blocking` the ones
    doing it right now. Elsewhere than macOS there is nothing to read, and the report
    says so with `supported: false` and the settings pages there are.
    """
    platform = platform or sys.platform
    pages = sorted(SETTINGS.get(platform, {}))
    if platform != "darwin":
        return {"supported": False, "readable": False, "platform": platform, "modes": [],
                "blocking": [], "active_blocking": [], "settings": pages, "notifications_allowed": None}
    where = (base or FOCUS_DIR).expanduser()
    plain = _first(_load(where / "ModeConfigurations.json"), "modeConfigurations")
    secure = _first(_load(where / "ModeConfigurationsSecure.json"), "secureModeConfigurations")
    raw = _load(where / "Assertions.json")
    try:
        records = raw["data"][0].get("storeAssertionRecords") or []
    except (KeyError, IndexError, TypeError, AttributeError):
        records = []
    active = {str(((record or {}).get("assertionDetails") or {}).get("assertionDetailsModeIdentifier") or "")
              for record in records if isinstance(record, Mapping)}
    modes = []
    for key, entry in plain.items():
        if not isinstance(entry, Mapping):
            continue
        mode = entry.get("mode") if isinstance(entry.get("mode"), Mapping) else {}
        ident = str(mode.get("modeIdentifier") or key)
        through, why = _lets_through(entry, secure.get(key) if isinstance(secure.get(key), Mapping) else None, bundle)
        modes.append({"id": ident, "name": str(mode.get("name") or ident.rsplit(".", 1)[-1]).strip()[:60],
                      "active": ident in active, "lets_passbook_through": through, "why": why})
    modes.sort(key=lambda each: (not each["active"], each["name"].lower()))
    blocking = [each["name"] for each in modes if each["lets_passbook_through"] is False]
    return {"supported": True, "readable": bool(plain), "platform": platform, "modes": modes,
            "notifications_allowed": notifications_allowed(prefs=prefs, bundle=bundle),
            "blocking": blocking,
            "active_blocking": [each["name"] for each in modes if each["active"] and each["lets_passbook_through"] is False],
            "settings": pages}


def describe(report: Mapping[str, Any]) -> list[str]:
    """The report in lines a person reads at a terminal."""
    if not report.get("supported"):
        return ["Focus modes are read on macOS only. Notification settings:  passbook focus --open notifications"]
    first = []
    if report.get("notifications_allowed") is False:
        first = ["PassBook's notifications are switched off, so no request is shown to you at all.",
                 "Turn them on: System Settings, Notifications, PassBook, Allow notifications.",
                 "Open that page:  passbook focus --open notifications", ""]
    if not report.get("readable"):
        return first + ["PassBook could not read this Mac's Focus settings, so it cannot tell whether one hides its requests."]
    lines = []
    for mode in report.get("modes") or []:
        now = " (on now)" if mode["active"] else ""
        if mode["lets_passbook_through"] is True:
            lines.append(f"  {mode['name']}{now}: lets PassBook through")
        elif mode["lets_passbook_through"] is False:
            lines.append(f"  {mode['name']}{now}: silences PassBook")
        else:
            lines.append(f"  {mode['name']}{now}: cannot tell")
    if report.get("blocking"):
        lines.append("")
        lines.append("A request for a key arrives as a notification, and these modes hide it in Notification Center.")
        lines.append("Let PassBook through: System Settings, Focus, the mode, Allowed Notifications, Apps, Add, PassBook.")
        lines.append("Open that page:  passbook focus --open focus")
    return first + lines


def open_settings(page: str, *, platform: str | None = None) -> bool:
    """Open one of the settings pages in SETTINGS. False for any other page, or when it did not open."""
    platform = platform or sys.platform
    url = SETTINGS.get(platform, {}).get(page)
    if not url:
        return False
    try:
        if platform == "darwin":
            return subprocess.run(["/usr/bin/open", url], capture_output=True, timeout=10).returncode == 0
        if platform == "win32":
            os.startfile(url)  # type: ignore[attr-defined]  # noqa: S606 - a fixed ms-settings: page
            return True
    except (OSError, subprocess.SubprocessError):
        return False
    return False
