# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Who is on the other end of the socket, when the system can vouch for it.

Optional companion to `passbook_broker.py`, macOS only for now.

## The gap this closes, and the one it cannot

The broker's headline limit has always been that anything running as you can
connect and claim to be any app, because nothing in a request proves otherwise.
On macOS that is fixable for one category of caller: ask the kernel for the
connecting process, hand that to the code-signing machinery, and check the
result against a requirement naming your Developer ID team. The claim in the
JSON stops mattering.

**It only works for signed bundles.** A script, a CLI tool and an agent are all
run by the same interpreter, so they all present that interpreter's signature.
This can prove *an* Apple-signed Python is calling; it can never tell one script
from another. That is not a gap to engineer around — it is what process identity
means on a shared runtime.

So the answer here is three-valued, never two:

  verified    the caller is a bundle whose signature satisfies the requirement
  unsigned    the caller is real, and carries no identity worth checking
  unknown     the platform, or this build, cannot tell

An `unknown` must never be treated as `verified`, and an `unsigned` must never be
treated as an attacker — most honest software on the machine is unsigned.

## Why the kernel, and not the path

It is tempting to read the peer's pid, look up its executable path, and run
`codesign --verify` on that file. Do not. The path can be replaced between the
lookup and the check, and a process can exec something else entirely; the answer
would describe a file rather than the process holding the socket.
`SecCodeCopyGuestWithAttributes` asks the kernel about *that* process, which is
the only question worth asking.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import socket
import sys
from typing import Any

__all__ = ["AGENT_SIGNERS", "DEFAULT_REQUIREMENT", "HIVEMINDOS_APP", "PASSBOOK_APP", "PASSBOOK_TEAM", "available",
           "describe", "peer_identity", "requirement_for_team", "satisfies", "signed_agent"]

# ── whose code a process is, as the system vouches for it ──────────────────
#
# These are requirements in Apple's own language, checked by the system against the code a running process was
# started from. They are constants on purpose: read from the environment or a file, the one thing in this
# program that a process running as the owner cannot say for itself would be something it could say.
#
# A fork that signs its own app changes PASSBOOK_TEAM and the two identifiers below, and nothing else.
PASSBOOK_TEAM = "L7XLLTV3X7"
_SIGNED_BY = 'anchor apple generic and certificate leaf[subject.OU] = "{team}"'
# The PassBook app itself: the native program a person clicks in. Not its bundled interpreter, which carries the
# same team's signature under another identifier and runs whatever script it is handed.
PASSBOOK_APP = f'identifier "app.hivemindos.passbook" and {_SIGNED_BY.format(team=PASSBOOK_TEAM)}'
# The owner's other app, which makes its own check of the owner before it answers a request for them.
HIVEMINDOS_APP = f'identifier "com.hivemindos.desktop" and {_SIGNED_BY.format(team=PASSBOOK_TEAM)}'
# Coding agents whose runtime is a signed program. One that is not listed here is known only by what it says.
# The agent's own program, not the desktop app around it: a person's commands in that app's terminal panel run
# under the app and are theirs, not an agent's.
AGENT_SIGNERS: dict[str, tuple[str, ...]] = {
    "claude-code": (f'identifier "com.anthropic.claude-code" and {_SIGNED_BY.format(team="Q6L2SF6YDW")}',),
    "codex": (f'identifier "codex" and {_SIGNED_BY.format(team="2DC432GLL2")}',),
}

# Apple's own anchor, plus the leaf OU that carries a Developer ID team.
DEFAULT_REQUIREMENT = 'anchor apple generic and certificate leaf[subject.OU] = "{team}"'

# <sys/un.h>: SOL_LOCAL is 0 and LOCAL_PEERPID is 2 on Darwin.
_SOL_LOCAL = 0
_LOCAL_PEERPID = 2

_KERN_SUCCESS = 0
_CS_DEFAULT_FLAGS = 0


def requirement_for_team(team: str) -> str:
    return DEFAULT_REQUIREMENT.format(team=team)


def available() -> bool:
    """Whether this platform can answer the question at all."""
    return sys.platform == "darwin" and _frameworks() is not None


_LOADED: dict[str, Any] | None = None


def _frameworks() -> dict[str, Any] | None:
    """Load Security and CoreFoundation once, or report that we cannot."""
    global _LOADED
    if _LOADED is not None:
        return _LOADED or None
    if sys.platform != "darwin":
        _LOADED = {}
        return None
    try:
        security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
        core = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    except OSError:
        _LOADED = {}
        return None

    core.CFStringCreateWithCString.restype = ctypes.c_void_p
    core.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
    core.CFNumberCreate.restype = ctypes.c_void_p
    core.CFNumberCreate.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    core.CFDictionaryCreate.restype = ctypes.c_void_p
    core.CFDictionaryCreate.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p,
    ]
    core.CFRelease.argtypes = [ctypes.c_void_p]
    core.CFRelease.restype = None

    security.SecCodeCopyGuestWithAttributes.restype = ctypes.c_int32
    security.SecCodeCopyGuestWithAttributes.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    security.SecRequirementCreateWithString.restype = ctypes.c_int32
    security.SecRequirementCreateWithString.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    security.SecCodeCheckValidity.restype = ctypes.c_int32
    security.SecCodeCheckValidity.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]

    _LOADED = {"security": security, "core": core}
    return _LOADED


def _cfstring(core, text: str) -> ctypes.c_void_p:
    return ctypes.c_void_p(core.CFStringCreateWithCString(None, text.encode("utf-8"), 0x08000100))


def peer_pid(sock: socket.socket) -> int | None:
    """The pid at the other end, straight from the kernel.

    A Windows named pipe answers this itself, through
    `GetNamedPipeClientProcessId` — there is no socket option to ask, and the
    connection is not a socket. Asking the object first keeps the caller's
    identity coming from the kernel on both transports, rather than one of them
    quietly degrading to "unknown".
    """
    reported = getattr(sock, "peer_pid", None)
    if callable(reported):
        try:
            return reported()
        except OSError:
            return None
    try:
        return sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERPID)
    except (OSError, AttributeError):
        return None


def peer_identity(sock: socket.socket, *, team: str = "") -> dict[str, Any]:
    """Identify the caller. Returns a three-valued verdict, never a bare bool.

    `team` is the Developer ID team the caller must belong to. With no team
    given, the signature is checked for validity but not for whose it is —
    which is weaker than it looks, since anyone's Developer ID would pass.
    """
    pid = peer_pid(sock)
    if pid is None:
        return {"status": "unknown", "pid": None, "reason": "the socket did not report a peer"}

    loaded = _frameworks()
    if loaded is None:
        return {"status": "unknown", "pid": pid,
                "reason": "code identity is not checkable on this platform"}

    text = requirement_for_team(team) if team else "anchor apple generic"
    verdict, status = _check(pid, text)
    if verdict is None:
        return {"status": "unknown", "pid": pid, "reason": f"the signature could not be checked (OSStatus {status})"}
    if verdict:
        return {"status": "verified", "pid": pid, "team": team, "reason": f"signature satisfies {text}"}
    # Almost always a process that is simply not a signed bundle, which is the ordinary case rather than a threat.
    return {"status": "unsigned", "pid": pid,
            "reason": f"pid {pid} does not carry that signature (OSStatus {status})"}


def _check(pid: int, requirement: str) -> tuple[bool | None, int]:
    """(does the code process `pid` runs satisfy `requirement`, the OSStatus that said so). None when not checkable.

    Until 2026-12-02 this never said yes. The attributes that name the process were built as a dictionary with no
    callbacks, under a `"pid"` string of this module's own making, and the system looks the attribute up by its
    own `kSecGuestAttributePid`: it found nothing and answered -67067 for every process, the signed app included.
    So every caller was recorded as unsigned, and nothing that rests on a signature could have been built on it.
    """
    loaded = _frameworks()
    if loaded is None or not pid:
        return None, 0
    security, core = loaded["security"], loaded["core"]
    guest, wanted = ctypes.c_void_p(), ctypes.c_void_p()
    number = attributes = text = None
    try:
        try:
            pid_key = ctypes.c_void_p.in_dll(security, "kSecGuestAttributePid")
            key_calls = ctypes.addressof(ctypes.c_char.in_dll(core, "kCFTypeDictionaryKeyCallBacks"))
            value_calls = ctypes.addressof(ctypes.c_char.in_dll(core, "kCFTypeDictionaryValueCallBacks"))
        except ValueError:
            return None, 0
        number = ctypes.c_void_p(core.CFNumberCreate(None, 3, ctypes.byref(ctypes.c_int32(int(pid)))))
        attributes = ctypes.c_void_p(core.CFDictionaryCreate(
            None, (ctypes.c_void_p * 1)(pid_key), (ctypes.c_void_p * 1)(number), 1,
            ctypes.c_void_p(key_calls), ctypes.c_void_p(value_calls)))
        status = security.SecCodeCopyGuestWithAttributes(None, attributes, _CS_DEFAULT_FLAGS, ctypes.byref(guest))
        if status != _KERN_SUCCESS or not guest:
            return False, status          # no such process, or one with no code identity at all
        text = _cfstring(core, requirement)
        made = security.SecRequirementCreateWithString(text, _CS_DEFAULT_FLAGS, ctypes.byref(wanted))
        if made != _KERN_SUCCESS or not wanted:
            return None, made
        valid = security.SecCodeCheckValidity(guest, _CS_DEFAULT_FLAGS, wanted)
        return valid == _KERN_SUCCESS, valid
    except Exception:  # noqa: BLE001 — a check that cannot be made is "cannot tell", never "yes"
        return None, 0
    finally:
        for handle in (attributes, number, text, guest, wanted):
            if handle:
                try:
                    core.CFRelease(handle)
                except Exception:  # noqa: BLE001 — releasing a null or foreign handle must not raise
                    pass


def satisfies(pid: int, requirement: str) -> bool | None:
    """Does the code process `pid` runs satisfy `requirement`? None where that cannot be asked (not macOS).

    Asked of the running process, by pid, through the system's code-signing machinery: not of a path, which can
    be replaced between the look and the check, and never of anything the process says about itself.
    """
    return _check(int(pid or 0), requirement)[0]


def signed_agent(pids) -> str:
    """The coding agent whose signed runtime is among these processes (a caller and what it runs under), or "".

    A process inside Claude Code runs under a program signed as Claude Code by its maker. That is true whatever
    variables the process was started with, which is all an agent's name was before: `env -u CLAUDECODE` took
    the name off and with it the rule that agents ask.
    """
    for pid in pids:
        for name, requirements in AGENT_SIGNERS.items():
            if any(satisfies(pid, requirement) for requirement in requirements):
                return name
    return ""


def describe(identity: dict[str, Any]) -> str:
    """One line for a record or a panel. Never overstates what was proven."""
    status = identity.get("status")
    if status == "verified":
        return f"verified bundle (pid {identity['pid']})"
    if status == "unsigned":
        return f"unsigned caller (pid {identity['pid']})"
    return f"caller not identifiable ({identity.get('reason', 'unknown')})"
