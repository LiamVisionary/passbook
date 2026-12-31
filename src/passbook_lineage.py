# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Whether the program answering a request is the program that asked.

Optional companion to `passbook_broker.py`.

## The hole this closes

A key set to `ask` holds a request until its owner answers. The answer used to
be accepted from anything that could reach the broker, and the thing that can
most easily reach the broker is the agent that asked: `passbook approve <id>`
was one command, printed by `passbook approve` itself. An agent that is told
"waiting for approval" and is trying to be helpful runs it. Asking a question
that the asker may answer is not asking.

## What can be told apart, and what cannot

Everything on a machine runs as the same user, so nothing here is identity. What
the kernel does know is ancestry: which process started which. An agent's tool
calls all descend from the agent. Its owner's window, phone and own terminal do
not. So the test is provenance, the same idea `passbook_grant` rests on:

    the answer is refused when it comes from inside the session that asked

The session that asked (its *party*) is the asker's highest ancestor that is
not itself a host: climbing stops below a process started by init (an app from
the Dock, a tmux server, sshd), and below anything in the login session on
macOS, where every app shares session 1. That keeps two terminal tabs, two tmux
panes, and an app that both runs agents and shows their requests, as different
parties, while every tool call of one agent is the same one.

## What this does not buy

A program that sets out to cheat can leave its own ancestry: it can hand a job
to launchd or cron, and that job has no agent above it. This stops the answer a
helpful agent reaches for, and it makes the other kind deliberate. It is not a
boundary against something that has decided to lie, and nothing running as the
same user can be.

Where ancestry cannot be read at all (Windows, a locked-down process table) the
answer is `unknown`, and an unknown is never treated as the asker.
"""
from __future__ import annotations

import ctypes
import os
import socket
import struct
import subprocess
import sys
from typing import Any, Callable, Mapping

__all__ = ["chain", "inside", "parent_of", "party", "peer_pid", "started_under", "table", "where_from"]

# Far more than any real ancestry, and a stop for a table that loops.
_MAX_DEPTH = 64


def peer_pid(connection: Any) -> int | None:
    """The pid at the other end of a broker connection, from the kernel."""
    reported = getattr(connection, "peer_pid", None)
    if callable(reported):  # the Windows named pipe answers this itself
        try:
            return int(reported()) or None
        except (OSError, TypeError, ValueError):
            return None
    try:
        if sys.platform == "darwin":
            return int(connection.getsockopt(0, 2)) or None  # SOL_LOCAL, LOCAL_PEERPID
        if sys.platform.startswith("linux"):
            raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            return int(struct.unpack("3i", raw)[0]) or None
    except (OSError, AttributeError, struct.error, ValueError):
        return None
    return None


# <sys/proc_info.h>: the short record of a process, which the kernel gives for anyone's process. Its first two
# fields are the pid and the parent's pid.
_PROC_PIDT_SHORTBSDINFO = 13
_SHORTBSDINFO_BYTES = 64


def _kernel_table() -> dict[int, int]:
    """`table` straight from the macOS kernel, with no program started. {} where that cannot be asked."""
    if sys.platform != "darwin":
        return {}
    try:
        library = ctypes.CDLL("/usr/lib/libproc.dylib")
        library.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
        library.proc_listallpids.restype = ctypes.c_int
        library.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
        library.proc_pidinfo.restype = ctypes.c_int
        room = library.proc_listallpids(None, 0)
        if room <= 0:
            return {}
        pids = (ctypes.c_int * (room + 256))()  # more may start between the two calls
        count = library.proc_listallpids(pids, ctypes.sizeof(pids))
        found: dict[int, int] = {}
        record = ctypes.create_string_buffer(_SHORTBSDINFO_BYTES)
        for pid in pids[:max(0, count)]:
            if pid > 0 and library.proc_pidinfo(pid, _PROC_PIDT_SHORTBSDINFO, 0, record,
                                                _SHORTBSDINFO_BYTES) == _SHORTBSDINFO_BYTES:
                said, parent = struct.unpack_from("II", record)
                found[int(said)] = int(parent)
    except (OSError, AttributeError, ValueError, struct.error):
        return {}
    # A list without this very process in it is not a list to judge anybody by.
    return found if os.getpid() in found else {}


def table() -> dict[int, int]:
    """Every process and its parent. Pids only: never arguments, never an environment.

    On macOS the kernel is asked directly. `ps` was started for this until 2027-01-01, when one start of it took
    51 seconds on a busy Mac: it ran out of its five, the table came back empty, and PassBook did not know its own
    app from a stranger's.
    """
    if os.name == "nt":
        return {}
    if known := _kernel_table():
        return known
    try:
        listed = subprocess.run(["/bin/ps", "-A", "-o", "pid=,ppid="], capture_output=True,
                                text=True, timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    found: dict[int, int] = {}
    for line in listed.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            found[int(parts[0])] = int(parts[1])
    return found


def parent_of(pid: int) -> int:
    """The process that started `pid`, or 0 where that cannot be read. On Windows too, where `table` says nothing."""
    if os.name != "nt":
        return int(table().get(int(pid or 0), 0))
    from ctypes import wintypes

    class Entry(ctypes.Structure):  # PROCESSENTRY32W
        _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD),
                    ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                    ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD),
                    ("name", wintypes.WCHAR * 260)]
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for step in (kernel.Process32FirstW, kernel.Process32NextW):
        step.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        step.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    listed = kernel.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if listed in (None, ctypes.c_void_p(-1).value):
        return 0
    try:
        entry = Entry(size=ctypes.sizeof(Entry))
        more = kernel.Process32FirstW(listed, ctypes.byref(entry))
        while more:
            if entry.pid == pid:
                return int(entry.parent)
            more = kernel.Process32NextW(listed, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(listed)
    return 0


def chain(pid: int, parents: Mapping[int, int]) -> list[int]:
    """`pid` and everything above it, nearest first. Stops at init or at a gap."""
    out: list[int] = []
    current = int(pid or 0)
    while current > 1 and current not in out and len(out) < _MAX_DEPTH:
        out.append(current)
        current = int(parents.get(current, 0))
    return out


def _responsible(pid: int) -> int:
    """The process macOS holds responsible for `pid`, or 0 where that cannot be asked.

    A script started and left running (`nohup`, a background job whose shell has ended) belongs to init, so its
    ancestry says nothing about who started it. macOS keeps a record of its own, which is how it decides whose
    name a permission question carries, and it holds after the parent is gone. A process cannot name another as
    responsible for it; at most it can step out and answer for itself.
    """
    if sys.platform != "darwin" or pid <= 1:
        return 0
    try:
        ask = ctypes.CDLL("/usr/lib/libSystem.B.dylib").responsibility_get_pid_responsible_for_pid
    except (OSError, AttributeError):
        return 0
    ask.argtypes, ask.restype = [ctypes.c_int], ctypes.c_int
    found = int(ask(int(pid)))
    return found if found > 1 else 0


def started_under(pid: int, parents: Mapping[int, int],
                  responsible: Callable[[int], int] = _responsible) -> list[int]:
    """`pid` and everything it runs under, nearest first: its ancestry, then what macOS holds responsible for it
    and that one's ancestry, for a script whose own parent has ended."""
    above = chain(pid, parents)
    answers = responsible(int(pid or 0)) if above else 0
    return above + [each for each in chain(answers, parents) if each not in above]


def _session(pid: int) -> int:
    try:
        return os.getsid(pid)
    except (OSError, AttributeError):
        return 0


def party(pid: int, parents: Mapping[int, int], *,
          session: Callable[[int], int] = _session) -> int:
    """The top of the session `pid` belongs to, or 0 when that cannot be told.

    Climbs while the parent is an ordinary process, and stops below a host: a
    process init started, or one in the login session. A parent that cannot be
    read stops the climb too, which makes the party smaller, never larger: an
    uncertain answer must not turn somebody else's terminal into the asker.
    """
    current = int(pid or 0)
    if current <= 1 or current not in parents:
        return 0
    for _ in range(_MAX_DEPTH):
        parent = int(parents.get(current, 0))
        if parent <= 1 or parent not in parents:
            return current
        if int(parents.get(parent, 0)) <= 1 or session(parent) <= 1:
            return current
        current = parent
    return current


def inside(pid: int, root: int, parents: Mapping[int, int]) -> bool | None:
    """Whether `pid` is `root` or runs beneath it. None when it cannot be told."""
    if not root or not pid or int(pid) not in parents:
        return None
    return int(root) in chain(int(pid), parents)


# ── where a request comes from, as the system reports it ───────────────────
#
# A request says which agent sent it, and that is the agent's own word. What the
# kernel reports about the asking process is harder to fake: the folder it runs
# in, and the programs it runs under. A second Claude Code somebody started on
# this Mac calls itself Claude Code and may well read the same login, but it does
# not run in your project folder under your Claude app unless it is one.

def _comm(pid: int) -> str:
    """The executable a process runs, as `ps` reports it. Never its arguments or environment."""
    try:
        return subprocess.run(["/bin/ps", "-o", "comm=", "-p", str(int(pid))], capture_output=True,
                              text=True, timeout=5, check=False).stdout.strip()
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""


def _cwd(pid: int) -> str:
    if sys.platform.startswith("linux"):
        try:
            return os.readlink(f"/proc/{int(pid)}/cwd")
        except OSError:
            return ""
    try:
        listed = subprocess.run(["/usr/sbin/lsof", "-a", "-p", str(int(pid)), "-d", "cwd", "-Fn"],
                                capture_output=True, text=True, timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""
    return next((line[1:] for line in listed.splitlines() if line.startswith("n")), "")


def _home(path: str) -> str:
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path == home or path.startswith(home + "/") else path


def _app_of(executable: str) -> str:
    """`/Applications/Claude.app/Contents/MacOS/Claude` -> `Claude`; "" for anything not in an app."""
    marker = ".app/Contents/"
    if marker not in executable:
        return ""
    return executable[:executable.index(marker)].rsplit("/", 1)[-1]


def where_from(pid: int, parents: Mapping[int, int] | None = None,
               comm: Callable[[int], str] = _comm, cwd: Callable[[int], str] = _cwd,
               responsible: Callable[[int], int] = _responsible) -> dict[str, Any]:
    """The asking process's folder, the app it runs under, and whether it came in over SSH.

    `profile` names which copy of an app's data the agent runs from, where an app keeps
    several (the Claude desktop app keeps one folder per account: `Claude`, `Claude-Second`).
    Every value is "" when it cannot be read, never a guess.
    """
    out = {"folder": "", "app": "", "profile": "", "remote": False}
    if os.name == "nt" or not pid:
        return out
    folder = cwd(pid)
    out["folder"] = _home(folder)[:200] if folder else ""
    parents = table() if parents is None else parents
    for each in started_under(int(pid), parents, responsible):
        exe = comm(each)
        name = exe.rsplit("/", 1)[-1]
        if name in ("sshd", "sshd-session", "sshd-auth"):
            out["remote"] = True
        if not out["profile"] and "/Application Support/" in exe:
            # …/Application Support/<profile>/claude-code/<version>/…/claude
            tail = exe.split("/Application Support/", 1)[1].split("/")
            if len(tail) > 1 and tail[1] in ("claude-code",):
                out["profile"] = tail[0][:40]
        app = _app_of(exe)
        if app:
            # The outermost app wins (the chain is nearest first): the Claude desktop app
            # ships its agent inside a bundle of its own, and "Claude" is what a person knows.
            out["app"] = app[:40]
    return out
