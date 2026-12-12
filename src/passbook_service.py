# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Is the process listening on the service's socket the one this app runs?

Optional companion to `passbook_broker.py`.

## The hole this narrows

Signing in hands the vault's password to whatever answers on the service's
socket, `~/.hivemindos/broker.sock`. The socket is a file in your home folder,
so any program running as you can remove it and listen there itself, and the
next sign-in would type the password into that program. Until 1.10.37 that
mattered little: the command line the window ran was in your home folder too,
and a program that could replace the socket could as easily replace it. Since
1.10.37 the window runs a copy sealed inside the app, and the socket was the
easiest way left to the password (found in a review, 2026-11-29).

## What is checked

When this module runs inside the app's own copy (its interpreter, its `cli/`
folder), a request that carries a secret (a password, a recovery code, a
passkey's secret, values to seal, a ticket) goes only to a process that is:

  * the app's own interpreter, by the path the kernel reports for the process
    holding the socket, not by anything the process says;
  * started as the service: `-m passbook_broker --serve --root=<this store>`;
  * started the way the app starts it: its modules from the app's `cli/`
    folder and nowhere else, the current folder and your own site-packages
    off its path, no bytecode cache, and none of the variables that add code
    to an interpreter (`PYTHONSTARTUP`, `DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`
    and the rest) or switch PassBook's own checks off (`PASSBOOK_*`).

Such a process runs only code inside the app, which macOS's App Management and
the app's signature keep anything else from changing (on Linux, a package's
files belong to root). Anything else is told no, and the window offers to
restart the service from the app.

## What this does not do, said plainly

  * **A program that is trying hard.** It can listen on the socket, hand that
    socket to a second process, and then turn itself into a real service, so
    that for a moment the process the kernel names passes every check while
    the second one takes the connection. That is a deliberate race, not a
    one-line replacement. Closing it needs the operating system's help: a
    socket in a folder only root can write (`passbook harden`), or a service
    that is a signed program rather than an interpreter.
  * **The command in your terminal** is not the app's copy, has no sealed
    interpreter to compare against, and is not checked here. Its own files are
    yours to change, which is the larger hole (`passbook harden` closes it).
  * **Windows** is not checked yet. Its named pipe is already refused unless
    its server runs as you (`passbook_pipe`).

Nothing here reads a value from another process. Of its environment, only the
names above are looked at, and only to compare them.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import struct
import sys
from pathlib import Path
from typing import Any, Mapping, Optional

__all__ = ["REFUSAL", "SECRET_FIELDS", "carries_secret", "check", "inspect", "installed_app", "own_runtime",
           "sealed_environment"]

# What the window recognises, word for word, to offer "Restart the service from PassBook".
REFUSAL = ("PassBook did not send this to the background service, because the one running here is not "
           "the one this app runs.")

# A request carrying any of these is a secret travelling to the service.
SECRET_FIELDS = ("password", "recovery", "prf_secret", "values", "ticket", "new_password", "device_key")

SERVE_ARGS = ("-m", "passbook_broker", "--serve")
_SET = {"PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1"}
_REFUSED_PREFIXES = ("PYTHON", "DYLD_", "LD_", "PASSBOOK_", "HIVE_ENV_")
_REFUSED_NAMES = ("__PYVENV_LAUNCHER__",)


def _looked_at(name: str) -> bool:
    upper = name.upper()
    return upper.startswith(_REFUSED_PREFIXES) or upper in _REFUSED_NAMES


def own_runtime() -> Optional[dict[str, Path]]:
    """This process's interpreter and modules, when it is the app's own copy. None for any other copy.

    The app's copy is `<resources>/cli/` run by `<resources>/runtime/bin/python3` (or `runtime\\python.exe`).
    """
    here = Path(__file__).resolve().parent
    if here.name != "cli":
        return None
    for candidate in (here.parent / "runtime" / "bin" / "python3", here.parent / "runtime" / "python.exe"):
        if candidate.is_file():
            try:
                same = Path(sys.executable).resolve() == candidate.resolve()
            except OSError:
                same = False
            return {"python": candidate.resolve(), "cli": here} if same else None
    return None


def sealed_environment(environ: Mapping[str, str], cli: Path) -> dict[str, str]:
    """The environment the app starts its interpreter in, from `environ`: what adds code taken out, what keeps it
    to the app's own put in. The same rule as the window's (main.rs, `seal_environment`), and what `check` expects."""
    kept = {name: value for name, value in environ.items() if not _looked_at(name)}
    return {**kept, "PYTHONPATH": str(cli), **_SET}


def carries_secret(payload: Mapping[str, Any]) -> bool:
    # Verify the service both when reviewing an operation and when sending
    # the password or the window's confirmation of that exact operation.
    if payload.get("op") == "managed" and payload.get("action") in ("authorize-inspect", "authorize-decide"):
        return True
    return any(payload.get(field) for field in SECRET_FIELDS)


# Where an installed app keeps the copy it runs. A deb puts it under /usr/lib; an AppImage is mounted somewhere new
# each time it runs, so it is never a place to start a service from.
_APP_RESOURCES = {
    "darwin": ("/Applications/PassBook.app/Contents/Resources", "~/Applications/PassBook.app/Contents/Resources"),
    "linux": ("/usr/lib/PassBook",),
}


def installed_app() -> Optional[dict[str, Any]]:
    """The app installed on this machine, when it carries an interpreter and a copy of the command line."""
    for place in _APP_RESOURCES.get("linux" if sys.platform.startswith("linux") else sys.platform, ()):
        resources = Path(place).expanduser()
        python, cli = resources / "runtime" / "bin" / "python3", resources / "cli"
        if python.is_file() and (cli / "passbook_broker.py").is_file():
            try:
                version = (cli / "VERSION").read_text(encoding="utf-8").strip()
            except OSError:
                version = ""
            return {"python": python, "cli": cli, "version": version}
    return None


# ── the process holding the socket ─────────────────────────────────────────


def _darwin(pid: int) -> Optional[dict[str, Any]]:
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    path = ctypes.create_string_buffer(4096)
    if lib.proc_pidpath(ctypes.c_int(pid), path, ctypes.c_uint32(4096)) <= 0:
        return None
    # KERN_PROCARGS2: argc, the executable's path, padding, argv, then the environment.
    argmax = ctypes.c_int(0)
    size = ctypes.c_size_t(ctypes.sizeof(argmax))
    mib = (ctypes.c_int * 2)(1, 8)  # CTL_KERN, KERN_ARGMAX
    if lib.sysctl(mib, 2, ctypes.byref(argmax), ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
        return None
    buffer = ctypes.create_string_buffer(argmax.value)
    size = ctypes.c_size_t(argmax.value)
    mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
    if lib.sysctl(mib, 3, buffer, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
        return None
    raw = buffer.raw[:size.value]
    if len(raw) < 4:
        return None
    argc = struct.unpack_from("i", raw)[0]
    _, _, rest = raw[4:].partition(b"\0")
    rest = rest.lstrip(b"\0")
    parts = rest.split(b"\0")
    argv = [part.decode("utf-8", "replace") for part in parts[:argc]]
    environment = []
    for part in parts[argc:]:
        if not part:
            break
        environment.append(part.decode("utf-8", "replace"))
    return {"exe": path.value.decode("utf-8", "replace"), "argv": argv, "env": environment}


def _linux(pid: int) -> Optional[dict[str, Any]]:
    base = Path("/proc") / str(pid)
    try:
        exe = os.readlink(base / "exe")
        argv = [part.decode("utf-8", "replace") for part in (base / "cmdline").read_bytes().split(b"\0") if part]
        environment = [part.decode("utf-8", "replace")
                       for part in (base / "environ").read_bytes().split(b"\0") if part]
    except OSError:
        return None
    return {"exe": exe, "argv": argv, "env": environment}


def inspect(pid: int) -> Optional[dict[str, Any]]:
    """The executable, arguments and the looked-at part of the environment of `pid`. None when it cannot be read.

    Of the environment, only the variables this module compares are kept, by name and value: nothing else about
    another process leaves this function.
    """
    try:
        if sys.platform == "darwin":
            found = _darwin(pid)
        elif sys.platform.startswith("linux"):
            found = _linux(pid)
        else:
            return None
    except (OSError, AttributeError, ValueError, struct.error):
        return None
    if found is None:
        return None
    looked = {}
    for entry in found["env"]:
        name, _, value = entry.partition("=")
        if _looked_at(name):
            looked[name] = value
    return {"exe": found["exe"], "argv": found["argv"], "env": looked}


def check(pid: Optional[int], *, store: Path, runtime: Mapping[str, Path],
          looked: Optional[Mapping[str, Any]] = None) -> str:
    """Why the process `pid` is not the app's own service for `store`, in words. Empty when it is.

    `looked` is `inspect(pid)`, for a caller (or a test) that already has it.
    """
    if not pid:
        return "the system would not say which process is listening"
    seen = looked if looked is not None else inspect(pid)
    if not seen:
        return f"process {pid} could not be examined"
    try:
        exe = Path(seen["exe"]).resolve()
    except OSError:
        exe = Path(seen["exe"])
    if exe != Path(runtime["python"]).resolve():
        return f"process {pid} is {seen['exe']}, not the app's interpreter"
    argv = list(seen.get("argv") or [])
    served = argv[4][len("--root="):] if len(argv) == 5 and argv[4].startswith("--root=") else ""
    try:
        same_store = bool(served) and Path(served).resolve() == Path(store).resolve()
    except OSError:
        same_store = False
    if tuple(argv[1:4]) != SERVE_ARGS or not same_store:
        return f"process {pid} was not started as this store's service"
    environment = dict(seen.get("env") or {})
    cli = Path(runtime["cli"]).resolve()
    entries = [entry for entry in environment.pop("PYTHONPATH", "").split(os.pathsep) if entry]
    try:
        if not entries or any(Path(entry).resolve() != cli for entry in entries):
            return f"process {pid} finds its modules somewhere besides the app"
    except OSError:
        return f"process {pid} finds its modules somewhere besides the app"
    for name, value in _SET.items():
        if environment.pop(name, None) != value:
            return f"process {pid} was not started the way the app starts it ({name})"
    if environment:
        return f"process {pid} was started with {', '.join(sorted(environment))}"
    return ""
