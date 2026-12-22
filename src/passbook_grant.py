# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""PassBook grants — using a credential without ever seeing it.

Optional companion to `passbook_broker.py`. Everything else in this project
answers the question "may this caller *have* this value?". This module answers a
different one: "may this caller cause this value to be *used*?" — and then does
the using itself, so the answer never has to travel.

## The problem this exists for

An agent is a process that turns text into actions and writes everything it
learns into a transcript. That transcript is persisted, replayed, and sent to a
model. So the moment a credential reaches an agent, it has reached a log file
and a network service, whatever the agent intended.

`passbook get` and the MCP `get_credential` tool both hand a value to exactly
that kind of caller. Gating them with a policy does not fix it: an approved read
still lands the plaintext in the transcript. `ask` converts a silent leak into
an approved one.

The fix is not a better lock on the value. It is to stop moving the value.

## The rule

**Values flow only into processes the broker started itself.**

The broker resolves the keys, forks the child holding them, and hands the caller
back streams and an exit code. Nothing in the reply contains a credential. A
process the broker did not start cannot obtain one at all — which is the agent's
own shell, and is the whole point.

Provenance, not identity, is what carries this. Identity cannot: a script, a CLI
and an agent are all run by the same interpreter and present the same signature,
as `passbook_peer` explains at length. But "did this process descend from a
spawn I performed, holding a key set I chose?" is a question with an exact
answer, and it is the one that matters.

## Why redaction is part of the guarantee, not a nicety

The caller chooses the command. So the caller can choose `printenv`, and the
guarantee would last exactly as long as it took somebody to notice. Because the
broker knows precisely which values it injected, it can remove them from
anything it streams back, and it does. `printenv` returns `[redacted:NAME]`.

That closes the return path. It does not close the *outbound* one — a command is
free to send what it was given anywhere it likes, and no amount of scrubbing our
own stdout changes that. Which is why:

## Guarded keys

A key can be bound to the commands that may receive it and the hosts it may be
sent to. For a bound key, `wrangler deploy` works and `curl evil.example` does
not, because the binding is policy written by the owner and the caller cannot
edit it.

Binding is opt-in per key, and that is a deliberate trade rather than laziness.
Requiring it everywhere would mean 300 policy lines before anything ran, which
is how a security feature gets switched off wholesale. Unbound keys still get
the large win — no plaintext in a transcript, every use recorded — and the
handful that move money get the strict one. `passbook guard` is how a key is
promoted, and `guarded()` is what reports which are.

## What this still does not buy

The broker and the caller share a uid, so for a while the honest caveat here was
that a caller could attach a debugger to the broker or to the child it spawned
and read the value out of memory. That turned out to cost nothing at all —
`lldb` ships with macOS and attached to both on the first try — so it is no
longer a caveat. `passbook_harden` closes it: the broker refuses debugger
attachment before it opens its socket, and every child is hardened between fork
and exec, which works because the flag survives the exec into a binary that has
never heard of PassBook.

What remains:

**Root wins.** Everywhere, always. The bar is now "root" rather than "anything
running as you", which is the whole of what a user-space mechanism can reach.

**A command still does what it likes with what it was given.** Redaction scrubs
our output, not the network. Only `command_allowed` and `host_allowed` constrain
that, and only for keys somebody bound.

**The code is writable.** PassBook installs under the user's own home, so a
caller that can write files can edit this module to stop redacting. Closing that
needs the daemon's own files owned by another account — a privilege boundary at
installation time, not a syscall.
"""

from __future__ import annotations

import base64
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

__all__ = [
    "GRANT_ENV",
    "MIN_REDACTABLE",
    "REDACTION",
    "commands_for",
    "destination_entry",
    "destination_template",
    "destinations_for",
    "guarded",
    "host_allowed",
    "identity_allowed",
    "command_allowed",
    "name_matches_host",
    "path_limited",
    "path_template",
    "proxy",
    "redact",
    "redactions_for",
    "risky_endpoint",
    "spawn",
    "stream",
    "Scrubber",
]

# The marker a spawned child carries. Its presence tells `passbook.request` that
# this process was born holding what it needs and must not ask the broker again
# — the broker would refuse it, correctly, for not being a grant-backed caller.
GRANT_ENV = "PASSBOOK_GRANT"
# When that grant was issued, in Unix seconds, taken as the child's environment
# is built, just after its values were read. Those values never change while the
# child runs, so anything that passes them on — replication above all — needs to
# know how old they are. A collector launched before a rotation otherwise serves
# the pre-rotation value as if it were current, and every peer adopts it.
GRANT_ISSUED_ENV = "PASSBOOK_GRANT_ISSUED_AT"

REDACTION = "[redacted:{name}]"

# Below this length, a value is not distinctive enough to search for. Redacting
# "1" or "true" would replace half of every line of output with a marker and
# teach everyone to turn redaction off, which costs more than it saves.
#
# The honest consequence: a genuinely short secret cannot be scrubbed from
# output. Short secrets are rare (`HIVEMINDOS_TIP_BOT_AUTOSTART` is a boolean,
# not a credential) and a four-character secret has bigger problems than this.
# `redactions_for` reports what it will and will not cover so a caller can say
# so rather than assume.
MIN_REDACTABLE = 6

# How long a spawned command may run before the broker gives up on it. The
# socket's own client timeout is shorter than most builds, so anything genuinely
# long-running wants `detach`, which returns as soon as the child is up.
DEFAULT_TIMEOUT = 90.0

# Output beyond this is truncated. A build that prints 40MB should not be able
# to hold a broker thread or blow up a JSON reply.
MAX_OUTPUT = 256 * 1024


# ── redaction ──────────────────────────────────────────────────────────────


def _base64_fragments(raw: bytes) -> list[str]:
    """Substrings that appear in the base64 of ANY stream containing this value.

    Encoding the value on its own is not enough and the difference is not
    academic: `echo $SECRET | base64` appends a newline first, which changes
    every character from the tail backwards, and a redactor that only knew the
    bare encoding would hand the secret straight back. That exact command got
    through the first version of this function.

    Base64 packs three bytes into four characters, so where the value sits in
    the surrounding stream shifts its encoding — but only in one of three ways.
    Encode it at each of the three alignments, then drop the four characters at
    each end that mix with whatever came before and after. What is left is a run
    that must appear verbatim, wherever the value falls and whatever follows it.
    """
    fragments = []
    for pad in range(3):
        encoded = base64.b64encode(bytes(pad) + raw).decode("ascii")
        core = encoded[4:-4]
        if len(core) >= MIN_REDACTABLE:
            fragments.append(core)
    return fragments


def _encodings(value: str) -> list[str]:
    """The forms one value can take in output, so all of them get scrubbed.

    A command does not have to print a secret verbatim to leak it. `curl -v`
    prints an Authorization header base64'd, a URL-encoded value comes back in a
    query string, hex shows up in log dumps, and anything that round-trips
    through JSON arrives with its slashes escaped. Redacting only the raw form
    catches the careless case and misses every interesting one.

    This is a best effort and is documented as one. A command that encrypts the
    value, or splits it across two lines, defeats it — which is why redaction is
    the second line here and `command_allowed` is the first.
    """
    forms = {value}
    raw = value.encode("utf-8")
    try:
        forms.add(urllib.parse.quote(value, safe=""))
        forms.add(urllib.parse.quote_plus(value))
    except Exception:  # noqa: BLE001 — an unencodable value simply has fewer forms
        pass
    try:
        forms.update(_base64_fragments(raw))
        # Basic auth is `user:pass` base64'd, and the password half is what we
        # hold; the pair is what appears on the wire.
        forms.update(_base64_fragments(b":" + raw))
    except Exception:  # noqa: BLE001
        pass
    try:
        forms.add(raw.hex())
        forms.add(raw.hex().upper())
    except Exception:  # noqa: BLE001
        pass
    try:
        # json.dumps gives us the escaped form plus quotes; drop the quotes.
        forms.add(json.dumps(value)[1:-1])
    except Exception:  # noqa: BLE001
        pass
    return [form for form in forms if len(form) >= MIN_REDACTABLE]


def redactions_for(values: Mapping[str, str]) -> dict[str, bool]:
    """Which of these values redaction can actually cover.

    Returned rather than assumed, because "we scrubbed the output" and "we
    scrubbed the output except the two short ones" are different promises and
    only one of them is true.
    """
    return {name: len(str(value)) >= MIN_REDACTABLE for name, value in values.items()}


def redact(text: str, values: Mapping[str, str]) -> str:
    """Remove every injected value from text, in each form it could take.

    Longest first: if one secret contains another as a substring — which happens
    with a token and the same token carrying a prefix — replacing the short one
    first leaves a mangled fragment of the long one behind rather than removing
    it.
    """
    if not text:
        return text
    swaps: list[tuple[str, str]] = []
    for name, value in values.items():
        value = str(value)
        if len(value) < MIN_REDACTABLE:
            continue
        for form in _encodings(value):
            swaps.append((form, REDACTION.format(name=name)))
    for needle, marker in sorted(swaps, key=lambda pair: len(pair[0]), reverse=True):
        text = text.replace(needle, marker)
    return text


class Scrubber:
    """Redact a stream arriving in chunks, without letting a split hide a value.

    The naive version — redact each chunk as it arrives — fails on the case that
    matters: a secret straddling a read boundary appears in neither chunk, so
    both pass clean and the value lands on the terminal in two halves. A pipe
    hands you 4096 bytes at a time and cares nothing for where a token starts.

    So the tail of each chunk is held back rather than emitted: enough of it that
    any form of any value would still be intact on the next pass. `flush` at end
    of stream releases what is left, which is why it must be called even when the
    child produced nothing.
    """

    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = dict(values)
        longest = 0
        for value in self._values.values():
            for form in _encodings(str(value)):
                longest = max(longest, len(form))
        # One less than the longest form: any match that could still complete is
        # necessarily shorter than this, so holding it back is sufficient and
        # holding back more would only add latency.
        self._hold = max(0, longest - 1)
        self._buffer = ""

    def feed(self, chunk: str) -> str:
        if not self._values:
            return chunk
        self._buffer += chunk
        # Redact the WHOLE buffer, then release all but the tail. Doing it the
        # other way round — cut first, redact the released part — was a real bug
        # and a subtle one: a form straddling the cut had its opening characters
        # emitted before anything looked at them, so it could never match. A
        # 46-character hex form with a 45-character hold-back went out with one
        # character shaved off the front and the rest following it.
        cleaned = redact(self._buffer, self._values)
        if len(cleaned) <= self._hold:
            self._buffer = cleaned
            return ""
        cut = len(cleaned) - self._hold
        ready, self._buffer = cleaned[:cut], cleaned[cut:]
        return ready

    def flush(self) -> str:
        rest, self._buffer = self._buffer, ""
        return redact(rest, self._values)


def _end_process_group(child) -> None:
    """Stop the child and everything it started, then insist.

    Signalling the child alone is not enough: it is usually a launcher, and the
    process actually holding the port is its grandchild. Killing the group is
    the only version of this that ends the thing the caller was waiting on.

    Never the broker's own group — `start_new_session` gives the child its own,
    and this refuses to act if that somehow did not happen, because the failure
    mode there is signalling ourselves.
    """
    group = None
    if os.name != "nt":
        try:
            group = os.getpgid(child.pid)
            if group == os.getpgrp():
                group = None  # not its own group after all; fall back to the child
        except (OSError, AttributeError):
            group = None

    for stage, deadline in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
        try:
            if group is not None:
                os.killpg(group, stage)
            elif stage == signal.SIGTERM:
                child.terminate()
            else:
                child.kill()
        except (OSError, AttributeError, ProcessLookupError):
            return
        try:
            child.wait(timeout=deadline)
            return
        except subprocess.TimeoutExpired:
            continue


def stream(command: Sequence[str], values: Mapping[str, str], *,
           app: str = "", cwd: str = "", extra_env: Mapping[str, str] | None = None,
           grant: str = "", stdout: Any = None, stderr: Any = None,
           caller_present=None, on_child=None) -> dict[str, Any]:
    """Run a command, passing its output through live, with values removed.

    This is what `passbook run` needs and `spawn` cannot give it: a build that
    prints for four minutes should print for four minutes, not sit silent and
    then arrive all at once. Interactivity is preserved by giving the child a
    pty when we have one, so a tool that colours its output or draws a progress
    bar behaves as it does normally.
    """
    argv = [str(part) for part in command if str(part) != ""]
    if not argv:
        return {"ok": False, "error": "no command"}
    token = grant or base64.urlsafe_b64encode(os.urandom(18)).decode("ascii").rstrip("=")
    env = _child_env(values, extra=extra_env, app=app, grant=token)
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    # The token is filtered out of what the command prints, like a key: it is a handle on the keys this run was
    # given, for as long as the service remembers it, and a command that echoes its environment printed it.
    scrubbed = {**values, GRANT_ENV: token}
    scrub_out, scrub_err = Scrubber(scrubbed), Scrubber(scrubbed)

    try:
        child = subprocess.Popen(  # noqa: S603 — argv is a list, never a shell string
            argv, cwd=cwd or None, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            # Its own process group, so that reaping it reaps what it started.
            # Terminating only the direct child left grandchildren running:
            # `run -- sh -c 'sleep 60'` killed the `sh` and the `sleep` was
            # reparented and carried on. A dev server is exactly this shape —
            # node, which runs pnpm, which runs the server that holds the port.
            # Harmless for the terminal, because the broker is the parent here
            # and there is no controlling terminal to detach from.
            start_new_session=(os.name != "nt"),
            preexec_fn=_hardened_child())
    except FileNotFoundError:
        return {"ok": False, "error": f"command not found: {argv[0]}"}
    except PermissionError:
        return {"ok": False, "error": f"not executable: {argv[0]}"}
    except OSError as error:
        return {"ok": False, "error": f"could not run it: {error}"}

    if on_child is not None:
        # The broker keeps a handle so it can end what it started when it goes.
        try:
            on_child(child)
        except Exception:  # noqa: BLE001 — bookkeeping must never fail a run
            pass

    def pump(source, sink, scrubber) -> None:
        try:
            for raw in iter(lambda: source.readline(), b""):
                text = scrubber.feed(raw.decode("utf-8", errors="replace"))
                if text:
                    sink.write(text)
                    sink.flush()
        finally:
            rest = scrubber.flush()
            if rest:
                sink.write(rest)
                sink.flush()

    pumps = [
        threading.Thread(target=pump, args=(child.stdout, out, scrub_out), daemon=True),
        threading.Thread(target=pump, args=(child.stderr, err, scrub_err), daemon=True),
    ]
    for worker in pumps:
        worker.start()

    # The child belongs to the caller that asked for it, so it must not outlive
    # them. `child.wait()` alone meant it did: killing a `passbook run` left the
    # command still running, reparented to the broker, holding whatever port or
    # lock it had. Nothing reaped it and nothing could see it was orphaned —
    # measured with `run -- sleep 120`, which survived its client every time.
    #
    # Detected from the socket rather than from the pumps: a child that prints
    # nothing never triggers a failed write, and a dev server sitting idle is
    # exactly that case.
    if caller_present is None:
        code = child.wait()
    else:
        while True:
            try:
                code = child.wait(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                if caller_present():
                    continue
                _end_process_group(child)
                code = child.wait()
                break
    for worker in pumps:
        worker.join(timeout=5)
    return {"ok": True, "exit_code": code, "grant": token,
            "keys": sorted(values), "redacted": redactions_for(values)}


# ── guarded keys: which commands, which hosts ──────────────────────────────


def _guards(policy: Mapping[str, Any]) -> Mapping[str, Any]:
    guards = policy.get("guards")
    return guards if isinstance(guards, Mapping) else {}


def guarded(policy: Mapping[str, Any]) -> list[str]:
    """Keys with a binding written for them, in name order."""
    return sorted(name for name, rule in _guards(policy).items() if isinstance(rule, Mapping))


def commands_for(key: str, policy: Mapping[str, Any]) -> list[str]:
    rule = _guards(policy).get(key)
    if not isinstance(rule, Mapping):
        return []
    return [str(pattern) for pattern in (rule.get("commands") or []) if str(pattern).strip()]


def destinations_for(key: str, policy: Mapping[str, Any]) -> list[str]:
    """A key's destinations as written: the host lowercased, a method uppercased, a path exactly as it was.

    An entry is lowercased only where case means nothing. A path's case is the server's to decide
    (`/v1/Files` and `/v1/files` can be different things), so lowercasing it, as every entry was before
    paths existed, would quietly make a rule mean something its owner did not write.
    """
    rule = _guards(policy).get(key)
    if not isinstance(rule, Mapping):
        return []
    return [_tidy(str(entry)) for entry in (rule.get("destinations") or []) if str(entry).strip()]


# ── destinations: a host, a domain, or a host and a path ───────────────────
#
# A destination entry is one of:
#
#   api.example.com                          that host, any path, any method
#   .example.com                             that domain and every host under it
#   api.example.com/v1/chat/completions      that host, under that path
#   POST api.example.com/v1/files/*/content  that method only; `*` is one whole segment
#
# A path is a prefix on segment boundaries: `/v1/chat` admits `/v1/chat` and `/v1/chat/x`, never
# `/v1/chatter`. Entries written before paths existed are bare hosts and domains, and they match exactly
# as they always did. A machine running an older PassBook reads a path entry as a host name that no
# request has, so it asks rather than allows, which is the safe way to be wrong.

METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
_HOST_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
# RFC 3986 `pchar`, less `*`, which here stands for one whole segment and nothing else.
_SEGMENT = re.compile(r"[A-Za-z0-9\-._~%!$&'()+,;=:@]+")
_LIKE = "like  POST api.example.com/v1/chat/completions"


def destination_entry(text: Any) -> str:
    """One destination, normalised, or ValueError saying in plain words what is wrong with it.

    The one reader of what an owner writes after `passbook guard KEY --to`, and of what PassBook writes
    when the owner says yes on the request card (`access.set_guard`). A leading `https://` is dropped,
    because that is how a URL is usually copied; anything that would make the entry mean more or less
    than it seems to is refused rather than tidied, because a rule somebody thinks says one thing and
    that matches another is worse than an error: plain http, a query, a fragment, a port other than
    443, a user name, an IP address.
    """
    raw = str(text or "").strip()
    if not raw:
        raise ValueError("That destination is empty. Write a host, like api.example.com.")
    method, rest = "", raw
    words = raw.split()
    if len(words) == 2:
        if words[0].upper() not in METHODS:
            raise ValueError(f"{words[0]!r} is not a method PassBook knows. Use one of "
                             f"{', '.join(METHODS)}, {_LIKE}")
        method, rest = words[0].upper(), words[1]
    elif len(words) > 2:
        raise ValueError(f"{raw!r} has too many parts. Write one destination: an optional method, "
                         f"then the host and path, {_LIKE}")
    lowered = rest.lower()
    if lowered.startswith("http://"):
        raise ValueError(f"{raw!r} is plain http. PassBook sends keys over https only; "
                         "write the host without http://.")
    if lowered.startswith("https://"):
        rest = rest[len("https://"):]
    elif "://" in rest:
        raise ValueError(f"{raw!r} is not an https address. Write the host, like api.example.com.")
    if "?" in rest or "#" in rest:
        raise ValueError(f"{raw!r} has a query or a fragment. A destination is a host and a path, "
                         "without ?… or #….")
    hostpart, slash, path = rest.partition("/")
    if "@" in hostpart:
        raise ValueError(f"{raw!r} has a user name in it. Write the host alone.")
    if hostpart.startswith("[") or hostpart.count(":") > 1:
        raise ValueError(f"{raw!r} is an IP address. A certificate is checked against a name, "
                         "so name the host.")
    if ":" in hostpart:
        hostpart, _, port = hostpart.partition(":")
        if port != "443":
            raise ValueError(f"{raw!r} names port {port or '(none)'}. Only https's own port, 443, "
                             "is allowed; leave the port off.")
    host = hostpart.lower().lstrip("*")
    name = host[1:] if host.startswith(".") else host
    if not name or len(name) > 253 or not _HOST_NAME.fullmatch(name):
        raise ValueError(f"{raw!r} does not name a host. Write one like api.example.com, "
                         "or .example.com for a domain and everything under it.")
    if re.fullmatch(r"[0-9.]+", name):
        raise ValueError(f"{raw!r} is an IP address. A certificate is checked against a name, "
                         "so name the host.")
    if host.startswith(".") and "." not in name:
        raise ValueError(f"{raw!r} would cover every host under a top-level domain. "
                         "Name the domain, like .example.com.")
    segments = path.split("/") if slash else []
    while segments and segments[-1] == "":
        segments.pop()
    for segment in segments:
        if segment == "*":
            continue
        if segment == "":
            raise ValueError(f"{raw!r} has an empty path segment (//). Write the path once, "
                             "like /v1/chat/completions.")
        if segment in (".", ".."):
            raise ValueError(f"{raw!r} has a . or .. in its path. Write the path as the server "
                             "sees it, like /v1/files.")
        if "*" in segment:
            raise ValueError(f"{raw!r} has a * inside a segment. A * stands for one whole segment, "
                             "like /v1/files/*/content.")
        if not _SEGMENT.fullmatch(segment):
            raise ValueError(f"{raw!r} has {segment!r} in its path, which PassBook cannot match. "
                             "Write the path as it appears in the address, percent-encoded.")
    return (f"{method} " if method else "") + host + ("/" + "/".join(segments) if segments else "")


def _tidy(entry: str) -> str:
    """A stored entry as `destinations_for` gives it: what an entry written before paths read as (all
    lowercase), and a newer one with its path's case kept. Never validates: a stored entry that is not a
    form PassBook writes is read as the host it names, which no request has, and so never matches."""
    text = entry.strip()
    words = text.split()
    if len(words) == 2 and words[0].upper() in METHODS:
        host, slash, path = words[1].partition("/")
        return f"{words[0].upper()} {host.lower()}{slash}{path}"
    host, slash, path = text.partition("/")
    return f"{host.lower()}{slash}{path}"


def _entry_parts(entry: str) -> tuple[str, str, list[str]]:
    """(method, host, path segments) of a stored entry. "" is any method; no segments, the whole host."""
    words = entry.split()
    method, rest = "", entry
    if len(words) == 2 and words[0].upper() in METHODS:
        method, rest = words[0].upper(), words[1]
    host, slash, path = rest.partition("/")
    # Trailing empties are not trimmed: an entry PassBook did not write is never read as wider than it was.
    return method, host.lower(), (path.split("/") if slash else [])


def _request_segments(path: str) -> list[str] | None:
    """A request path's segments, decoded, or None when it cannot be held to a path rule.

    A `..` (or a `%2e%2e`, or a `%2F` inside a segment) is how `/v1/chat/../../admin/keys` gets past a
    rule for `/v1/chat`: the server resolves what a plain prefix check would not. No such path matches a
    path rule; a host-only rule is not affected.
    """
    if not path:
        return []
    segments = [urllib.parse.unquote(segment) for segment in path.split("/")[1:]]
    if any(segment in (".", "..") or "/" in segment or "\\" in segment for segment in segments):
        return None
    return segments


def _host_within(allowed: str, host: str) -> bool:
    # A leading dot means "this domain and anything under it"; anything else is the exact host.
    # Subdomain wildcards are the common real need and `*.example.com` would collide with command globs.
    if allowed.startswith("."):
        return host == allowed[1:] or host.endswith(allowed)
    return host == allowed


def _admits(entry: str, host: str, method: str | None, segments: list[str] | None) -> bool:
    want_method, want_host, want = _entry_parts(entry)
    if not _host_within(want_host, host):
        return False
    if want_method and want_method != method:
        return False  # an unknown method never proves to be the one a rule names
    if not want:
        return True
    if segments is None or len(segments) < len(want):
        return False
    for rule, got in zip(want, segments):
        if not got or not rule:
            return False
        if rule != "*" and urllib.parse.unquote(rule) != got:
            return False
    return True


def path_limited(key: str, host: str, policy: Mapping[str, Any]) -> bool:
    """Does this key have an entry for this host that names a path or a method?

    Then its owner has been deciding this host one endpoint at a time, and a yes on the request card is
    saved the same way (passbook_broker `_send_allowed`) rather than as the whole host.
    """
    for entry in destinations_for(key, policy):
        method, want_host, segments = _entry_parts(entry)
        if (method or segments) and _host_within(want_host, str(host).lower()):
            return True
    return False


_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _id_like(segment: str) -> bool:
    """A segment that names one thing rather than a kind of thing: a UUID, a number, or six or more
    characters with a digit in them (`file-abc123`, `cus_9Xk2`). `v1` and `chat` are kept."""
    return bool(_UUID.fullmatch(segment) or re.fullmatch(r"[0-9]+", segment)
                or (len(segment) >= 6 and re.search(r"[0-9]", segment))
                or "{{" in segment or "*" in segment)


def path_template(path: str) -> str:
    """A path with the segments that name one thing replaced by `*`: `/v1/files/file-abc123/content`
    is `/v1/files/*/content`. "" for no path. A trailing slash is dropped."""
    segments = str(path or "").split("/")[1:] if str(path or "").startswith("/") else str(path or "").split("/")
    while segments and segments[-1] == "":
        segments.pop()
    return "/" + "/".join("*" if _id_like(segment) else segment for segment in segments) if segments else ""


def destination_template(url: str) -> str:
    """A URL as a rule for the same endpoint: scheme, host, path template, and the query's names with
    every value `*`. "" when the URL cannot be read, and a caller then matches it exactly.

    What a managed grant for more than one use is kept against (passbook_managed_use `_covering_grant`), so
    a yes to reading /v1/files/file-abc123 covers /v1/files/file-def456 and not /v1/files.
    """
    try:
        parsed = urllib.parse.urlsplit(str(url))
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return ""
    if not host or not parsed.scheme:
        return ""
    where = host + (f":{port}" if port and port != 443 else "")
    names = sorted(f"{urllib.parse.quote(name, safe='')}=*"
                   for name, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    return (f"{parsed.scheme.lower()}://{where}{path_template(parsed.path)}"
            + (f"?{'&'.join(names)}" if names else ""))


# Path segments that, in a request that changes something, usually mean it makes or changes a credential,
# moves money, or changes who has access. A deliberately broad heuristic, matched against whole segments
# without regard to case: its mistakes only cost an extra question on the request card (a request it
# names is asked about every time, and a yes to it is never kept), so it errs wide. Reads (GET, HEAD)
# are never risky.
RISKY_SEGMENTS: dict[str, str] = {
    **dict.fromkeys(("api_keys", "api-keys", "apikeys", "admin_api_keys", "admin-api-keys", "keys",
                     "tokens", "access_tokens", "access-tokens", "credentials"),
                    "creates or changes API keys"),
    **dict.fromkeys(("secrets", "webhooks", "hooks"), "changes webhooks or secrets"),
    **dict.fromkeys(("members", "invites", "invitations", "users", "collaborators",
                     "service_accounts", "service-accounts"), "changes members or access"),
    **dict.fromkeys(("billing", "payment_methods", "payment-methods", "payouts", "transfers"),
                    "moves money"),
}


def risky_endpoint(method: str | None, url: str) -> str:
    """A short plain reason this request is worth asking about every time, or "" when it is not."""
    import passbook_aws
    if passbook_aws.sensitive(url):
        return passbook_aws.sensitive(url)  # whatever the method: one AWS address answers for all its actions
    if str(method or "").upper() in ("GET", "HEAD"):
        return ""
    try:
        path = urllib.parse.urlsplit(str(url)).path
    except ValueError:
        return ""
    for segment in path.split("/"):
        reason = RISKY_SEGMENTS.get(urllib.parse.unquote(segment).lower())
        if reason:
            return reason
    return ""


def _matches(pattern: str, text: str) -> bool:
    """Glob matching, anchored, case-sensitive for commands.

    `fnmatch` is tempting and wrong here: it treats `[...]` as a character class,
    so a pattern containing a bracket — common in real argv — silently means
    something else. Building the regex explicitly keeps `*` and `?` as the only
    metacharacters, which is what someone writing a command binding expects.
    """
    out = []
    for char in pattern:
        if char == "*":
            out.append(".*")
        elif char == "?":
            out.append(".")
        else:
            out.append(re.escape(char))
    return re.fullmatch("".join(out), text) is not None


def command_allowed(key: str, command: Sequence[str], policy: Mapping[str, Any]) -> dict[str, Any]:
    """May this key be injected into this command?

    An unguarded key may go anywhere: that is what unguarded means, and saying
    so here keeps the decision in one place rather than spread across callers.

    A command its guard does not name is a question for the key's owner, as a
    host is in `host_allowed`: the refusal carries `askable` and the command's
    `line`, and the broker asks in PassBook whether the key may go into it.
    Liam, 2026-12-11, after a guarded Cloudflare key was refused to a script
    with no way to say yes: "u cant just prompt my passbook asking me to
    approve like all the other keys". An empty command is not askable.
    """
    patterns = commands_for(key, policy)
    if not patterns:
        return {"allowed": True, "why": "not guarded"}
    line = " ".join(str(part) for part in command)
    for pattern in patterns:
        if _matches(pattern, line):
            return {"allowed": True, "why": f"matches {pattern!r}"}
    return {"allowed": False, "askable": bool(line.strip()), "line": line,
            "why": f"{key} is guarded and this command is not one of its "
                   f"{len(patterns)} allowed pattern(s)"}


def host_allowed(key: str, url: str, policy: Mapping[str, Any], method: str | None = None) -> dict[str, Any]:
    """May this key be sent to this URL's host (and, where its entry names one, path and method)?

    Unlike commands, an unguarded key is refused here. A proxy sends the value
    *out*, to a host the caller named, and redaction cannot help with that — so
    a key with nobody having said where it may go does not go anywhere. This is
    the one place the default is closed, and it is closed because an open one
    would be an exfiltration primitive with a friendly name.

    Closed is not the same as a dead end. A refusal that only its owner's yes
    could lift carries `askable` and the `host`, and the broker turns it into a
    question in PassBook ("send KEY to HOST?") instead of a command for the
    owner to type. Liam, 2026-12-05, after an agent stopped at this refusal:
    "I don't want these blockers." A URL that names no host is not askable:
    there is nothing for anyone to say yes to.

    An entry that names a path or a method (`POST api.example.com/v1/chat`) admits only requests under that
    path, with that method; `method` is the request's, and a rule naming a method never admits a request
    whose method was not given. Entries that name only a host or a domain match as they always have.
    """
    hosts = destinations_for(key, policy)
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return {"allowed": False, "why": "that URL cannot be parsed"}
    host = (parsed.hostname or "").lower()
    if not host:
        return {"allowed": False, "why": "that URL names no host"}
    if not hosts:
        return {"allowed": False, "askable": True, "host": host,
                "why": f"{key} has not been allowed to go to {host} (or anywhere yet); "
                       f"its owner can allow it in PassBook, or:  passbook guard {key} --to {host}"}
    verb = str(method).upper() if method else None
    segments = _request_segments(parsed.path)
    for allowed in hosts:
        if not _admits(allowed, host, verb, segments):
            continue
        if " " in allowed or "/" in allowed:
            return {"allowed": True, "why": f"matches {allowed}"}
        return {"allowed": True, "why": f"within {allowed}" if allowed.startswith(".") else f"is {allowed}"}
    narrower = [entry for entry in hosts if _host_within(_entry_parts(entry)[1], host)]
    if narrower:
        return {"allowed": False, "askable": True, "host": host,
                "why": f"{key} may go to {host} only as {', '.join(narrower)}; "
                       f"{verb or 'this request'} {parsed.path or '/'} is not one of them"}
    return {"allowed": False, "askable": True, "host": host,
            "why": f"{key} may not be sent to {host}; allowed: {', '.join(hosts)}"}


# Words in a key's name that say what it is, not whose it is.
_NAME_NOISE = frozenset({
    "API", "KEY", "KEYS", "TOKEN", "TOKENS", "SECRET", "SECRETS", "ACCESS", "AUTH", "PRIVATE",
    "PUBLIC", "CLIENT", "ID", "URL", "HOST", "PASSWORD", "PASS", "USER", "USERNAME", "WEBHOOK",
    "SIGNING", "BEARER", "LIVE", "TEST", "PROD", "DEV", "STAGING", "MAIN", "DEFAULT", "HIVE",
    "HIVEMINDOS", "HMOS", "NEW", "OLD", "BROWSER", "SERVER", "AGENT", "AGENTS",
})


# The second-level names under a country's domain that are not anybody's own name (example.co.uk).
_SHARED_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "gov", "ac", "edu", "ne", "or", "go"})


def _site_name(host: str) -> str:
    """The label a host's owner chose: "alchemy" in base-mainnet.g.alchemy.com, "example" in api.example.co.uk."""
    labels = [label for label in str(host).lower().strip(".").split(".") if label]
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SHARED_SECOND_LEVEL:
        return labels[-3]
    return labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")


def name_matches_host(key: str, host: str) -> str:
    """The word in a key's name that its destination's site name also carries, or "".

    A question about sending ALCHEMY_API_KEY to base-mainnet.g.alchemy.com is
    routine; the same key bound for collect.example is how a key gets stolen,
    and the card has to say so where the owner will see it. Nothing knows every
    service's hosts, but a key's name almost always names its vendor, and the
    vendor owns its domain. Only the domain's own name counts: anyone can make
    alchemy.collect.example, so a label to its left proves nothing. A miss is a
    warning, not a refusal: the owner decides, with the mismatch in front of
    them, and a vendor whose domain is not its name (googleapis.com) is warned
    about too, which costs a second look and nothing else.
    """
    site = _site_name(host)
    names = {site, *site.split("-")} - {""}
    for word in str(key).upper().replace("-", "_").split("_"):
        if len(word) < 3 or word in _NAME_NOISE:
            continue
        if word.lower() in names:
            return word
    return ""


# ── spawning ───────────────────────────────────────────────────────────────



# ── pins ───────────────────────────────────────────────────────────────────
#
# `command_allowed` asks whether a key may go into a command that LOOKS like
# this. A pattern matches text, so `deploy-tool *` keeps matching after
# `deploy-tool` has been replaced by different code — which is the supply-chain
# case, and the one a pattern cannot see. A pin compares what the program IS.
#
# Storage lives in `passbook_access`; the matching is here, with the others.


def pin_for(app: str, policy: Mapping[str, Any]) -> dict[str, Any]:
    """This app's pin as `passbook_access` wrote it. Empty means never pinned."""
    pins = policy.get("pins")
    entry = pins.get(str(app).strip()) if isinstance(pins, Mapping) else None
    if not isinstance(entry, Mapping):
        return {}
    return {"mode": str(entry.get("mode") or "off").lower(),
            "identities": [str(i) for i in (entry.get("identities") or []) if str(i)]}


def identity_allowed(app: str, command: Sequence[str], policy: Mapping[str, Any], *,
                     cwd: str = "", path: str = "") -> dict[str, Any]:
    """Is this the code this app was approved to run?

    Open when there is no pin, closed on anything a pin cannot resolve. Those
    two defaults look inconsistent and are not: an app nobody has pinned has
    made no claim to check, while an app whose owner turned pinning ON and then
    asked to run something unidentifiable is the exact case the setting was
    turned on for. It is `command_allowed`'s default before the owner opts in
    and `host_allowed`'s after — the same rule both of those follow, which is
    that silence means "no policy" and a policy that cannot be evaluated means
    "no".
    """
    pin = pin_for(app, policy)
    if pin.get("mode") != "pinned":
        return {"allowed": True, "why": "not pinned", "identity": {}}

    try:
        import passbook_identity
    except ImportError:
        # Refusing beats ignoring. The owner turned this on explicitly, and a
        # missing module silently reverting that would be the same failure as a
        # policy writer dropping a section it did not recognise.
        return {"allowed": False, "identity": {},
                "why": f"{app} is pinned but identification is not installed on this "
                       f"machine; passbook pin {app} --off to stop enforcing it"}

    record = passbook_identity.identify(command, cwd=cwd, path=path)
    trusted = set(pin["identities"])

    if record["status"] == "ambiguous":
        return {"allowed": False, "identity": record,
                "why": f"{app} is pinned, and {record['reason']}. Inline code cannot "
                       f"be pinned; put it in a file and pin that."}
    if record["status"] != "identified":
        return {"allowed": False, "identity": record,
                "why": f"{app} is pinned and this command could not be identified: "
                       f"{record['reason']}"}

    brought = set(record["identities"])
    if brought <= trusted:
        return {"allowed": True, "identity": record,
                "why": f"pinned: {passbook_identity.describe(record)}"}

    new = sorted(brought - trusted)
    return {"allowed": False, "identity": record,
            "why": f"{app} is pinned and this is not the code that was pinned. "
                   f"Changed or new: {', '.join(new)}. "
                   f"If this change is expected:  passbook pin {app} -- <command>"}


def _child_env(values: Mapping[str, str], *, extra: Mapping[str, str] | None,
               app: str, grant: str, base: Mapping[str, str] | None = None) -> dict[str, str]:
    """The environment the child gets: a real one, plus exactly its keys.

    The broker's own environment is the base because the child needs a working
    PATH, HOME and locale to be a usable process at all. Anything PassBook uses
    to find or open a store is stripped: a child holding a grant must not also
    be able to re-derive the store for itself, and inheriting `HIVE_ENV_FILES`
    would let it do exactly that.
    """
    env = dict(os.environ if base is None else base)
    for name in ("HIVE_ENV_FILES", "PASSBOOK_STORE", "PASSBOOK_ROOT", GRANT_ENV, GRANT_ISSUED_ENV):
        env.pop(name, None)
    for name, value in (extra or {}).items():
        # Caller-supplied environment is ordinary configuration — a port, a
        # log level. It is applied before the credentials so it can never
        # overwrite one, which would otherwise be a way to have the child print
        # a value of the caller's choosing under a trusted name.
        env[str(name)] = str(value)
    env.update({str(name): str(value) for name, value in values.items()})
    env[GRANT_ENV] = grant
    # Full precision: rounding up would date the grant after a write that
    # landed just behind it, and that write's value would pass for current.
    env[GRANT_ISSUED_ENV] = repr(time.time())
    if app:
        env["PASSBOOK_APP"] = app
    return env


def _hardened_child():
    """The `preexec_fn` that makes a spawned child refuse debuggers.

    The child is what actually holds the credential — in its environment, for
    as long as it runs — so hardening the broker and not its children would
    protect the data key and leave the secret sitting in the open. The flag
    survives `exec`, which is what lets this work on a binary that has never
    heard of PassBook.

    None on a platform that cannot do it, because `preexec_fn` must be None
    rather than a no-op there: it is unsupported on Windows and passing any
    callable raises before the command ever runs.
    """
    if os.name == "nt":
        return None
    try:
        import passbook_harden

        return passbook_harden.preexec if passbook_harden.available() else None
    except ImportError:
        return None


def spawn(command: Sequence[str], values: Mapping[str, str], *,
          app: str = "", cwd: str = "", extra_env: Mapping[str, str] | None = None,
          timeout: float = DEFAULT_TIMEOUT, detach: bool = False,
          grant: str = "", base_env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Run a command holding these values, and return output that does not.

    The caller gets an exit code and streams. It does not get an environment, a
    value, or a way to ask for one: the child's `PASSBOOK_GRANT` is what lets
    the child serve itself from its own environment, and it is minted here
    rather than accepted from outside.
    """
    argv = [str(part) for part in command if str(part) != ""]
    if not argv:
        return {"ok": False, "error": "no command"}
    token = grant or base64.urlsafe_b64encode(os.urandom(18)).decode("ascii").rstrip("=")
    env = _child_env(values, extra=extra_env, app=app, grant=token, base=base_env)
    where = cwd or None
    if where and not Path(where).is_dir():
        return {"ok": False, "error": f"no such directory: {where}"}

    started = time.time()
    try:
        if detach:
            # Long-running things — a dev server, a daemon — outlive the socket
            # request that asked for them. The caller gets a pid and nothing
            # else; its output is the child's own business from here.
            child = subprocess.Popen(  # noqa: S603 — argv is a list, never a shell string
                argv, cwd=where, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True, preexec_fn=_hardened_child())
            return {"ok": True, "detached": True, "pid": child.pid,
                    "grant": token, "keys": sorted(values), "seconds": 0.0}
        done = subprocess.run(  # noqa: S603 — argv is a list, never a shell string
            argv, cwd=where, env=env, capture_output=True, text=True,
            timeout=timeout, errors="replace", preexec_fn=_hardened_child())
    except FileNotFoundError:
        return {"ok": False, "error": f"command not found: {argv[0]}"}
    except PermissionError:
        return {"ok": False, "error": f"not executable: {argv[0]}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timed out after {timeout:.0f}s", "timeout": True}
    except OSError as error:
        return {"ok": False, "error": f"could not run it: {error}"}

    # The token too: it is a handle on these keys (see `stream`).
    out = redact(done.stdout or "", {**values, GRANT_ENV: token})
    err = redact(done.stderr or "", {**values, GRANT_ENV: token})
    clipped = len(out) > MAX_OUTPUT or len(err) > MAX_OUTPUT
    return {
        "ok": True,
        "exit_code": done.returncode,
        "stdout": out[:MAX_OUTPUT],
        "stderr": err[:MAX_OUTPUT],
        "truncated": clipped,
        "keys": sorted(values),
        "redacted": redactions_for(values),
        "seconds": round(time.time() - started, 3),
    }


# ── proxying ───────────────────────────────────────────────────────────────

# `{{KEY}}` in a header or body is replaced by that key's value. Doubled braces
# because single ones collide with every templating language a caller might
# already have run over the same string.
_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def _fill(text: str, values: Mapping[str, str]) -> tuple[str, list[str]]:
    """Substitute placeholders, reporting which keys were actually used."""
    used: list[str] = []

    def swap(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in values:
            used.append(name)
            return str(values[name])
        return match.group(0)

    return _PLACEHOLDER.sub(swap, text), used


def placeholders(*texts: str) -> list[str]:
    """Every key name a caller referenced, so it can be checked before use."""
    found: list[str] = []
    for text in texts:
        found.extend(_PLACEHOLDER.findall(text or ""))
    return sorted(set(found))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer for the caller, never an instruction to us.

    The standard opener follows a 3xx and sends the same headers to wherever it
    points, `Authorization` included, on any host and down to plain http. A key
    is bound to the hosts its owner named (`host_allowed`), and that check is
    made on the address the caller gave. Following a redirect would send the key
    to an address nobody checked: any allowed host with a redirect on it would
    carry the key to whichever host it names.

    So the redirect is not followed. Declining it makes the opener raise the
    3xx as an `HTTPError`, which `proxy` already returns as a status with its
    headers, `Location` among them. The caller may ask again for that address,
    and that request is decided on its own host. The same rule the capture
    proxy keeps (docs/SPEC.md, "Standing in for a credential", rule 7).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_OPENER: urllib.request.OpenerDirector | None = None


def _send(request: urllib.request.Request, timeout: float):
    """Open one request without following a redirect. The seam the tests replace."""
    global _OPENER
    if _OPENER is None:
        _OPENER = urllib.request.build_opener(_NoRedirect)
    return _OPENER.open(request, timeout=timeout)  # noqa: S310 — the caller checked the scheme


def proxy(spec: Mapping[str, Any], values: Mapping[str, str], *,
          timeout: float = 30.0) -> dict[str, Any]:
    """Make one HTTP request with credentials filled in, and return the reply.

    The strongest form of use-without-reveal: the value is never in an
    environment, never in an argv, and never in a file. It exists in this
    process for the length of one request.

    The response is redacted too. An API that echoes your key back — and several
    do, in an error message about it — would otherwise hand it straight to the
    caller through the reply body.

    A redirect comes back as its 3xx status and is not followed (`_NoRedirect`).
    """
    url = str(spec.get("url") or "").strip()
    if not url:
        return {"ok": False, "error": "no url"}
    scheme = urllib.parse.urlparse(url).scheme.lower()
    if scheme != "https":
        # A credential on a cleartext connection is a credential given away, and
        # a proxy that allowed it would be handing out the value with extra
        # steps. `http` to localhost is the one case with a real argument for
        # it, and it is not enough of one to open the hole.
        return {"ok": False, "error": "only https destinations are allowed"}

    method = str(spec.get("method") or "GET").upper()
    headers_in = spec.get("headers") if isinstance(spec.get("headers"), Mapping) else {}
    body_in = spec.get("body")
    body_text = "" if body_in is None else (
        body_in if isinstance(body_in, str) else json.dumps(body_in))

    import passbook_aws
    aws = passbook_aws.asked(headers_in)
    used: list[str] = list(filter(None, passbook_aws.names(headers_in))) if (
        aws and not passbook_aws.problem(url, headers_in)) else []
    headers: dict[str, str] = {}
    for name, raw in headers_in.items():
        if aws and str(name).lower() == "authorization":
            continue
        filled, hit = _fill(str(raw), values)
        headers[str(name)] = filled
        used.extend(hit)
    body_filled, hit = _fill(body_text, values)
    used.extend(hit)
    url_filled, hit = _fill(url, values)
    used.extend(hit)

    # A request says who it is: Cloudflare turns urllib's default client name away at its edge (403, "error code:
    # 1010") before the service is reached. One that names its own client keeps it. (passbook_managed_http.py too.)
    if not any(name.lower() == "user-agent" for name in headers):
        headers["User-Agent"] = "PassBook"

    data = body_filled.encode("utf-8") if body_filled else None
    secrets = dict(values)
    if aws:
        data = passbook_aws.ready(method, headers, data)
        try:
            url_filled, headers, secrets["AWS_SIGNATURE"] = passbook_aws.sign(
                method, url, headers, data, values, template=headers_in)
        except (KeyError, ValueError) as error:
            return {"ok": False, "error": str(error) if isinstance(error, ValueError) else passbook_aws.HOW}
    request = urllib.request.Request(  # noqa: S310 — scheme is checked above
        url_filled, method=method, headers=headers, data=data)
    try:
        with _send(request, timeout) as answer:
            status = answer.status
            payload = answer.read(MAX_OUTPUT + 1)
            got = dict(answer.headers)
    except urllib.error.HTTPError as error:
        status = error.code
        payload = error.read(MAX_OUTPUT + 1)
        got = dict(error.headers or {})
    except urllib.error.URLError as error:
        return {"ok": False, "error": f"could not reach it: {error.reason}"}
    except (OSError, ValueError) as error:
        return {"ok": False, "error": f"request failed: {error}"}

    text = payload.decode("utf-8", errors="replace")
    return {
        "ok": True,
        "status": status,
        "headers": {name: redact(str(value), secrets) for name, value in got.items()},
        "body": redact(text, secrets)[:MAX_OUTPUT],
        "truncated": len(payload) > MAX_OUTPUT,
        "used": sorted(set(used)),
        "redacted": redactions_for(values),
    }
