# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Pushing a guarded key from a store whose reads are open and whose owner is signed in.

A guarded key is left out of a plain read whatever the reads mode, so `push` could not read it, never asked the
broker for it, and answered "encrypted and the vault is shut. Sign in to push it" to an owner who was signed in
(2026-12-02, a Cloudflare release token pushed to a GitHub environment). Now a push of a guarded key goes through
the broker, so the guard decides: refused with the one command that allows this push, or pushed once it is allowed.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_passbook_push_sealed import OLD, _clean, machine  # noqa: E402,F401
import passbook_broker  # noqa: E402

from _platform import broker_marker, needs_a_posix_shell  # noqa: E402

pytestmark = [broker_marker(), needs_a_posix_shell]


def _open_reads():
    policy = passbook_broker.read_policy()
    policy["reads"] = "open"
    passbook_broker.write_policy(policy)


def test_a_guarded_key_is_refused_by_its_guard_not_by_a_shut_vault(machine):
    home, run, landed = machine
    _open_reads()
    guarded = run(["guard", "API_KEY", "--into", "deploy-edge *"])
    assert guarded.returncode == 0, guarded.stderr + guarded.stdout

    pushed = run(["push", "API_KEY", "--to", "wrangler:edge"])
    said = pushed.stdout + pushed.stderr
    assert pushed.returncode != 0
    assert "vault is shut" not in said, said
    assert "API_KEY is guarded" in said, said
    assert "passbook guard API_KEY --into" in said and "push API_KEY --to wrangler:edge" in said, said
    assert not (landed / "wrangler-edge").exists()
    _clean(pushed)


def test_a_guarded_key_pushes_once_its_owner_allows_that_push(machine):
    home, run, landed = machine
    _open_reads()
    refused = run(["push", "API_KEY", "--to", "wrangler:edge"])  # unguarded: goes out as before
    assert refused.returncode == 0, refused.stderr + refused.stdout
    (landed / "wrangler-edge").unlink()

    run(["guard", "API_KEY", "--into", "deploy-edge *"])
    first = run(["push", "API_KEY", "--to", "wrangler:edge"])
    allow = next(line for line in (first.stdout + first.stderr).splitlines() if "passbook guard API_KEY --into" in line)
    pattern = allow.split("--into", 1)[1].strip()
    import shlex
    added = run(["guard", "API_KEY", "--into", shlex.split(pattern)[0]])
    assert added.returncode == 0, added.stderr + added.stdout

    pushed = run(["push", "API_KEY", "--to", "wrangler:edge"])
    assert pushed.returncode == 0, pushed.stderr + pushed.stdout
    assert (landed / "wrangler-edge").read_text() == OLD
    other = run(["push", "API_KEY", "--to", "wrangler:other"])
    assert other.returncode != 0 and not (landed / "wrangler-other").exists(), "the allowance is this push only"
    _clean(first, pushed, other)
