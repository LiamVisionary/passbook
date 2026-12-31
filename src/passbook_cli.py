# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""PassBook on the command line.

One store per machine, shared by every app that speaks PassBook. This is the
same store the library reads, so `passbook-check FOO` and an app's own lookup
of FOO always agree — there is no second source of truth to drift from.

On a machine running HivemindOS the store is the hive env, and these commands
are interchangeable with `hive-env-check` / `hive-env-add` / `hive-env-run`.
The difference is that these work on a machine that has no HivemindOS at all,
which is the point of the standard.

Invoked either way:

    passbook check OPENAI_API_KEY
    passbook-check OPENAI_API_KEY

The hyphenated forms are generated shims, or console scripts when PassBook is
installed as a package; either way the name it was called by picks the
subcommand.

No command in here prints a credential. `check` reports set, locked or
missing — three answers, because a sealed store makes two of them a lie —
`list` reports names, and `run` hands values to a child process without ever
putting them on a terminal or in the ledger.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import platform
import plistlib
import re
import shlex
import shutil
import subprocess
import socket
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterable, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))

from passbook_prompt import hidden_input
import passbook  # noqa: E402

# `passbook-check` and friends are symlinks to this file. Dispatching on the
# invoked name is what lets one implementation serve both spellings without a
# wrapper script per command going stale.
# Names that do not match their verb one for one.
ALIAS_SYNONYMS = {"passbook-set": "add", "passbook-delete": "remove"}

_ALIASES: dict[str, str] | None = None


def aliases() -> dict[str, str]:
    """Every `passbook-<verb>` name, derived from the parser itself.

    This used to be a hand-written dict, and it went stale: the help text
    promised "every subcommand is also available hyphenated" while thirteen of
    them were not — `unseal`, `signin` and `secure` among them, so the documented
    way to reach the rollback did not exist. Deriving it means a new verb is
    hyphenated the moment somebody adds one.
    """
    global _ALIASES
    if _ALIASES is None:
        subcommands = next(
            action.choices for action in build_parser()._actions
            if getattr(action, "choices", None)
        )
        _ALIASES = {f"passbook-{verb}": verb for verb in subcommands}
        _ALIASES.update(ALIAS_SYNONYMS)
    return _ALIASES


def _fail(message: str, remedy: str = "") -> int:
    # stdout is block-buffered when piped while stderr is not, so without this
    # the error lands above the lines it is explaining.
    sys.stdout.flush()
    print(message, file=sys.stderr)
    if remedy:
        print(remedy, file=sys.stderr)
    return 1


def _use_broker_for_sealed_values(app: str, reason: str, only: Iterable[str] = ()) -> set[str]:
    """Let this process read a sealed store by asking the broker to open it.

    The data key stays inside the broker; what comes back are values it decided
    this caller may have, and every one of them lands in the ledger. So this is
    not a way around the vault — it is the way through it, for the commands
    whose whole job is to hand credentials to something else.

    `request()` is the door an app should use directly. This exists for `run`,
    which has to fill an environment for a program that has never heard of
    PassBook and cannot be rewritten to ask.
    """
    # Which names the broker opened: it records those reads itself, so `run`
    # records only the rest (see `_record_run_reads`).
    brokered: set[str] = set()
    settled: set[str] = set()
    try:
        import passbook_broker
    except ImportError:
        return brokered

    wanted = set(only)

    def unseal(values: dict[str, str]) -> dict[str, str]:
        # With `--only`, ask for those keys and no others: the rest would be
        # dropped before the child saw them, but the broker would still have
        # opened them — and recorded a read — for a command that never asked.
        # A key its owner has just said no to (or left unanswered) stays shut for the rest of this command: the
        # next file that holds it, or the next read of this one, must not put the same card back up.
        sealed = [name for name, value in values.items()
                  if str(value).startswith("hive-sealed:") and (not wanted or name in wanted)
                  and name not in settled]
        if not sealed:
            return values
        brokered.update(sealed)
        granted = passbook_broker.request_through_broker(sealed, app=app, reason=reason) or {}
        settled.update(name for name in passbook_broker.owner_said(sealed) if name not in granted)
        opened = {name: value for name, value in values.items()
                  if not str(value).startswith("hive-sealed:")}
        opened.update(granted)
        return opened

    passbook.set_unsealer(unseal)
    return brokered


def _store_values() -> dict[str, str]:
    """Everything the store holds, for a child process. Never for a terminal."""
    return passbook.load()


def caller(default: str, args: argparse.Namespace | None = None) -> str:
    """Who is asking, in the order the answer should be trusted.

    Every access decision this project makes — audiences, per-app modes,
    projects — is keyed on this name, and until now only `passbook get` could
    be told it. `run` is the command an agent actually uses to get an
    environment, and it always called itself `passbook-run`, so no policy could
    ever name the agent behind it and every agent on a machine was one
    indistinguishable row in the record.

      1. `--app`, which is this call, said on purpose.
      2. `PASSBOOK_APP`, which is this process tree. An agent harness sets it
         once and everything it spawns is attributed without threading a flag
         through code it does not own — including whatever `run` execs, since
         the child inherits the environment.
      3. the command's own name, which means you, at a terminal.

    It is a claim in every case, exactly as an agent's MCP name is. It decides
    policy and fills the record; it is not a password, and a process that can
    set an environment variable could equally pass a flag.
    """
    said = str(getattr(args, "app", "") or "").strip()
    if said:
        return said
    ambient = os.environ.get("PASSBOOK_APP", "").strip()
    return ambient or default


# ── commands ───────────────────────────────────────────────────────────────


def cmd_check(args: argparse.Namespace) -> int:
    """Presence, never contents. Three answers, because there are three.

    This used to have two — set or missing — and a sealed store made it lie. A
    key that was present, encrypted and perfectly readable through the broker
    reported `missing`, and then advised `passbook-add`, which would have
    overwritten a working credential with whatever the reader pasted. Being
    wrong is bad; being wrong while recommending the destructive fix is worse.

    So: **set** is readable here and now, **locked** is in the store but shut,
    and **missing** is genuinely absent. Each gets the remedy that matches, and
    only one of them is `add`.

    And it asks nobody. It used to open every sealed value in the store to answer
    for one name, so an agent's `passbook check OPENAI_API_KEY` reached its owner
    as "presence check wants to use 582 keys" (Liam, 2026-11-30: "why do my agents
    often request all my keys instead of just what they need?"). Now it opens only
    the keys it names, and a key that would wait on its owner is reported from its
    name alone: the question belongs to the command that uses it.
    """
    app = caller("passbook-check", args)
    import passbook_broker
    passbook_broker.forget_owner_said()
    held = set(passbook.key_names())
    asks = _would_ask([k for k in args.keys if k in held], app)
    opening = [k for k in args.keys if k in held and k not in asks]
    if opening:  # an empty list would mean every key in the store
        _use_broker_for_sealed_values(app, "presence check", opening)
    values = _store_values()

    refused = _refusals([k for k in args.keys if k in held and k not in asks], app)
    refused.update({key: _OWNER_WORDS[reason] for key, reason in passbook_broker.owner_said(args.keys).items()
                    if reason == "managed-connection-required"})
    missing, locked, sealed_off, unavailable = [], [], [], []
    transport = None
    for key in args.keys:
        value = values.get(key, "")
        if key in asks:
            if not args.quiet:
                print(f"{key}: set; its owner is asked before each use")
                _print_account(key)
        elif value and key not in refused:
            detail = f" ({len(value)} chars)" if args.length else ""
            if not args.quiet:
                print(f"{key}: set{detail}")
                _print_account(key)
        elif key in refused:
            if not args.quiet:
                print(f"{key}: refused — {refused[key]}")
        elif key in held and _sealed_refusal([key]):
            # A fifth answer, and the one this command got wrong. Under sealed
            # reads — or for a guarded key — the value is simply not handed to
            # a caller like this one. The key is present, the vault is open,
            # and nothing needs repairing. Reporting `locked` sent a reader to
            # `passbook signin`, which would change nothing and leave them
            # certain something was broken.
            sealed_off.append(key)
            if not args.quiet:
                print(f"{key}: set, never printed here")
                _print_account(key)
        elif key in held:
            if transport is None:
                transport = passbook_broker.vault_status()
            if transport.get("status") == "unavailable":
                unavailable.append(key)
                if not args.quiet:
                    print(f"{key}: present; cannot access PassBook from this process")
                continue
            locked.append(key)
            if not args.quiet:
                print(f"{key}: locked")
        else:
            missing.append(key)
            if not args.quiet:
                print(f"{key}: missing")

    if asks and not args.quiet:
        print(f"\nPresent, and used with its owner's yes: {', '.join(asks)}")
        print(f"Run what needs it:  passbook run --only {','.join(asks)} -- <command>"
              "   (in Claude Code the owner answers in the chat)")
    if unavailable:
        return _fail("Present, but their current availability could not be checked: " + ", ".join(unavailable),
                     transport.get("error", "Check this process's access to PassBook."))
    if sealed_off and not missing and not locked and not refused:
        print(f"\nPresent and usable, never printed: {', '.join(sealed_off)}")
        print("Run what needs them:  passbook run --only "
              f"{sealed_off[0]} -- <command>")
        return 0
    if refused and not missing and not locked:
        return _fail(
            f"\nRefused by this machine's policy: {', '.join(refused)}",
            "Nothing is wrong with them and nothing needs re-adding.\n"
            "See what governs them:  passbook group list",
        )
    if locked and not missing:
        return _fail(
            f"\nIn the store but encrypted: {', '.join(locked)}",
            "Nothing is wrong with them — sign in to read them:  passbook signin",
        )
    if missing:
        # Not here is not the same as nowhere: another of the owner's machines may hold it and not hand it over (guarded
        # there, or sealed to a collector that has not taken a fresh grant). Adding it again would make a second copy.
        remedy = (f"Add with: passbook-add {missing[0]}\n"
                  f"If another of your machines has it, `passbook sync --status` says which one and why it is held there.")
        if locked:
            remedy += (f"\nSeparately, these are encrypted rather than absent: "
                       f"{', '.join(locked)} — run `passbook signin`.")
        if refused:
            remedy += (f"\nSeparately, these are refused rather than absent: "
                       f"{', '.join(refused)} — see `passbook group list`.")
        return _fail(f"\nNot set: {', '.join(missing)}", remedy)
    return 0 if not refused else 1


def _record_write_age(result: dict) -> dict | None:
    """Make an owner save visible to sync, without aging keys that were kept."""
    changed = result.get("added", []) + result.get("updated", [])
    if not changed:
        return result
    try:
        import passbook_sync

        passbook_sync.touch_meta(Path(result["path"]), changed)
    except (ImportError, OSError, ValueError):
        # The value is already saved. Do not claim either a complete failure or
        # a successful sync, and do not print an exception that may contain data.
        _fail("Saved on this device, but the change could not be recorded for sync.",
              "Check that PassBook can write to this workspace, then save the key again.")
        return None
    return result


def _write_values(values, *, overwrite: bool, exact: bool = False,
                  app: str = "passbook-cli", interactive: bool = False) -> dict | None:
    """Save and record the change age; None means a reported incomplete write.

    A store is either encrypted or it is not; half of each is a state nobody
    chose and nothing reports. Before this, writing to a sealed store put
    plaintext beside the ciphertext, because only the broker holds the key and
    `set_values` writes what it is handed.

    So: sealed store and an open vault seals on the way in. Sealed store and a
    shut vault REFUSES, rather than quietly writing the one value in this store
    that anybody can read.
    """
    if not _sealed_store_present():
        return _record_write_age(passbook.set_values(values, overwrite=overwrite, exact=exact))
    try:
        import passbook_broker
    except ImportError:
        return _record_write_age(passbook.set_values(values, overwrite=overwrite, exact=exact))

    held = passbook._key_names_on_disk(passbook.target_path())
    kept = sorted(key for key in values if key in held) if not overwrite else []
    if kept:
        values = {key: value for key, value in values.items() if key not in held}
        if not values:
            return {"path": str(passbook.target_path()), "added": [], "updated": [], "kept": kept}
    # A terminal add can finish signing in and keep its values in memory.
    # Piped imports and collector writes must never consume input as a password.
    if interactive:
        signin_args = build_parser().parse_args(["signin"])
        if cmd_signin(signin_args):
            _fail("Nothing was written.")
            return None
    answer = passbook_broker.seal_values(values, app=app, workspace_id=passbook.workspace())
    if answer.get("ok"):
        sealed = answer.get("sealed") or []
        # `set_values` distinguishes these and callers print them; the sealing
        # path has to say the same thing or a new key reads as "replaced".
        return _record_write_age({"path": answer.get("path", ""),
                "added": sorted(k for k in sealed if k not in held),
                "updated": sorted(k for k in sealed if k in held),
                "kept": kept, "sealed": sorted(sealed)})
    # Two things this has to get right, and the first version got neither.
    #
    # It led with the mechanism and then repeated it — "the value could not be
    # sealed: no broker is running, so nothing could be sealed" — which says the
    # same thing twice and never says what the reader wants to know first, which
    # is that their key was NOT written.
    #
    # And it buried the fix. `passbook signin` starts a broker when there is
    # none, so it is the whole answer to both causes; but the reader has no way
    # to know that from "no broker is running", and would reasonably go hunting
    # for a broker command instead.
    detail = str(answer.get("error", "the vault is shut"))
    _fail(
        "Nothing was written. This store is encrypted, so a new value has to be "
        "encrypted as well — and that needs the vault open.",
        "    passbook signin\n"
        "\nThat also starts the broker if one is not running. Then add it again."
        f"\n\n({detail})")
    return None


def _confirm_change(kind: str, keys, *, reason: str = "", app: str = "") -> bool:
    """Stop and ask, when the policy says this kind of change needs asking.

    True means go ahead — including when confirmation is switched off, which is
    the default and the common case.

    The check is cheap and local; only when a toggle is ON does anything reach
    the broker. And when it is on and there is no broker, this refuses rather
    than proceeding: a toggle whose enforcement vanishes with a daemon is not a
    toggle, it is a suggestion.
    """
    try:
        import passbook_access as access
    except ImportError:
        return True
    try:
        policy = access.read_policy()
    except Exception:  # noqa: BLE001 — an unreadable policy must not block a write
        return True
    if not access.needs_confirmation(kind, policy):
        return True
    # The person clicking in the PassBook window has already said yes; asking
    # them again in the same window would be the app confirming with itself.
    if os.environ.get("PASSBOOK_APPROVED") == "1":
        return True
    try:
        import passbook_broker
    except ImportError:
        return True
    names = sorted({str(k) for k in keys})
    print(f"Waiting for you to approve this {kind} in PassBook…", file=sys.stderr)
    sys.stderr.flush()
    # The same name the write itself is recorded under. These were resolved
    # separately, so the notification asked about one caller and the record
    # then named a different one for the very change it approved.
    answer = passbook_broker.confirm_change(
        kind, names, app=app or os.environ.get("PASSBOOK_APP", "").strip() or "passbook-cli",
        reason=reason or f"{kind} {', '.join(names[:4])}")
    if answer.get("ok"):
        return True
    decision = answer.get("decision", "deny")
    detail = {
        "timeout": "Nobody answered, so nothing was changed.",
        "unavailable": "No broker is running, so that change could not be confirmed. "
                       "Start it with:  passbook broker start",
    }.get(decision, "That change was declined; nothing was written.")
    _fail(detail)
    return False


def cmd_confirm(args: argparse.Namespace) -> int:
    """Which changes stop and ask before they happen."""
    import passbook_access as access

    policy = access.read_policy()
    if args.op:
        required = not args.off
        try:
            access.set_confirmation(args.op, required, policy)
        except ValueError as error:
            return _fail(str(error))
        access.write_policy(policy)
    current = access.confirmations(policy)
    if args.json:
        print(json.dumps(current, indent=2))
        return 0
    words = {"add": "adding a key", "modify": "changing a key's value",
             "delete": "removing a key"}
    for op in access.CONFIRM_OPS:
        print(f"  {op:<7} {'asks first' if current[op] else 'happens straight away'}"
              f"   ({words[op]})")
    if not any(current.values()):
        print("\nNothing asks. Turn one on with:  passbook confirm delete")
    else:
        print("\nA change that asks waits for you in the PassBook window, and shows "
              "a notification.")
        print("Nothing is written until you answer.")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    """Add or replace keys. Additive unless --replace is given.

    A bare KEY prompts without echo, which is the form to prefer: a value passed
    as KEY=value is visible in shell history and, briefly, to `ps`.
    """
    values: dict[str, str] = {}
    if args.stdin:
        text = sys.stdin.read()
        values.update(passbook.parse_env_text(text))
        if not values:
            return _fail("Nothing on stdin looked like KEY=value.")
    # A plain `.env` from somewhere else — another runtime's file, a colleague's
    # export. Read here rather than by shell redirection so the failure for a
    # missing or unreadable file names the file.
    if getattr(args, "from_env", ""):
        source = Path(args.from_env).expanduser()
        try:
            values.update(passbook.parse_env_text(source.read_text(encoding="utf-8")))
        except OSError as error:
            return _fail(f"Could not read {source}: {error}")
        if not values:
            return _fail(f"Nothing in {source} looked like KEY=value.")
    for item in args.pairs:
        if "=" in item:
            key, _, value = item.partition("=")
            values[key.strip()] = value.strip()
            continue
        key = item.strip()
        if getattr(args, "if_absent", False):
            # hive-env's `--ensure-placeholder` writes `KEY=` to reserve a name.
            # That does not port, and should not: this store drops empty values
            # on write, so the placeholder would vanish silently — and if it did
            # not, `passbook check` would answer `set` for a key holding nothing,
            # which is the one answer worse than `missing`.
            return _fail(
                f"No value given for {key}, and --if-absent will not prompt.",
                "There is no placeholder here: a key is present or it is not, so "
                "that `check` can never say `set` about nothing.\n"
                f"Give it a value:  passbook add --if-absent {key}=value")
        if not sys.stdin.isatty():
            return _fail(
                f"No value given for {key}.",
                f"Pass {key}=value, or run this on a terminal to be prompted.",
            )
        try:
            entered = hidden_input(f"{key}: ")
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return _fail("Cancelled; nothing was written.")
        if not entered.strip():
            return _fail(f"No value given for {key}; nothing was written.")
        values[key] = entered.strip()

    if not values:
        return _fail("Nothing to add.", "Usage: passbook-add KEY=value | passbook-add KEY")
    # Adding a key and changing one are different questions, so they are asked
    # separately: a machine that wants to be told before a credential CHANGES
    # usually does not want a dialog for every new one.
    held = set(passbook.key_names())
    if getattr(args, "if_absent", False):
        already = sorted(k for k in values if k in held)
        values = {k: v for k, v in values.items() if k not in held}
        if already:
            print(f"already set, left alone: {', '.join(already)}")
        if not values:
            return 0
    fresh = [k for k in values if k not in held]
    existing = [k for k in values if k in held]
    if args.replace:
        _merge_metadata(values, existing)
    # So copies of what they held can be found once they are replaced (passbook_stale.py).
    if args.replace and existing:
        _stale_before_replace(existing)
    who = caller("passbook-add", args)
    if fresh and not _confirm_change("add", fresh, reason="add a new credential", app=who):
        return 1
    if existing and args.replace and not _confirm_change(
            "modify", existing, reason="replace an existing credential", app=who):
        return 1
    try:
        result = _write_values(values, overwrite=args.replace, app=who,
                               interactive=sys.stdin.isatty() and not args.stdin)
        if result is None:
            return 1
    except passbook.ContainerisedHomeError as error:
        return _fail(str(error))
    except ValueError as error:
        return _fail(str(error))

    for name, label in (("added", "added"), ("updated", "replaced"), ("kept", "already set, unchanged")):
        if result[name]:
            print(f"{label}: {', '.join(result[name])}")
    if result["updated"]:
        _stale_after_replace(result["updated"], sweep=False,
                             news={key: values[key] for key in result["updated"] if key in values})
    if result["kept"] and not args.replace:
        sys.stdout.flush()
        print("\nPass --replace to overwrite a key another app may be using.", file=sys.stderr)
    # What was written is said now, before any of it is sent anywhere. Into a pipe these lines sat in a
    # buffer until the command ended, so whatever was reading (the PassBook window) could not tell
    # "written" from "written and sent", and waited on the slowest machine on the tailnet to learn that
    # a key was in the store on this one.
    sys.stdout.flush()
    # Tell the other machines now rather than waiting for them to ask: a pull
    # can only be answered while this vault is open. Piped writes stay local
    # unless asked, because that is how a peer applies OUR push, and a peer that
    # pushed it back would bounce every change round the fleet.
    piped = bool(args.stdin or getattr(args, "from_env", ""))
    if not getattr(args, "no_sync", False) and (getattr(args, "sync", False) or not piped):
        _replicate_write([*result["added"], *result["updated"]], values)
    # A replaced key whose old value also lives on a Worker, a VPS or a CI
    # secret store is only half rotated. Offer to push it the rest of the way.
    # A push that was asked for and did not land is a failure of this command:
    # a script running `--update-services all` read exit 0 as "rotated
    # everywhere" while a service kept the old value.
    return _offer_service_updates(result["updated"], values, args)


def _merge_metadata(values: dict, existing: Iterable[str]) -> None:
    """A replaced record of where keys are pushed or noted is merged with this store's, never swapped for
    it whole: that is how another machine's push (hive-env-add applies one with `add --stdin --replace`)
    dropped targets attached here since (passbook_services.merge)."""
    try:
        import passbook_services as services

        for name in set(existing) & set(services.METADATA_KEYS):
            here = services._stored(name)
            if here and not str(values[name]).startswith("hive-sealed:"):
                values[name] = services.merge_text(name, here, values[name])
    except Exception:  # noqa: BLE001 — a record that cannot be read here is written as given, as before
        return


COMPANY_HOST_SELF_NOTE = ("this machine runs companies moved to it and keeps only the keys "
                          "you share to it, so it does not sync with your other machines")


def _approvals_in_force(module) -> list:
    try:
        import passbook_broker

        answer = passbook_broker._ask({"op": "status"}, timeout=5)
        if isinstance(answer, dict) and isinstance(answer.get("sessions"), list):
            return answer["sessions"]
    except Exception:  # noqa: BLE001
        pass
    return module.sessions()


def _rules(step: str, **more) -> dict:
    """Ask the broker about the rules in force (passbook_rules.py). {} when none is running."""
    try:
        import passbook_broker

        return passbook_broker._ask({"op": "rules", "step": step, **more}, timeout=30) or {}
    except Exception:  # noqa: BLE001
        return {}


def _say_waiting(changes: list, *, to=None) -> None:
    to = to or sys.stderr
    for line in changes[:12]:
        print(f"  {line}", file=to)
    if len(changes) > 12:
        print(f"  and {len(changes) - 12} more", file=to)


def _say_rules_at_signin(answer: dict) -> None:
    """What signing in found about the rules: sealed for the first time, taken from the file again, or a change waiting."""
    rules = answer.get("rules") if isinstance(answer, dict) else None
    if not isinstance(rules, dict) or not rules.get("sealed"):
        return
    if rules.get("note") == "first":
        print("The rules PassBook enforces are now sealed under this vault: a change to them takes this password.")
    elif rules.get("note") == "replaced":
        print("The sealed copy of your rules was missing or not this vault's, so the policy file was taken as the "
              "rules.\nIf you did not expect that, look at them now:  passbook policy", file=sys.stderr)
    if rules.get("pending"):
        print("\nA change to the rules is waiting for you:")
        _say_waiting(list(rules.get("changes") or []), to=sys.stdout)
        print("Approve it:  passbook policy --accept     Throw it away:  passbook policy --discard")


def _settle_rules(args: argparse.Namespace) -> None:
    """After a command that wrote the policy: put its change in force, or say plainly that it is waiting.

    While the vault is open the rules in force are the broker's sealed copy, and what this command wrote is
    a proposal (passbook_rules.py). A person at a terminal is asked for the vault's password here and the
    change is in force a moment later. Anything else (an agent, a script, the window's own call) is told the
    change is waiting, with a line the window reads to offer its "confirm it is you" sheet.

    Everything goes to stderr: stdout may be the JSON another program is parsing.
    """
    try:
        import passbook_access
    except ImportError:
        return
    if not passbook_access.wrote_policy() or getattr(args, "rules_settled", False):
        return
    status = _rules("status")
    if not status.get("sealed") or not status.get("pending"):
        return
    changes = list(status.get("changes") or [])
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        print(f"@rules-pending {status.get('digest', '')}", file=sys.stderr)
        print("Saved, and waiting for the owner: a change to the rules applies once they approve it with "
              "PassBook's password.\nApprove it in the PassBook window, or in your own terminal:  passbook policy --accept",
              file=sys.stderr)
        return
    print("\nThis changes your PassBook rules:", file=sys.stderr)
    _say_waiting(changes)
    try:
        password = hidden_input("PassBook password to approve it (Enter leaves it waiting): ")
    except (KeyboardInterrupt, EOFError):
        password = ""
    if not password:
        print("Left waiting. Approve it later:  passbook policy --accept", file=sys.stderr)
        return
    answer = _rules("accept", password=password, expect=status.get("digest", ""))
    print("Approved: it applies now." if answer.get("ok") else (answer.get("error") or "Not approved."),
          file=sys.stderr)


def _cmd_rules(args: argparse.Namespace) -> int:
    """`passbook policy --accept` / `--discard`: decide a change to the rules that is waiting."""
    def out(answer: dict, text: str, code: int) -> int:
        if args.json:
            print(json.dumps(answer))
        else:
            print(text, file=sys.stdout if code == 0 else sys.stderr)
        return code

    args.rules_settled = True
    if args.discard:
        answer = _rules("discard")
        if not answer.get("ok"):
            return out(answer or {"ok": False}, answer.get("error") or "PassBook's service is not running.", 1)
        return out(answer, "Discarded: your rules are as they were." if answer.get("discarded")
                   else "Nothing was waiting.", 0)
    status = _rules("status")
    if not status.get("sealed"):
        return out({"ok": False, "code": "not-sealed"},
                   "The rules are sealed while the vault is open. Sign in first:  passbook signin", 1)
    if not status.get("pending") and not args.want_ticket:
        return out({"ok": True, "changed": False}, "Nothing is waiting for your approval.", 0)
    proof: dict = {}
    if args.ticket_stdin:
        proof["ticket"] = sys.stdin.readline().strip()
    elif args.passkey:
        # The PRF secret, base64url, the way `signin --passkey` takes it. The broker opens the vault with it.
        proof["credential_id"] = args.passkey
        proof["prf_secret"] = sys.stdin.readline().strip()
        if not proof["prf_secret"]:
            return out({"ok": False, "code": "owner-required", "error": "No PRF secret arrived on stdin."},
                       "No PRF secret arrived on stdin.", 1)
    elif args.touch_id:
        # Said only by the PassBook app, after Touch ID. The broker believes it only from that app's own child.
        proof["window"] = True
    elif args.password_stdin:
        proof["password"] = sys.stdin.readline().rstrip("\n")
    elif sys.stdin.isatty():
        if status.get("pending"):
            print("Waiting for your approval:")
            _say_waiting(list(status.get("changes") or []), to=sys.stdout)
        try:
            proof["password"] = hidden_input("Vault password: ")
        except (KeyboardInterrupt, EOFError):
            print()
            return 1
    answer = _rules("accept", expect=args.expect or status.get("digest", ""),
                    want_ticket=bool(args.want_ticket), **proof)
    if not answer.get("ok"):
        return out(answer, answer.get("error") or "Not put in force.", 1)
    return out(answer, "In force." if answer.get("changed") else "Nothing was waiting.", 0)


def _verify_record() -> dict:
    """The access record, checked both ways: that its rows agree with each other (`verify_chain`, which anything
    can check), and that it still holds every row the signed-in service wrote (`verify_head`, which only that
    service can, because the key is the vault's). The second is what notices a record that was cut short or
    rewritten with its hashes redone; with the vault locked it is reported as not checked, never as passed."""
    import passbook_stamp

    found = passbook_stamp.verify_chain()
    try:
        import passbook_broker

        head = passbook_broker._ask({"op": "ledger"}, timeout=10) or {}
    except Exception:  # noqa: BLE001 — no service is "not checked", as below
        head = {}
    state = str(head.get("state") or "unchecked")
    found["head"] = state
    if state == "altered":
        found["ok"] = False
        found["detail"] = str(head.get("detail") or "The record is not the one PassBook's service wrote.")
    elif found.get("ok") and state == "ok":
        found["detail"] = f"{found['detail']} {head.get('detail', '')}".strip()
    elif found.get("ok") and state == "unchecked" and found.get("rows"):
        found["detail"] = (f"{found['detail']} Sign in to also check that no row was cut from it: "
                           "that check needs the vault.")
    return found


def _replicate_write(keys, values) -> None:
    """Have keys this command just wrote sealed for the machines paired with this one, now.

    The broker seals them (passbook_guardsync) and each paired machine takes them at its next sync pass.
    Nothing is sent from here. Until 2026-11-29 this posted the new value, in plaintext over http, to
    every machine on the tailnet that accepted a connection on a collector port.

    Best effort by design: the write has already happened and is the part that matters. With the vault
    shut or nothing paired there is nothing to seal, and the next pass with the vault open does it.
    """
    names = sorted(k for k in keys if k in values)
    if not names:
        return
    try:
        import passbook_broker
        import passbook_fleet
        import passbook_sync
    except ImportError:
        return
    # A company host (a computer running companies moved to it) keeps the keys
    # written on it to itself, as HivemindOS's own hive-env-add does there.
    if passbook_fleet.company_host_mode():
        print(f"kept on this machine: {COMPANY_HOST_SELF_NOTE}")
        return
    if passbook_fleet.fleet_disabled():
        return
    try:
        passbook_sync.mark_paired_only()
        answer = passbook_broker._ask({"op": "guardsync", "step": "seal"}, timeout=60) or {}
    except Exception:  # noqa: BLE001 — no broker is not a failed write
        return
    reached = int(answer.get("sealedFor") or 0)
    if not reached:
        return
    travelling = set(answer.get("keys") or [])
    going = [name for name in names if name in travelling]
    if going:
        print(f"sealed for {reached} paired machine{'' if reached == 1 else 's'}: "
              f"each takes {'it' if len(going) == 1 else 'them'} at its next sync")
    staying = [name for name in names if name not in travelling]
    if staying:
        print(f"kept on this machine by its reach: {', '.join(staying)}")


def _service_lines(items) -> list[str]:
    """One numbered line per binding, with what last happened to it."""
    out = []
    for index, item in enumerate(items, start=1):
        status = str(item.get("lastStatus") or "never")
        mark = {"ok": "ok", "failed": "FAILED", "never": "not pushed yet"}.get(status, status)
        note = f" — {item.get('lastError')}" if status == "failed" and item.get("lastError") else ""
        out.append(f"  {index} {str(item.get('service','')):<24} {mark}{note}\n"
                   f"      {item.get('command','')}")
    return out


def _run_service_updates(key: str, value: str, chosen, *, registry=None,
                         collected: list | None = None) -> int:
    """Push to each service in turn, printing as it goes, and remember the result.

    Prints per service rather than at the end because these are writes to other
    people's systems and one of them can hang for a while; a silent run looks
    identical to a stuck one.
    """
    import passbook_services as services

    failed: list[str] = []
    del registry  # read fresh below; kept in the signature for callers

    def announce(entry):
        print(f"  {'ok  ' if entry['ok'] else 'FAIL'} {entry['service']}"
              + (f" — {entry['detail']}" if not entry["ok"] and entry["detail"] else ""),
              flush=True)  # a service can take a while; a buffered line looks like a hang
        if not entry["ok"]:
            failed.append(entry["service"])

    results = services.update(key, value, chosen, on_result=announce)
    if collected is not None:
        collected.extend(results)
    try:
        # Read again rather than reusing the copy from before the pushes. They
        # can take minutes, and writing back that older copy undid anything
        # recorded meanwhile — another run's services, another key's retry.
        working = services.read()
        for entry in results:
            working = services.record(key, entry["service"], ok=entry["ok"],
                                      error=entry["detail"], registry=working)
        services.write(working)
    except Exception as error:  # noqa: BLE001 — a push that landed must not be forgotten over a write
        print(f"could not record the outcome: {error}", file=sys.stderr)
    if failed:
        sys.stdout.flush()  # or the summary lands above the lines it summarises
        print(f"\n{len(failed)} of {len(results)} did not take: {', '.join(failed)}",
              file=sys.stderr)
        print(f"Retry just those with: passbook services retry {key}", file=sys.stderr)
        return 1
    print(f"\nall {len(results)} updated")
    return 0


def _offer_service_updates(replaced, values, args) -> None:
    """Ask, after a replace, whether the services holding that key should follow.

    Default is to ask only when someone is there to answer. A script piping a
    new value in is not asked and nothing is pushed, because pushing to a dozen
    live services is not something to do to somebody who did not request it;
    `--update-services all` is how a script opts in.
    """
    mode = str(getattr(args, "update_services", "ask") or "ask")
    if mode == "none" or not replaced:
        return 0
    try:
        import passbook_services as services

        registry = services.read()
    except Exception as error:  # noqa: BLE001 — an unreadable registry must not fail the add
        print(f"\nCould not check which services hold it: {error}", file=sys.stderr)
        return 0
    worst = 0
    for key in replaced:
        items = services.bindings(key, registry)
        if not items:
            continue
        print(f"\n{key} is also on {len(items)} service(s):")
        for line in _service_lines(items):
            print(line)
        sys.stdout.flush()
        if mode == "all":
            chosen = items
        elif not (sys.stdin.isatty() and sys.stdout.isatty()):
            sys.stdout.flush()
            print("Not a terminal, so nothing was pushed. "
                  f"Run: passbook services update {key}", file=sys.stderr)
            continue
        else:
            answer = input("Update them now? [a]ll / [s]elect / [n]o: ").strip().lower()
            if answer.startswith("n") or not answer:
                print(f"Left alone. Push later with: passbook services update {key}")
                continue
            if answer.startswith("s"):
                try:
                    chosen = services.select(items, input("Which? e.g. 1,3 or a name: "))
                except services.ServiceError as error:
                    print(str(error), file=sys.stderr)
                    continue
            else:
                chosen = items
        worst = max(worst, _run_service_updates(key, values.get(key, ""), chosen,
                                                registry=registry))
    return worst


def _place_lines(items) -> list[str]:
    out = []
    for item in items:
        note = f" — {item.get('note')}" if item.get("note") else ""
        out.append(f"  by hand: {item.get('where', '')}{note}")
    return out


def cmd_services(args: argparse.Namespace) -> int:
    """Everything the store knows about where its keys have been copied to."""
    import passbook_services as services

    try:
        registry = services.read()
        record = services.read_places()
    except services.ServiceError as error:
        return _fail(str(error))
    if getattr(args, "key", ""):
        wanted = [args.key]
    else:
        wanted = sorted(set(services.keys_with_bindings(registry))
                        | set(services.keys_with_places(record)))
    if not wanted:
        print("No service is recorded against any key yet.")
        print("They are recorded when you push a key:  passbook push KEY --to wrangler:WORKER")
        print("or by hand:  passbook used-in KEY add \"where it lives\"")
        return 0
    if getattr(args, "json", False):
        # The shape stays {KEY: [bindings]}: scripts read it. Places by hand
        # have their own: passbook used-in list --json.
        print(json.dumps({key: services.bindings(key, registry) for key in wanted
                          if services.bindings(key, registry) or getattr(args, "key", "")},
                         indent=2))
        return 0
    for key in wanted:
        items = services.bindings(key, registry)
        spots = services.places(key, record)
        if not items and not spots:
            print(f"{key}: no services recorded")
            continue
        print(f"{key} — {len(items)} service(s)"
              + (f", {len(spots)} place(s) to update by hand" if spots else ""))
        for line in _service_lines(items):
            print(line)
        for line in _place_lines(spots):
            print(line)
    return 0


def cmd_services_attach(args: argparse.Namespace) -> int:
    import passbook_services as services

    try:
        registry = services.attach(args.key, args.service, args.command,
                                   stdin=args.stdin, cwd=args.cwd, source="attach")
        services.write(registry)
    except services.ServiceError as error:
        return _fail(str(error))
    print(f"recorded: {args.service} holds {args.key}")
    print(f"The command runs with ${args.key} in its environment"
          + (" and the value on stdin." if args.stdin else "."))
    return 0


def cmd_services_detach(args: argparse.Namespace) -> int:
    import passbook_services as services

    try:
        registry, removed = services.detach(args.key, args.service)
    except services.ServiceError as error:
        return _fail(str(error))
    if not removed:
        return _fail(f"{args.key} has no service called {args.service!r}.")
    services.write(registry)
    print(f"forgotten: {args.service} for {args.key}")
    return 0


def cmd_services_update(args: argparse.Namespace) -> int:
    """Push the key's CURRENT value to the services that hold it."""
    import passbook

    import passbook_services as services

    try:
        registry = services.read()
    except services.ServiceError as error:
        return _fail(str(error))
    items = services.bindings(args.key, registry)
    if not items:
        return _fail(f"No service is recorded against {args.key}.")
    try:
        chosen = services.select(items, args.only or "all")
    except services.ServiceError as error:
        return _fail(str(error))
    if args.dry_run:
        print(f"would push {args.key} to {len(chosen)} service(s):")
        for item in chosen:
            print(f"  {item.get('service')}: {item.get('command')}")
        return 0
    value, stop = _value_for_push(args.key, caller("passbook-services", args))
    if stop is not None:
        return stop
    print(f"pushing {args.key} to {len(chosen)} service(s)")
    return _run_service_updates(args.key, value, chosen, registry=registry)


def cmd_services_retry(args: argparse.Namespace) -> int:
    """Only the ones that did not land last time."""
    import passbook

    import passbook_services as services

    try:
        registry = services.read()
    except services.ServiceError as error:
        return _fail(str(error))
    outstanding = [(key, item) for key, item in services.failures(registry)
                   if not getattr(args, "key", "") or key == args.key]
    if not outstanding:
        print("Nothing is outstanding.")
        return 0
    worst = 0
    pending = sorted({key for key, _ in outstanding})
    for key in pending:
        chosen = [item for that_key, item in outstanding if that_key == key]
        # One key per grant: a retry of several keys on a sealed store re-runs
        # itself for the first, so it is asked for one key at a time.
        value, stop = _value_for_push(key, caller("passbook-services", args),
                                      rerun=len(pending) == 1)
        if stop is not None:
            if len(pending) == 1:
                return stop  # the reason is printed, or a re-run did the work
            print(f"{key}: its {len(chosen)} service(s) were skipped.", file=sys.stderr)
            worst = 1
            continue
        print(f"retrying {key} on {len(chosen)} service(s)")
        worst = max(worst, _run_service_updates(key, value, chosen, registry=registry))
        registry = services.read()
    return worst


def _value_for_push(key: str, app: str, *, rerun: bool = True,
                    also: Iterable[str] = ()) -> tuple[str, int | None]:
    """The STORE's value of `key`, for pushing it somewhere. ("", code) if not.

    Not `passbook.load()`, which lets the process environment win: an agent
    started by `passbook run` an hour ago holds the value from then, and
    `services update` pushed that stale copy over the new one on every
    service. The one environment that is trusted is a grant's, which the broker
    filled from the store a moment ago.

    Keep the service's reason for withholding a key. On a machine that
    seals reads, the command re-runs itself under a grant for this one key —
    the way `sync` does — and `code` is that run's exit status.
    """
    if os.environ.get("PASSBOOK_GRANT") and os.environ.get(key):
        return os.environ[key], None
    import passbook_broker

    passbook_broker.forget_owner_said()
    _use_broker_for_sealed_values(app, f"push {key} to the services that hold it", (key,))
    value = ""
    for path in passbook._scoped_paths():
        value = passbook._read(path).get(key, value)
    # A refusal ends this attempt, even when a less specific store had a value.
    # A grant cannot override a workspace restriction or an owner's answer.
    decision = passbook_broker.owner_said([key]).get(key)
    if decision == "managed-connection-required":
        return "", _fail(f"{key} requires a verified connection. Its workspace blocks direct pushes.",
                         "Use the connected app to manage this key. Nothing was sent.")
    if decision:
        return "", _fail(f"Could not push {key} because {_OWNER_WORDS[decision]}.")
    if value:
        return value, None
    if key not in set(passbook.key_names()):
        return "", _fail(f"{key} is not in this store, so there is nothing to push.",
                         f"Add it:  passbook add {key}")
    refused = _refusals([key], app)
    if key in refused:
        return "", _fail(f"Refused: {key} — {refused[key]}")
    # A guarded key is left out of a plain read whatever the reads mode, and is handed only to a process the
    # broker starts for a command its owner allowed (as `balances` reads one). Without saying so, a push of a
    # guarded key on an open, signed-in store answered "the vault is shut" — the wrong state and the wrong repair.
    guarded = key in _guarded_keys([key])
    if rerun and not os.environ.get("PASSBOOK_GRANT"):
        again = _rerun_under_grant(app, f"push {key} to the services that hold it",
                                   keys=[key, *also], guarded=guarded)
        if again is not None:
            return "", again
    # Inside the broker's run without the key, the broker withheld it: its guard, in practice (a key the policy
    # refuses is refused above, before the run), and that run may not see the guards at all (2026-12-02, Liam's Mac).
    # The repair allows this one command exactly (a wildcard such as "* push KEY" would also allow `sh -c '…' push KEY`).
    if guarded or os.environ.get("PASSBOOK_GRANT"):
        return "", _fail(f"{key} is guarded: PassBook's broker gives it only to the commands you allowed, "
                         "and did not hand it to this push.",
                         f"Allow this push:  passbook guard {key} --into {shlex.quote(' '.join([*_self_command(), *sys.argv[1:]]))}")
    live = passbook_broker.vault_status()
    if live.get("ok") and live.get("supported") and live.get("unlocked") is False:
        return "", _fail(f"The vault is locked. Run `passbook signin`, then push {key} again.")
    if live.get("unlocked") is True:
        return "", _fail(f"The vault is open, but PassBook couldn't access {key} for this push.",
                         f"Check its permissions with `passbook check {key}`.")
    if live.get("running") is False:
        return "", _fail("PassBook isn't running. Open PassBook and try again.")
    return "", _fail(live.get("error") or "PassBook couldn't check the vault. Try again.")


def _guarded_keys(keys: Iterable[str]) -> set[str]:
    """Which of these keys have a guard (`passbook guard KEY --into …`)."""
    try:
        import passbook_access as access
        import passbook_grant
    except ImportError:
        return set()
    return set(passbook_grant.guarded(access.read_policy())).intersection(keys)


def _record_sinks(sinks, places=(), *, quiet: bool = False) -> None:
    """Write down where a successful command just put keys. Never fails the run:
    the command already did its job, and the record is the extra."""
    import passbook_services as services
    import passbook_sinks

    try:
        if sinks:
            registry = services.read()
            for sink in sinks:
                registry = services.attach(
                    sink["key"], sink["service"], sink["command"], stdin=sink["stdin"],
                    cwd=sink.get("cwd", ""), registry=registry, source=sink.get("source", "run"),
                    extra=passbook_sinks.binding_fields(sink))
                registry = services.record(sink["key"], sink["service"], ok=True,
                                           registry=registry)
            services.write(registry)
        if places:
            record = services.read_places()
            for key, where, note in places:
                record = services.add_place(key, where, note=note, record=record,
                                            source="passbook run")
            services.write_places(record)
    except services.ServiceError as error:
        print(f"passbook: not recorded — {error}", file=sys.stderr)
        return
    if quiet:
        return
    for sink in sinks:
        print(f"passbook: recorded {sink['key']} on {sink['service']}; a rotation pushes "
              f"there too (passbook services list {sink['key']})", file=sys.stderr)
        if sink.get("warning"):
            print(f"passbook: note — {sink['warning']}", file=sys.stderr)
    for key, where, _ in places:
        print(f"passbook: noted that {key} lives in {where}", file=sys.stderr)


def _run_recording_plan(command: list[str], args: argparse.Namespace):
    """What this run should record if it succeeds: (sinks, places), or None.

    None inside a push (`PASSBOOK_SERVICE` is set): that command is replaying a
    record, and re-recording it from there would only echo it.
    """
    if os.environ.get("PASSBOOK_SERVICE"):
        return None
    try:
        import passbook_services as services
        import passbook_sinks
    except ImportError:  # optional, like every module beside passbook.py
        return None

    only = list(dict.fromkeys(getattr(args, "only", None) or []))
    used_in = str(getattr(args, "used_in", "") or "").strip()
    push_command = str(getattr(args, "push_command", "") or "").strip()
    sinks: list = []
    places: list = []
    if used_in:
        if push_command:
            services.check_service(used_in)
            key = only[0]
            if services.INTERPOLATION.search(push_command):
                raise services.ServiceError(
                    f"Do not interpolate the value into --push-command: say ${key}.")
            sinks.append({"key": key, "kind": "custom", "service": used_in,
                          "command": push_command, "stdin": bool(getattr(args, "push_stdin", False)),
                          "cwd": os.getcwd(), "secretName": key, "nonSecret": False,
                          "source": "passbook run --used-in"})
        else:
            for key in only:
                places.append((key, used_in, str(getattr(args, "note", "") or "")))
    found, notes = passbook_sinks.detect(command, only, cwd=os.getcwd())
    if only:
        taken = {(sink["key"], sink["service"]) for sink in sinks}
        sinks.extend(sink for sink in found if (sink["key"], sink["service"]) not in taken)
        if not used_in:
            for note in notes:
                print(f"passbook: {note}", file=sys.stderr)
    elif found:
        where = ", ".join(sink["service"] for sink in found[:3])
        print(f"passbook: this puts a secret on {where}. Name the key with --only KEY and "
              "PassBook will remember it went there.", file=sys.stderr)
    return (sinks, places) if (sinks or places) else None


def cmd_push(args: argparse.Namespace) -> int:
    """Put a key on a service and remember that it is there.

    `--to` names the service in a short form; the push is the same command
    `passbook services` would record by hand, and it is recorded whether or not
    it lands, so a failure is still on the list for `services retry`. Without
    `--to`, the key goes everywhere it is already recorded.
    """
    import passbook_services as services
    import passbook_sinks

    key = args.key
    who = caller("passbook-push", args)
    if not args.to:
        try:
            items = services.bindings(key, services.read())
        except services.ServiceError as error:
            return _fail(str(error))
        if not items:
            return _fail(f"{key} is not recorded on any service yet.",
                         f"Say where it goes:  passbook push {key} --to wrangler:WORKER\n"
                         f"{passbook_sinks.SPEC_HELP}")
        chosen = items
    else:
        try:
            sinks = [_github_api_sink(spec, key, args)
                     or passbook_sinks.parse_spec(_gh_cli_spec(spec, args), key, cwd=os.getcwd())
                     for spec in args.to]
        except (passbook_sinks.SinkError, ValueError) as error:
            return _fail(str(error))
        for sink in sinks:
            if sink.get("kind") == "gh-secret" and not sink.get("_where") \
                    and getattr(args, "visibility", "") and "--org" in sink["command"]:
                sink["command"] += f" --visibility {shlex.quote(args.visibility)}"
        chosen = [{"service": sink["service"], "command": sink["command"], "stdin": sink["stdin"],
                   "cwd": sink["cwd"], "warning": sink.get("warning", ""), "_sink": sink}
                  for sink in sinks]
    if args.dry_run:
        print(f"would push {key} to {len(chosen)} service(s):")
        for item in chosen:
            print(f"  {item.get('service')}: {item.get('command')}"
                  + ("   (value on stdin)" if item.get("stdin") else ""))
        return 0
    if key not in set(passbook.key_names()) and not os.environ.get("PASSBOOK_GRANT"):
        return _fail(f"{key} is not in this store, so there is nothing to push.",
                     f"Add it:  passbook add {key}")
    api = [item["_sink"] for item in chosen if item.get("_sink", {}).get("_where")]
    if api:
        refused = _github_overwrite_check(api, args, who)
        if refused is not None:
            return refused
    import passbook_github as github_module

    value, stop = _value_for_push(key, who, also=[github_module.TOKEN_KEY] if api else [])
    if stop is not None:
        return stop
    if args.to:
        # Recorded before pushing, so a push that fails or is interrupted is
        # still on the list that `services retry` works through.
        try:
            registry = services.read()
            for item in chosen:
                sink = item["_sink"]
                registry = services.attach(key, sink["service"], sink["command"],
                                           stdin=sink["stdin"], cwd=sink["cwd"],
                                           registry=registry, source="passbook push",
                                           extra=passbook_sinks.binding_fields(sink))
            services.write(registry)
        except services.ServiceError as error:
            return _fail(str(error))
        for item in chosen:
            if item.get("warning"):
                print(f"note: {item['service']}: {item['warning']}", file=sys.stderr)
    print(f"pushing {key} to {len(chosen)} service(s)")
    return _run_service_updates(key, value, chosen)


def _sink_gh_secret(rest: list[str]) -> int:
    """Seal one value to a GitHub repository's, environment's or org's key and
    set it. The value comes from `$PASSBOOK_KEY`'s variable (a push sets it),
    else stdin; the token from the connection."""
    import passbook_github as github

    parser = argparse.ArgumentParser(prog="passbook sink gh-secret")
    parser.add_argument("name")
    parser.add_argument("--repo", default="")
    parser.add_argument("--env", default="")
    parser.add_argument("--org", default="")
    parser.add_argument("--visibility", default="private")
    args = parser.parse_args(rest)
    source = os.environ.get("PASSBOOK_KEY", "")
    value = os.environ.get(source, "") if source else ""
    if not value and not sys.stdin.isatty():
        value = sys.stdin.read().strip()
    if not value:
        return _fail("No value to send: run this through `passbook push`, or pipe it in.")
    try:
        where = github.target(args.repo, args.env, args.org, args.visibility)
        client = _github_client(caller("passbook-sink", None))
        outcome = client.put(where, args.name, value)
    except github.GitHubError as error:
        import passbook_services

        return _fail(passbook_services.redact(str(error), value))
    print(f"GitHub: {github.secret_name(args.name)} {outcome} in {github.describe(where)}")
    return 0


def _gh_cli_spec(spec: str, args: argparse.Namespace) -> str:
    """`gh:owner/repo[:NAME]` with `--env E` means the environment's secret."""
    env = str(getattr(args, "env", "") or "")
    if env and spec.startswith("gh:"):
        repo, _, name = spec[3:].partition(":")
        return f"gh-env:{repo}:{env}" + (f":{name}" if name else "")
    return spec


def _github_api_sink(spec: str, key: str, args: argparse.Namespace):
    """A GitHub secret set through PassBook's own connection, when there is one.

    None when the spec is not a GitHub secret or GitHub is not connected, so
    the `gh` CLI is used exactly as before. Variables stay on `gh`: they are
    not secret and are not sealed.
    """
    kind, _, rest = spec.partition(":")
    if kind not in {"gh", "gh-env", "gh-org"}:
        return None
    try:
        import passbook_github as github
        import passbook_sinks
    except ImportError:
        return None
    if not github.status().get("connected"):
        return None
    parts = rest.split(":") if rest else []
    if not parts or not all(passbook_sinks.PART.match(part) for part in parts):
        raise ValueError(f"Cannot read the sink {spec!r}.\n{passbook_sinks.SPEC_HELP}")
    env = str(getattr(args, "env", "") or "")
    visibility = str(getattr(args, "visibility", "") or "private")
    if kind == "gh":
        repo, name = parts[0], (parts[1] if len(parts) > 1 else key)
        where = github.target(repo=repo, env=env)
    elif kind == "gh-env":
        if len(parts) < 2:
            raise ValueError("gh-env: needs OWNER/REPO:ENVIRONMENT.")
        repo, env, name = parts[0], parts[1], (parts[2] if len(parts) > 2 else key)
        where = github.target(repo=repo, env=env)
    else:
        org, name = parts[0], (parts[1] if len(parts) > 1 else key)
        where = github.target(org=org, visibility=visibility)
    try:
        name = github.secret_name(name)
    except github.GitHubError as error:
        raise ValueError(str(error)) from None
    inner = ["passbook", "sink", "gh-secret", name]
    if where.get("org"):
        inner += ["--org", where["org"], "--visibility", where["visibility"]]
    else:
        inner += ["--repo", where["repo"]] + (["--env", where["env"]] if where.get("env") else [])
    command = " ".join(shlex.quote(part) for part in
                       ["passbook", "run", "--only", github.TOKEN_KEY, "--", *inner])
    return {"key": key, "kind": "gh-secret", "service": github.label(where, name, key)[:96],
            "command": command, "stdin": False, "cwd": "", "secretName": name,
            "nonSecret": False, "warning": "", "_where": where, "_via": "api"}


def _github_overwrite_check(sinks, args: argparse.Namespace, app: str) -> int | None:
    """Stop before replacing a GitHub secret nobody said to replace."""
    import passbook_github as github

    if getattr(args, "overwrite", False):
        return None
    try:
        client = _github_client(app)
        existing = [(sink, client.existing(sink["_where"], sink["secretName"])) for sink in sinks]
    except github.GitHubError as error:
        if os.environ.get("PASSBOOK_GRANT"):
            return _fail(str(error))
        return None  # checked again under the grant, where the token can be held
    clashing = [(sink, found) for sink, found in existing if found]
    if not clashing:
        return None
    lines = [f"{sink['secretName']} already exists in {github.describe(sink['_where'])} "
             f"(updated {found.get('updatedAt') or 'at an unknown time'})"
             for sink, found in clashing]
    if sys.stdin.isatty() and sys.stdout.isatty() and not os.environ.get("PASSBOOK_GRANT"):
        for line in lines:
            print(line)
        if input("Replace " + ("it" if len(lines) == 1 else "them") + "? [y/N] "
                 ).strip().lower().startswith("y"):
            args.overwrite = True
            if "--overwrite" not in sys.argv:
                sys.argv.append("--overwrite")  # a re-run under a grant must not ask again
            return None
        return _fail("Left alone; nothing was sent.")
    return _fail("\n".join(lines), "Pass --overwrite to replace "
                 + ("it." if len(lines) == 1 else "them."))


def cmd_used_in(args: argparse.Namespace) -> int:
    """Where a key lives that PassBook cannot push to, written down by hand.

        passbook used-in KEY add "NYC Mac launchd plist" --note "restart after"
        passbook used-in KEY remove "NYC Mac launchd plist"
        passbook used-in [KEY] [list]
    """
    import passbook_services as services

    words = list(args.words or [])
    verbs = {"add", "remove", "rm", "list", "ls"}
    if words and words[0] in verbs and len(words) > 1 and words[1] not in verbs:
        words[0], words[1] = words[1], words[0]  # `used-in add KEY WHERE` reads the same
    key = words[0] if words and words[0] not in verbs else ""
    rest = words[1:] if key else words
    verb = rest[0] if rest else "list"
    where = " ".join(rest[1:]).strip()
    try:
        record = services.read_places()
        registry = services.read()
    except services.ServiceError as error:
        return _fail(str(error))
    if verb in {"add", "remove", "rm"}:
        if not key or not where:
            return _fail(f"Say which key and where:  passbook used-in KEY {verb} \"where it lives\"")
        if verb == "add":
            if key not in set(passbook.key_names()):
                print(f"note: {key} is not in this store (yet); noted anyway.", file=sys.stderr)
            try:
                record = services.add_place(key, where, note=args.note or "", record=record)
                services.write_places(record)
            except services.ServiceError as error:
                return _fail(str(error))
            print(f"noted: {key} lives in {where}")
            print(f"A rotation lists it as one to update by hand:  passbook rotate {key}")
            return 0
        try:
            record, removed = services.remove_place(key, where, record=record)
            if not removed:
                return _fail(f"{key} has no place called {where!r}.",
                             f"See them:  passbook used-in {key}")
            services.write_places(record)
        except services.ServiceError as error:
            return _fail(str(error))
        print(f"forgotten: {where} for {key}")
        return 0
    if verb not in {"list", "ls"}:
        return _fail(f"Unknown action {verb!r}.",
                     "Usage: passbook used-in [KEY] [add|remove|list] [\"where\"] [--note …]")
    keys = [key] if key else sorted(set(services.keys_with_places(record))
                                    | set(services.keys_with_bindings(registry)))
    if args.json:
        print(json.dumps({name: {"services": [
            {field: item.get(field) for field in ("service", "kind", "lastStatus", "lastRunAt",
                                                  "source")}
            for item in services.bindings(name, registry)],
            "places": services.places(name, record)} for name in keys}, indent=2))
        return 0
    if not keys:
        print("Nothing is recorded yet.")
        print("Pushes record themselves (passbook push KEY --to …, or passbook run --only KEY -- "
              "wrangler secret put …).")
        print("For anywhere else:  passbook used-in KEY add \"where it lives\"")
        return 0
    for name in keys:
        items = services.bindings(name, registry)
        spots = services.places(name, record)
        print(f"{name}")
        for item in items:
            print(f"  pushed:  {item.get('service')}  ({item.get('lastStatus', 'never')})")
        for line in _place_lines(spots):
            print(line)
        if not items and not spots:
            print("  nothing recorded")
    return 0


ACCOUNT_REASON = "look up which account owns a key"


def cmd_account(args: argparse.Namespace) -> int:
    """Which provider account each key belongs to (passbook_accounts.py).

        passbook account [list]                         every key's account
        passbook account KEY                            one key's account
        passbook account set KEY --email … --via google [--account …] [--note …]
        passbook account clear KEY                      forget it
        passbook account lookup [KEY …] [--fresh]       ask the providers that will say
    """
    import passbook_accounts as accounts

    words = list(args.words or [])
    verbs = {"set", "clear", "forget", "remove", "lookup", "list", "ls", "show"}
    if len(words) > 1 and words[1] in verbs and words[0] not in verbs:
        words[0], words[1] = words[1], words[0]  # `account KEY set` reads the same as `account set KEY`
    verb = words[0] if words and words[0] in verbs else ("show" if words else "list")
    names = words[1:] if words and words[0] in verbs else words
    root = passbook.root()

    if verb == "set":
        if len(names) != 1:
            return _fail("Say which key:  passbook account set KEY --email you@example.com --via google")
        key = names[0]
        fields = {"email": args.email, "via": args.via, "account": args.account, "note": args.note}
        try:
            entry = accounts.set_fields(key, fields, source=_entered_by(args))
        except accounts.AccountError as error:
            return _fail(str(error), "Sign-in methods: " + ", ".join(accounts.VIA))
        if key not in set(passbook.key_names()):
            print(f"note: {key} is not in this store (yet); kept anyway.", file=sys.stderr)
        if args.json:
            print(json.dumps({"key": key, "account": accounts.public(entry)}))
        else:
            print(f"{key}: {accounts.describe(entry) or 'no account recorded'}")
        return 0
    if verb in {"clear", "forget", "remove"}:
        if len(names) != 1:
            return _fail("Say which key:  passbook account clear KEY")
        gone = accounts.forget(names[0])
        print(json.dumps({"key": names[0], "cleared": gone}) if args.json
              else (f"{names[0]}: its account is forgotten." if gone else f"{names[0]} had no account recorded."))
        return 0
    if verb == "lookup":
        return _account_lookup(args, names)

    records = accounts.read()
    keys = names if names else sorted(records)
    if args.json:
        print(json.dumps({"accounts": {name: accounts.public(records.get(name)) for name in keys}}))
        return 0
    if not keys:
        print("No account is recorded for any key yet.")
        print("Ask the providers that will say:  passbook account lookup")
        print("Or enter one:  passbook account set KEY --email you@example.com --via google")
        return 0
    held = set(passbook.key_names())
    for name in keys:
        entry = records.get(name)
        if entry:
            print(f"{name}: {accounts.describe(entry)}  ({accounts.sources(entry)})")
        elif name in held:
            import passbook_balances as balances

            how = ("ask its provider:  passbook account lookup " + name) if balances.owner_provider(name) \
                else f"enter it:  passbook account set {name} --email … --via google|github|password"
            print(f"{name}: no account recorded; {how}")
        else:
            print(f"{name}: not in this store, and no account recorded")
    return 0


def _entered_by(args: argparse.Namespace) -> str:
    """Who entered an entry: "by hand" for a person (at the command line or in the window), else the app
    that says it is calling, so an agent's entry is told apart from the owner's."""
    import passbook_accounts as accounts

    said = caller("", args)
    return accounts.BY_HAND if not said or said == "passbook-app" else said


def _account_lookup(args: argparse.Namespace, names: list[str]) -> int:
    """Open the keys whose provider says who owns them, as `balances` opens keys, and ask."""
    import passbook_accounts as accounts

    who = caller("passbook-account", args)
    held = passbook.key_names()
    wanted = accounts.wanted(held, only=names)
    missing = [name for name in names if name not in set(held)]
    if not wanted:
        if args.json:
            print(json.dumps({"results": [{"key": name, "status": "missing"} for name in missing]}))
            return 1 if missing else 0
        return _fail(f"Not in this store: {', '.join(missing)}" if missing
                     else "No key here belongs to a provider that says who owns it.",
                     "Enter it instead:  passbook account set KEY --email … --via google")
    import passbook_balances as balances

    asking = [name for name in wanted if balances.owner_provider(name)]
    got = _balance_values(who, asking, reason=ACCOUNT_REASON) if asking else ({}, set())
    if isinstance(got, int):
        return got
    values, brokered = got
    _record_run_reads(who, ACCOUNT_REASON, asking, values, brokered)
    results = accounts.lookup(values, wanted, fresh=args.fresh)
    results += [{"key": name, "status": "missing", "account": None, "changed": []} for name in missing]
    if args.json:
        print(json.dumps({"results": [{**item, "account": accounts.public(item.get("account"))} for item in results]}))
        return 0
    said = {
        "found": "found", "kept": "already known for this key",
        "no-api": "its provider does not say who owns a key; enter it:  passbook account set {key} --email … --via …",
        "locked": "could not be opened here",
        "rejected": "the provider rejected the key",
        "not-allowed": "this key may not read who owns it; enter it:  passbook account set {key} --email … --via …",
        "error": "the provider did not answer; try again",
        "unsaid": "the provider answered without naming an account",
        "missing": "not in this store",
    }
    for item in results:
        line = accounts.describe(item.get("account"))
        status = said.get(item["status"], item["status"]).format(key=item["key"])
        print(f"{item['key']}: {line}  ({status})" if line else f"{item['key']}: {status}")
        for field in item.get("changed") or []:
            print(f"    note: the {field} recorded before was different; the provider's answer replaced it")
        if item.get("dropped"):
            print(f"    note: another account, so what was entered about the old one is dropped: {', '.join(item['dropped'])}")
    return 0


def _catalog_accounts(names: list[str]) -> dict:
    """Each held key's account, and whether its provider can be asked, for the window. Never fails it."""
    try:
        import passbook_accounts as accounts
        import passbook_balances as balances

        records = accounts.read()
        return {"entries": {name: accounts.public(records[name]) for name in names if name in records},
                "askable": sorted(name for name in names if balances.owner_provider(name)),
                "via": accounts.VIA}
    except Exception:  # noqa: BLE001
        return {"entries": {}, "askable": [], "via": {}}


def _note_new_owner(key: str, value: str) -> None:
    """After a rotation, ask the key's provider who owns the NEW key, when it will say, and say so when that
    is not the account recorded for the old one. Best effort: a rotation never fails over it."""
    try:
        import passbook_accounts as accounts
        import passbook_balances as balances

        if not balances.owner_provider(key):
            return
        before = accounts.describe(accounts.get(key))
        result = accounts.lookup({key: value}, [key], fresh=True)[0]
        if result["status"] != "found":
            return
        now = accounts.describe(result["account"])
        if result.get("changed"):
            print(f"account: {now}  (the old key was recorded as {before}; the new one is in another account)")
        else:
            print(f"account: {now}")
    except Exception:  # noqa: BLE001
        return


def _print_account(key: str) -> None:
    """The line under a key that says whose account it is, when that is known. Its own line, indented, so
    the `KEY: set` line a script reads is unchanged."""
    line = _account_line(key)
    if line:
        print(f"    account: {line}")


def _account_line(key: str) -> str:
    """"owned by …" for one key, or "" (for `check`, `rotate`). Never fails the command it is part of."""
    try:
        import passbook_accounts as accounts

        return accounts.describe(accounts.get(key))
    except Exception:  # noqa: BLE001
        return ""


def _footprint_lines(key: str) -> list[str]:
    """Where a key has been sent, for `history` and `rotate`. Names only."""
    try:
        import passbook_services as services

        items = services.bindings(key, services.read())
        spots = services.places(key, services.read_places())
    except Exception:  # noqa: BLE001 — history must not fail over the record
        return []
    out = []
    for item in items:
        status = str(item.get("lastStatus") or "never")
        when = item.get("lastRunAt") or 0
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(when)) if when else ""
        out.append(f"  pushed to  {item.get('service', '')}  — last push {status}"
                   + (f" {stamp}" if stamp else ""))
    for item in spots:
        out.append(f"  by hand    {item.get('where', '')}"
                   + (f" — {item.get('note')}" if item.get("note") else ""))
    return out


def _rotation_table(results) -> None:
    if not results:
        return
    width = max(len(str(entry["service"])) for entry in results)
    print(f"\n  {'service':<{width}}  result")
    for entry in results:
        verdict = "ok" if entry["ok"] else f"FAILED — {entry['detail']}"
        print(f"  {str(entry['service']):<{width}}  {verdict}")


def rotation_status(key: str) -> dict:
    """Everything the window's Rotate steps show for one key, and never a value.

    Where the key lives beyond this store (the services PassBook can push to, and the places somebody
    noted by hand), whether a rotation is open and what it reached, and whether PassBook can ask the
    key's provider if a new value works (the Balances readers: a rejected key answers 401 there).
    """
    import passbook_balances as balances
    import passbook_services as services

    pending = services.read_rotations().get(key)
    provider = next((entry for entry in balances.PROVIDERS
                     if key in (*entry.get("keys", ()), *entry.get("reading_keys", ()))), None)
    reads_with = tuple((provider or {}).get("reading_keys") or (provider or {}).get("keys") or ())
    import passbook_accounts as accounts

    return {
        "key": key, "exists": key in set(passbook.key_names()),
        # Whose account the key is made in, so the new one is made in the same account (sign in as this).
        "account": accounts.public(accounts.get(key)),
        "canLookUpAccount": bool(balances.owner_provider(key)),
        "services": [{"service": str(item.get("service")), "lastStatus": item.get("lastStatus"),
                      "lastRunAt": item.get("lastRunAt")} for item in services.bindings(key)],
        "places": [{"where": str(item.get("where", "")), "note": str(item.get("note") or "")}
                   for item in services.places(key)],
        "pending": None if not pending else {
            "startedAt": pending.get("startedAt"), "restored": bool(pending.get("restored")),
            "pushed": {str(name): bool(ok) for name, ok in (pending.get("pushed") or {}).items()}},
        "provider": None if not provider else {
            "id": provider["id"], "name": provider["name"], "site": provider.get("console_url") or "",
            # Only when this very key is the one the reader authenticates with.
            "canVerify": bool(provider.get("adapter")) and key in reads_with},
    }


def cmd_rotate(args: argparse.Namespace) -> int:
    """`passbook rotate`, with `--status` and `--json` for the window (see `_rotate` for the verb itself)."""
    if getattr(args, "status", False):
        print(json.dumps(rotation_status(args.key)))
        return 0
    if not getattr(args, "json", False):
        return _rotate(args)
    # The verb talks to a person, line by line. For the window, run it as it is, keep what it said, and
    # answer once with that and where things now stand.
    import contextlib
    import io

    said, complained = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(said), contextlib.redirect_stderr(complained):
        code = _rotate(args)
    lines = lambda text: [line.rstrip() for line in text.getvalue().splitlines() if line.strip()]  # noqa: E731
    print(json.dumps({"ok": code == 0, "said": lines(said), "problems": lines(complained),
                      **rotation_status(args.key)}))
    return code


def _rotate(args: argparse.Namespace) -> int:
    """Replace a key, push it everywhere it lives, and keep the old one until
    you say the new one works.

        passbook rotate KEY              ask for the new value, replace, push
        passbook rotate KEY --confirm    the new one works; drop the old one
        passbook rotate KEY --rollback   put the old one back, and push that
    """
    import passbook_services as services

    key = args.key
    who = caller("passbook-rotate", args)
    state = services.read_rotations()
    pending = state.get(key)

    if args.confirm:
        if not pending:
            print(f"No rotation of {key} is waiting to be confirmed.")
            return 0
        state.pop(key, None)
        services.write_rotations(state)
        print(f"confirmed: the previous value of {key} is no longer kept by PassBook.")
        return 0

    if args.rollback:
        if not pending:
            return _fail(f"No rotation of {key} is waiting, so there is nothing to roll back.")
        if not pending.get("restored"):
            if not _confirm_change("modify", [key], reason="roll back a rotation", app=who):
                return 1
            _stale_before_replace([key])
            try:
                result = passbook.set_values({key: pending["previous"]}, overwrite=True,
                                             exact=True, path=Path(pending["path"]))
            except (OSError, ValueError, KeyError) as error:
                return _fail(f"Could not put the previous value back: {error}")
            _record_write_age(result)
            # The other way round: copies the sweep moved to the new value go back to the old one.
            _stale_after_replace([key], sweep=True)
            pending["restored"] = True
            state[key] = pending
            services.write_rotations(state)
            print(f"restored: {key} is back to the value it had before "
                  f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(pending.get('startedAt', 0)))}")
        # Every service that has been given a value since the rotation began,
        # not only the ones the rotation itself reached: a `services retry` in
        # between put the new value on the ones that failed first time.
        started = float(pending.get("startedAt") or 0)
        pushed = {name for name, ok in (pending.get("pushed") or {}).items() if ok}
        items = [item for item in services.bindings(key)
                 if item.get("service") in pushed
                 or (str(item.get("lastStatus")) == "ok"
                     and float(item.get("lastRunAt") or 0) >= started)]
        pushed = sorted(str(item.get("service")) for item in items)
        results: list = []
        code = 0
        if items and not args.no_push:
            value, stop = _value_for_push(key, who)
            if stop is not None:
                return stop
            print(f"putting the previous value back on {len(items)} service(s) that got the new one")
            code = _run_service_updates(key, value, items, collected=results)
            _rotation_table(results)
        elif items:
            print(f"Not pushed. These still hold the new value: {', '.join(pushed)}")
            print(f"Push the restored one with:  passbook services update {key}")
        if code == 0:
            state = services.read_rotations()
            state.pop(key, None)
            services.write_rotations(state)
        else:
            sys.stdout.flush()
            print(f"\nThe store is rolled back; {sum(not r['ok'] for r in results)} service(s) "
                  f"did not take it. Retry:  passbook services retry {key}", file=sys.stderr)
        return code

    # ── a new rotation ──
    if key not in set(passbook.key_names()):
        return _fail(f"{key} is not in this store, so there is nothing to rotate.",
                     f"Add it:  passbook add {key}")
    if pending:
        started = time.strftime("%Y-%m-%d %H:%M", time.localtime(pending.get("startedAt", 0)))
        return _fail(f"A rotation of {key} from {started} is still open, and its previous "
                     "value is the one being kept.",
                     f"Finish it first:  passbook rotate {key} --confirm   "
                     f"(or --rollback to undo it)")
    target = passbook.target_path()
    try:
        on_disk = passbook.parse_env_text(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        on_disk = {}
    if key not in on_disk:
        return _fail(f"{key} comes from another store than the one this workspace writes to "
                     f"({target}), so a rotation here would shadow it rather than replace it.",
                     "Switch to that workspace first:  passbook workspace")
    previous = on_disk[key]

    if args.stdin:
        fresh = sys.stdin.read().strip()
    elif sys.stdin.isatty():
        owner = _account_line(key)
        if owner:
            # Make the new key in the account the old one came from (a second account made by signing in
            # the wrong way holds no credit and none of the old key's settings).
            print(f"Make the new key in the account it belongs to: {owner}")
        try:
            fresh = hidden_input(f"New value for {key}: ").strip()
            again = hidden_input("Again, to be sure: ").strip()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return _fail("Cancelled; nothing was changed.")
        if fresh != again:
            return _fail("Those did not match; nothing was changed.")
    else:
        return _fail("No terminal to ask on.",
                     f"Pipe the new value in:  … | passbook rotate {key} --stdin")
    if not fresh:
        return _fail("No new value given; nothing was changed.")
    if fresh == previous:
        return _fail(f"That is the value {key} already has; nothing was changed.")

    try:
        items = services.bindings(key)
        spots = services.places(key)
        chosen = services.select(items, args.only) if (args.only and items) else items
    except services.ServiceError as error:
        return _fail(str(error))

    # The value being replaced, as a hash, to find its copies once it is (passbook_stale.py). Taken now:
    # afterwards the service, which opens values by name, would hash the new one.
    remembered = _stale_before_replace([key])
    # Kept BEFORE the store changes, so there is no moment at which the old
    # value exists nowhere.
    state[key] = {"startedAt": time.time(), "path": str(target), "previous": previous,
                  "previousSealed": previous.startswith("hive-sealed:"), "pushed": {},
                  "restored": False}
    services.write_rotations(state)
    if not _confirm_change("modify", [key], reason="rotate a credential", app=who):
        state.pop(key, None)
        services.write_rotations(state)
        return 1
    try:
        written = _write_values({key: fresh}, overwrite=True, app=who,
                                interactive=sys.stdin.isatty() and not args.stdin)
    except (passbook.ContainerisedHomeError, ValueError) as error:
        written = None
        print(str(error), file=sys.stderr)
    if written is None:
        state.pop(key, None)
        services.write_rotations(state)
        return 1
    print(f"replaced: {key}")
    _note_new_owner(key, fresh)
    # Every copy of the old value in an env file on this machine, found by value (passbook_stale.py).
    _stale_after_replace([key], sweep=True, news={key: fresh})
    if not remembered:
        print(f"note: the old value of {key} could not be read here, so its copies are found only if an earlier "
              f"`passbook stale` saw it", file=sys.stderr)
    if not getattr(args, "no_sync", False):
        _replicate_write([key], {key: fresh})

    results: list = []
    code = 0
    if chosen and not args.no_push:
        print(f"pushing to {len(chosen)} service(s)")
        code = _run_service_updates(key, fresh, chosen, collected=results)
        state = services.read_rotations()
        if key in state:
            state[key]["pushed"] = {entry["service"]: bool(entry["ok"]) for entry in results}
            services.write_rotations(state)
        _rotation_table(results)
    elif chosen:
        print(f"Not pushed ({len(chosen)} service(s) still hold the old value). "
              f"Push with:  passbook services update {key}")
    else:
        print(f"No service is recorded for {key}, so nothing was pushed.")
        print(f"Record where it goes:  passbook push {key} --to …")
    if spots:
        print(f"\nUpdate these by hand — PassBook cannot reach them:")
        for line in _place_lines(spots):
            print(line)
    kept = "encrypted, as the store holds it" if previous.startswith("hive-sealed:") else "as it was"
    print(f"\nThe previous value is kept ({kept}) until you confirm the new one works:")
    print(f"    passbook rotate {key} --confirm")
    print(f"or undo the whole rotation:  passbook rotate {key} --rollback")
    if code:
        sys.stdout.flush()
        print(f"\nSome services did not take it; retry them:  passbook services retry {key}",
              file=sys.stderr)
    return code


def _sink_env_file(rest: list[str]) -> int:
    """`passbook sink env-file PATH VAR`: VAR in that file gets the value a push hands over (`$PASSBOOK_KEY`'s
    variable), in place, keeping the file's permissions; the target a stale sweep attaches (passbook_stale.py)."""
    import passbook_stale

    if len(rest) != 2:
        return _fail("Usage: passbook sink env-file PATH VAR  (run by a push, with the value in its environment)")
    source = os.environ.get("PASSBOOK_KEY", "")
    value = os.environ.get(source, "") if source else ""
    if not value and not sys.stdin.isatty():
        value = sys.stdin.read().strip()
    if not value:
        return _fail("No value to write: run this through `passbook push`, or pipe the value in.")
    try:
        done = passbook_stale.set_var(rest[0], rest[1], value)
    except (OSError, ValueError, UnicodeDecodeError) as error:
        return _fail(str(error))
    print(f"{done}: {rest[1]} in {passbook_stale.display(rest[0])}")
    return 0


STALE_REASON = "find copies of replaced keys"


def _store_raw() -> dict[str, str]:
    """Each key as the store holds it (ciphertext for a sealed one), never opened: `_read` opens what it can
    and leaves out what it cannot."""
    raw: dict[str, str] = {}
    for path in passbook._scoped_paths():
        try:
            raw.update(passbook.parse_env_text(Path(path).read_text(encoding="utf-8")))
        except (OSError, UnicodeDecodeError):
            continue
    return raw


def _plain(name: str, stored: str) -> str:
    """A stored value in the clear, or "" when it is sealed. Never through `_unseal`: the broker opens values
    BY NAME, so a sealed blob that is no longer the store's (a rotation's previous value) would come back as
    the key's current value."""
    del name
    return "" if str(stored or "").startswith("hive-sealed:") else str(stored or "")


def _split_sealed(raw: Mapping[str, str], keys: Iterable[str]) -> tuple[dict[str, str], list[str]]:
    """What these keys hold in plain text, and the names of the sealed ones."""
    held = {key: str(raw[key]) for key in keys if raw.get(key)}
    plain = {key: value for key, value in held.items() if not value.startswith("hive-sealed:")}
    return plain, sorted(set(held) - set(plain))


def _scan_ask(step: str, field: str, items: list, record: dict) -> list[dict]:
    """The service's answers to one step of the scan (passbook_broker `_scan_step`), asked in parts that fit a
    message. Empty when PassBook is locked, not running or older than this: nothing is asked of the owner."""
    import passbook_broker
    import passbook_stale

    passbook_stale._salt(record)  # made here on a first look, and kept with the record
    answers = []
    for start in range(0, len(items), 150):
        reply = passbook_broker._ask({"op": "scan", "step": step, field: items[start:start + 150],
                                      "salt": record["salt"], "workspace": passbook.workspace(),
                                      "project": passbook.project()}, timeout=30)
        if not reply or not reply.get("ok"):
            break
        answers.append(reply)
    return answers


def _stale_notice(record: dict, raw: Mapping[str, str], keys: Iterable[str]) -> None:
    """Remember what these keys hold now, as hashes. The service hashes the sealed ones: no value is handed over
    for it, so nobody is asked for one."""
    import passbook_stale

    plain, sealed = _split_sealed(raw, keys)
    passbook_stale.notice(record, plain, raw)
    for answer in _scan_ask("mark", "keys", sealed, record):
        passbook_stale.notice_marks(record, answer.get("marks") or {}, raw)


def _stale_before_replace(keys: Iterable[str]) -> bool:
    """Right before this command replaces keys: remember what they hold. False when one could not be read (PassBook
    is locked, say). Never stops the write."""
    try:
        import passbook_stale

        if passbook_stale.off():
            return True
        record, raw = passbook_stale.read(), _store_raw()
        _stale_notice(record, raw, keys)
        passbook_stale.write(record)
        return not set(passbook_stale.changed(record, raw)).intersection(keys)
    except Exception:  # noqa: BLE001 — the replacement matters more than finding its copies
        return False


def _stale_report(report: list[dict], holding: list[dict], *, quiet: bool = False) -> None:
    said = {"fixed": "fixed", "found": "stale copy", "snapshot": "stale copy in a snapshot, not changed",
            "refused": "stale copy, NOT fixed"}
    for item in report:
        line = f"{said.get(item['status'], item['status'])}: {item['file']}  {item['var']} (an old value of {item['key']})"
        if item.get("why"):
            line += f": {item['why']}"
        if item.get("attached"):
            line += "; now a push target"
        print(line)
    for row in holding:
        print(f"needs a restart: {row['app']} (pid {row.get('pid') or '?'}) started before {', '.join(row['keys'])} "
              f"was replaced and still holds the old value: {row['command']}")
    if not quiet and not report and not holding:
        print("No stale copy of a replaced key was found.")


def _stale_after_replace(keys: Iterable[str], *, sweep: bool, news: Mapping[str, str] | None = None) -> None:
    """Right after this command replaced keys (`_stale_before_replace` came first): their old values are retired and
    their new ones, `news` where this command holds them, are current. Then sweep for the old ones, in this process
    for `rotate` and in the background for `add`. Never fails the write."""
    try:
        import passbook_stale

        if passbook_stale.off():
            return
        record = passbook_stale.read()
        raw = _store_raw()
        if news is None:
            news, _ = _split_sealed(raw, keys)
            _stale_notice(record, raw, keys)
        else:
            passbook_stale.notice(record, {key: value for key, value in news.items() if value}, raw)
        passbook_stale.write(record)
        if not record["retired"]:
            return
        if not sweep:
            _stale_in_background()
            return
        files = sorted(set(record["files"]) | set(passbook_stale.attached_files()) | set(record["extra"]))
        if not files:
            _stale_in_background()
            return
        # Only what was just replaced, whose new value is in hand. The background scan looks for the rest.
        mine = passbook_stale.only(record, [hashed for hashed, item in record["retired"].items() if news.get(item["key"])])
        report = passbook_stale.sweep(mine, news, files=files, fix=True)
        record["lastSweep"] = time.time()
        passbook_stale.write(record)
        if report:
            print("\nCopies of the old value:")
            _stale_report(report, [], quiet=True)
        # The cached list is a day old at most; a full walk catches a file made since.
        _stale_in_background()
    except Exception as error:  # noqa: BLE001 — the key is replaced; the sweep is the extra
        print(f"note: could not look for old copies: {error}", file=sys.stderr)


def _stale_tick(changed: bool) -> None:
    try:
        import passbook_stale

        if not passbook_stale.off() and (changed or passbook_stale.due(passbook_stale.read())):
            _stale_in_background()
    except Exception:  # noqa: BLE001 — sync never fails over this
        return


def _stale_in_background() -> None:
    """The service starts the scan so it can identify the process that asks for keys."""
    try:
        import passbook_broker
        import passbook_stale

        if passbook_stale.off():
            return
        reply = passbook_broker._ask({"op": "background_scan", "workspace": passbook.workspace(),
                                      "project": passbook.project(),
                                      "roots": [str(path.resolve()) for path in passbook_stale.roots()]})
        if reply is None or reply.get("error") == "unknown operation" or reply.get("code") == "local-scan":
            # Keep a standalone or differently scoped scan in its original environment.
            passbook_stale.launch_background(os.environ, Path(passbook.root()))
        elif not reply.get("ok"):
            print(reply.get("error") or "Could not start the background scan.", file=sys.stderr)
    except (ImportError, OSError) as error:
        print(f"Could not start the background scan: {error}", file=sys.stderr)


def _background_sweep(record: dict, current: Mapping[str, str], files: list[str], *, fix: bool,
                      service: bool) -> list[dict]:
    """The sweep of a background scan. It writes a sealed key only into copies the service confirms held an old value
    of that key: retired.json alone is not that confirmation, since any program here can write it. A copy that is
    not confirmed is reported, and `passbook stale --fix` puts it right."""
    import passbook_stale

    copies = passbook_stale.copies(record, files) if fix else []
    current = {key: value for key, value in current.items() if value}
    known = {item["h"] for item in copies if item["key"] in current}
    if service:
        for answer in _scan_ask("open", "copies", [item for item in copies if item["key"] not in current], record):
            current.update(answer.get("values") or {})
            known.update(answer.get("known") or [])
    fixable = passbook_stale.only(record, known)
    rest = passbook_stale.only(record, set(record["retired"]) - known)
    return (passbook_stale.sweep(fixable, current, files=files, fix=fix)
            + passbook_stale.sweep(rest, {}, files=files, fix=False))


def cmd_stale(args: argparse.Namespace) -> int:
    """Copies of replaced keys left in env files on this machine, found by value and fixed (passbook_stale.py).

        passbook stale              report them
        passbook stale --fix        put the current value in each, keep a backup, and make each a push target
        passbook stale --watch PATH also look at PATH (a file, or a folder to walk) from now on
    """
    import passbook_stale

    root = Path(passbook.root())
    record = passbook_stale.read()
    if args.watch or args.unwatch:
        extra = set(record["extra"])
        for item in args.watch or []:
            extra.add(os.path.realpath(os.path.expanduser(item)))
        for item in args.unwatch or []:
            extra.discard(os.path.realpath(os.path.expanduser(item)))
        record["extra"] = sorted(extra)
        passbook_stale.write(record)
        print("\n".join(record["extra"]) or "No extra places are watched.")
        return 0
    root.mkdir(parents=True, exist_ok=True)
    who = caller("passbook-stale", args)
    raw = _store_raw()
    record = passbook_stale.read()
    # A rotation not yet confirmed still keeps its previous value: retire that one too, when it is kept in the
    # clear. A sealed one cannot be opened here (the broker opens values by name, not blobs).
    import passbook_services as services

    previous = {key: _plain(key, str(item.get("previous") or ""))
                for key, item in services.read_rotations().items() if isinstance(item, dict) and not item.get("restored")}
    wanted = sorted((set(passbook_stale.changed(record, raw))
                     | {item["key"] for item in record["retired"].values()}) & set(raw))
    # PassBook's own upkeep: it never asks anyone for a key. The service's scan has the service hash them, and any
    # other background scan works from what is in plain text (passbook_broker `_scan_step`).
    background = os.environ.get(passbook_stale.BACKGROUND_ENV, "")
    plain, sealed = _split_sealed(raw, raw)
    if background:
        wanted = sorted(set(wanted) & set(plain))
        got = plain, set()
    else:
        got = _balance_values(who, wanted, reason=STALE_REASON) if wanted else ({}, set())
    if isinstance(got, int):
        return got  # a guarded key: the broker ran this command again, holding the values, and it did the work
    # Only the process that does the work holds the lock: taken before the values were open, it was held by the
    # parent while the broker's child (above) found it taken and stopped, so nothing was ever swept.
    lock = passbook_stale.try_lock(root)  # held for the whole run
    if lock is None:
        # Someone asking gets an answer: every rotation starts a run, so "already running" was the usual reply
        # right after one. Asked again from the start, since that run may have read or changed what was read here.
        if not args.quiet and not getattr(args, "waited", False) and passbook_stale.wait_idle(root):
            args.waited = True
            return cmd_stale(args)
        print(json.dumps({"running": True}) if args.json else "A sweep is already running.")
        return 0
    record = passbook_stale.read()
    values, brokered = got
    _record_run_reads(who, STALE_REASON, wanted, values, brokered)
    passbook_stale.notice(record, values, raw)
    if background == "service":
        due = sorted(set(passbook_stale.unvouched(record, raw)) & set(sealed))
        for answer in _scan_ask("mark", "keys", due, record):
            passbook_stale.notice_marks(record, answer.get("marks") or {}, raw)
    # A key this command may not open (one limited to other apps, say) is never noticed, so a copy of its old
    # value would never be found: said, never passed over.
    unopened = sorted(key for key in wanted if key not in passbook_stale.RECORDS
                      and (not values.get(key) or str(values[key]).startswith("hive-sealed:")))
    for key, old in previous.items():
        if old and old != values.get(key, _plain(key, raw.get(key, ""))):
            passbook_stale.retire(record, key, old)
    report: list[dict] = []
    unreadable: list[str] = []
    # A person asking walks the home folder now; the background runs reuse the last walk's list of files until
    # it is a day old. Listed even while nothing is retired, so a rotation can sweep at once from the list.
    full = args.full or passbook_stale.due(record) or not record["files"] or not (args.quiet or args.json)
    if full:
        found, unreadable = passbook_stale.discover()
        extra_files, extra_dirs = [], []
        for item in record["extra"]:
            (extra_dirs if os.path.isdir(item) else extra_files).append(item)
        if extra_dirs:
            more, blocked = passbook_stale.discover(Path(item) for item in extra_dirs)
            found, unreadable = sorted(set(found) | set(more)), sorted(set(unreadable) | set(blocked))
        record["files"] = sorted(set(found) | set(extra_files))
        record["lastFull"] = time.time()
    if record["retired"]:
        files = sorted(set(record["files"]) | set(passbook_stale.attached_files()))
        current = {key: values.get(key) or _plain(key, raw.get(key, ""))
                   for key in {item["key"] for item in record["retired"].values()}}
        if background:
            report = _background_sweep(record, current, files, fix=args.fix, service=background == "service")
        else:
            report = passbook_stale.sweep(record, current, files=files, fix=args.fix)
    record["lastSweep"] = time.time()
    passbook_stale.write(record)
    passbook_stale.prune_backups()
    holding = passbook_stale.holders({item["key"]: float(item.get("at") or 0) for item in record["retired"].values()})
    if args.json:
        print(json.dumps({"retired": len(record["retired"]), "files": len(record["files"]),
                          "copies": [{field: item.get(field) for field in ("file", "var", "key", "status", "why", "attached")}
                                     for item in report],
                          "unreadable": [passbook_stale.display(item) for item in unreadable],
                          "notOpened": unopened, "needsRestart": holding}))
        return 0
    for item in unreadable[:20]:
        print(f"could not look in: {passbook_stale.display(item)}")
    if unopened:
        print(f"could not open here, so copies of their old values are not looked for: {', '.join(unopened)}")
    if not record["retired"]:
        if not args.quiet:
            print("No replaced value is remembered yet. From now on, every key replaced on this machine is.")
        return 0
    _stale_report(report, holding, quiet=args.quiet)
    if any(item["status"] == "found" for item in report):
        print("\nFix them:  passbook stale --fix")
    return 0


def cmd_sink(args: argparse.Namespace) -> int:
    """Pushes that no installed tool can do by name. Used by recorded commands.

    `cf-secrets-store`: the Cloudflare API edits a Secrets Store secret by id
    and wrangler's `update` wants the id too, so there is no single command to
    replay. This looks the name up and creates or replaces it. The value comes
    from `$PASSBOOK_KEY`'s variable (set by a push), else stdin.
    """
    import passbook_sinks

    rest = list(args.rest or [])
    if args.sink_kind == "gh-secret":
        return _sink_gh_secret(rest)
    if args.sink_kind == "env-file":
        return _sink_env_file(rest)
    parser = argparse.ArgumentParser(prog="passbook sink cf-secrets-store")
    parser.add_argument("store")
    parser.add_argument("name")
    parser.add_argument("--scopes", default="workers")
    parser.add_argument("--token-key", dest="token_key", default="CLOUDFLARE_API_TOKEN")
    parser.add_argument("--account-key", dest="account_key", default="CLOUDFLARE_ACCOUNT_ID")
    args = parser.parse_args(rest)
    source = os.environ.get("PASSBOOK_KEY", "")
    value = os.environ.get(source, "") if source else ""
    if not value and not sys.stdin.isatty():
        value = sys.stdin.read().strip()
    if not value:
        return _fail("No value to push: run this through `passbook push`, or pipe the value in.")
    token = os.environ.get(args.token_key, "")
    account = os.environ.get(args.account_key, "")
    if not token or not account:
        missing = [name for name, got in ((args.token_key, token), (args.account_key, account))
                   if not got]
        return _fail(f"Needs {', '.join(missing)} in the environment.",
                     f"Run it under:  passbook run --only {args.token_key} --only "
                     f"{args.account_key} -- passbook sink …")
    scopes = [part.strip() for part in (args.scopes or "workers").split(",") if part.strip()]
    ok, detail = passbook_sinks.cf_store_put(args.store, args.name, value, account=account,
                                             token=token, scopes=scopes)
    import passbook_services

    detail = passbook_services.redact(detail, value)
    if not ok:
        return _fail(f"Secrets Store: {detail}")
    print(f"Secrets Store: {args.name} {detail}")
    return 0


# ── GitHub: a connection, and secrets set through its API ──────────────────


def _self_command() -> list[str]:
    """How to run this same PassBook again as a child process."""
    argv0 = sys.argv[0] if sys.argv[0] and os.access(sys.argv[0], os.X_OK) else ""
    if argv0.endswith(".py"):
        return [sys.executable, argv0]
    return [argv0] if argv0 else [sys.executable, "-m", "passbook_cli"]


def _github_token(app: str) -> str:
    """The connection's token if THIS process may hold it, else ""."""
    import passbook_github as github

    if os.environ.get("PASSBOOK_GRANT") and os.environ.get(github.TOKEN_KEY):
        return os.environ[github.TOKEN_KEY]
    _use_broker_for_sealed_values(app, "use the GitHub connection", (github.TOKEN_KEY,))
    token = ""
    for path in passbook._scoped_paths():
        token = passbook._read(path).get(github.TOKEN_KEY, token)
    return token


def _github_client(app: str):
    """A client for the connected account: direct when this process may hold
    the token, through the broker's proxy on a machine that seals reads."""
    import passbook_github as github

    token = _github_token(app)
    if token:
        return github.Client(github.direct_transport(token))
    if github.TOKEN_KEY in set(passbook.key_names()):
        try:
            import passbook_broker

            if passbook_broker.running():
                return github.Client(github.broker_transport(app))
        except ImportError:
            pass
        raise github.GitHubError("The GitHub connection is encrypted and the vault is shut. "
                                 "Sign in first:  passbook signin")
    raise github.GitHubError("GitHub is not connected.  Connect it:  passbook github connect")


def _github_json(args, payload) -> int:
    print(json.dumps(payload, indent=2 if not getattr(args, "compact", False) else None))
    return 0 if payload.get("ok", True) else 1


def cmd_github_status(args: argparse.Namespace) -> int:
    import passbook_github as github

    state = github.status()
    pending = _github_pending()
    if pending:
        state["pending"] = pending
    if args.json:
        print(json.dumps(state, indent=2))
        return 0
    if pending and pending.get("userCode"):
        print(f"Waiting for you on GitHub: enter {pending['userCode']} at {pending.get('verificationUri')}")
    if not state.get("connected"):
        print("GitHub is not connected.")
        print("Connect it:  passbook github connect")
        return 0
    how = {"device": "signed in on github.com", "gh": "from the GitHub CLI login",
           "token": "a token you pasted"}.get(state.get("method", ""), state.get("method", ""))
    print(f"GitHub: connected as {state.get('account') or '?'} ({how})")
    print(f"The token is the store key {github.TOKEN_KEY}; it is never printed.")
    return 0


def _github_pending_path() -> Path:
    return passbook.root() / "github-device.json"


def _github_pending() -> dict:
    """A device sign-in waiting for its code, for the window to show. The user
    code only: the device code is a bearer for the sign-in and stays in the
    process that is polling."""
    try:
        data = json.loads(_github_pending_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if data.get("expiresAt") and float(data["expiresAt"]) < time.time() and not data.get("error"):
        return {}
    return data


def _github_set_pending(data: dict | None) -> None:
    path = _github_pending_path()
    if data is None:
        try:
            path.unlink()
        except OSError:
            pass
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(data, handle)


def cmd_github_connect(args: argparse.Namespace) -> int:
    """Connect a GitHub account. Asks before it takes anything.

    Device flow with your OAuth app (`--client-id`), your `gh` login
    (`--from-gh`, after a yes), or a token you paste (`--token-stdin`, or a
    hidden prompt).
    """
    import passbook_github as github

    who = caller("passbook-github", args)
    interactive = sys.stdin.isatty() and not args.token_stdin
    scope = github.REPO_SCOPE + (f" {github.ORG_SCOPE}" if args.org else "")
    client_id = (args.client_id or os.environ.get(github.CLIENT_ID_KEY, "")
                 or passbook.load().get(github.CLIENT_ID_KEY, "")).strip()
    method = ("token" if args.token_stdin else "gh" if args.from_gh
              else "device" if args.device else "")
    if not method:
        if not interactive:
            return _fail("Say how to connect: --device (with --client-id), --from-gh, or --token-stdin.")
        if github.gh_login_available():
            answer = input("The GitHub CLI is signed in on this machine. Use that login for "
                           "PassBook? It copies gh's token into your store, encrypted like "
                           "your other keys. [y/N] ").strip().lower()
            method = "gh" if answer.startswith("y") else ""
        if not method:
            method = "device" if client_id else "token"

    try:
        if method == "gh":
            if not args.from_gh and not interactive:
                return _fail("Using the gh login needs --from-gh.")
            if args.from_gh and not args.yes and interactive:
                answer = input("Copy the GitHub CLI's login into PassBook? [y/N] ").strip().lower()
                if not answer.startswith("y"):
                    return _fail("Left alone; nothing was saved.")
            elif args.from_gh and not args.yes:
                return _fail("Copying gh's login needs a yes: pass --yes.")
            token = github.gh_token()
        elif method == "device":
            if not client_id:
                return _fail(
                    "Device sign-in needs your GitHub OAuth app's client id (with device flow on).",
                    "Pass --client-id, or set PASSBOOK_GITHUB_CLIENT_ID.\n"
                    "Or: passbook github connect --from-gh, or paste a token.")
            started = github.device_start(client_id, scope)
            expires = time.time() + int(started.get("expires_in") or 900)
            _github_set_pending({"userCode": started.get("user_code"),
                                 "verificationUri": started.get("verification_uri"),
                                 "expiresAt": expires})
            if args.json:
                print(json.dumps({"userCode": started.get("user_code"),
                                  "verificationUri": started.get("verification_uri")}), flush=True)
            else:
                print(f"Open {started.get('verification_uri')} and enter  {started.get('user_code')}",
                      flush=True)
                print("Waiting for you to approve it on GitHub…", flush=True)
            try:
                token = github.device_wait(client_id, started)
            except github.GitHubError as error:
                _github_set_pending({"error": str(error), "expiresAt": time.time() + 120})
                raise
        else:
            if args.token_stdin:
                token = sys.stdin.read().strip()
            else:
                print("Paste a GitHub token. A fine-grained one needs \"Secrets: read and write\" "
                      "on the repositories you will use; a classic one needs the repo scope.")
                print("Make one at https://github.com/settings/personal-access-tokens/new")
                try:
                    token = hidden_input("Token: ").strip()
                except (EOFError, KeyboardInterrupt):
                    print(file=sys.stderr)
                    return _fail("Cancelled; nothing was saved.")
            if not token:
                return _fail("No token given; nothing was saved.")
        details = github.connection_from(github.Client(github.direct_transport(token)), method=method)
    except github.GitHubError as error:
        return _fail(str(error))

    written = _write_values({github.TOKEN_KEY: token}, overwrite=True, app=who,
                            interactive=interactive)
    if written is None:
        _github_set_pending(None)
        return 1
    github.save_connection({**details, "scope": scope if method == "device" else ""})
    _github_set_pending(None)
    bound = _github_bind_host()
    result = {"ok": True, "connected": True, "account": details["account"], "method": method,
              "boundToApi": bound}
    if args.json:
        print(json.dumps(result))
        return 0
    print(f"GitHub connected as {details['account']}.")
    print(f"The token is stored as {github.TOKEN_KEY}, "
          + ("encrypted like your other keys." if written.get("sealed") else "in this store."))
    if bound:
        print("It is bound to api.github.com: it may only be sent there, and is never printed.")
    print("Send keys to GitHub:  passbook github push")
    return 0


def _github_bind_host() -> bool:
    """On a machine that seals reads, bind the token to api.github.com.

    There the CLI never holds the token, so listing repositories and checking
    names goes through the broker's proxy, which only sends a key to hosts it
    is bound to. Bound here, said out loud, and only then.
    """
    try:
        import passbook_access as access
        import passbook_broker
        import passbook_github as github
    except ImportError:
        return False
    try:
        policy = access.read_policy()
        if passbook_broker.reads_mode(policy) != "sealed":
            return False
        access.set_guard(github.TOKEN_KEY, policy, destinations=["api.github.com"])
        access.write_policy(policy)
        return True
    except Exception:  # noqa: BLE001 — the connection works without it; say nothing false
        return False


def cmd_github_disconnect(args: argparse.Namespace) -> int:
    import passbook_github as github

    state = github.status()
    if not state.get("connected") and not state.get("tokenStored"):
        github.forget_connection()
        print("GitHub was not connected.")
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            return _fail("Disconnecting needs a yes: pass --yes.")
        if not input(f"Disconnect GitHub ({state.get('account') or 'this account'}) and delete "
                     "its token from PassBook? Secrets already set on GitHub stay. [y/N] "
                     ).strip().lower().startswith("y"):
            return _fail("Left connected.")
    if not _confirm_change("delete", [github.TOKEN_KEY], reason="disconnect GitHub",
                           app=caller("passbook-github", args)):
        return 1
    passbook.remove_values([github.TOKEN_KEY])
    github.forget_connection()
    if args.json:
        print(json.dumps({"ok": True, "connected": False}))
        return 0
    print("GitHub disconnected. Its token is gone from PassBook; revoke it on GitHub too if "
          "you are done with it.")
    return 0


def cmd_github_targets(args: argparse.Namespace) -> int:
    import passbook_github as github

    try:
        client = _github_client(caller("passbook-github", args))
        repos = client.repos()
        orgs = client.orgs()
    except github.GitHubError as error:
        return _fail(str(error))
    if args.json:
        print(json.dumps({"repos": repos, "orgs": orgs}, indent=2))
        return 0
    for repo in repos:
        print(f"{repo['repo']}{'' if repo['admin'] else '   (not admin: cannot set secrets)'}")
    for org in orgs:
        print(f"org: {org}")
    return 0


def cmd_github_environments(args: argparse.Namespace) -> int:
    import passbook_github as github

    try:
        names = _github_client(caller("passbook-github", args)).environments(args.repo)
    except github.GitHubError as error:
        return _fail(str(error))
    if args.json:
        print(json.dumps({"repo": args.repo, "environments": names}, indent=2))
        return 0
    print("\n".join(names) if names else f"{args.repo} has no environments.")
    return 0


def cmd_github_check(args: argparse.Namespace) -> int:
    """Which of these secret names already exist there, and when they changed."""
    import passbook_github as github

    try:
        where = github.target(args.repo, args.env, args.org, args.visibility)
        client = _github_client(caller("passbook-github", args))
        rows = []
        for name in args.names:
            try:
                clean = github.secret_name(name)
            except github.GitHubError as error:
                rows.append({"name": name, "valid": False, "error": str(error)})
                continue
            found = client.existing(where, clean)
            rows.append({"name": clean, "valid": True, "exists": bool(found),
                         "updatedAt": (found or {}).get("updatedAt", "")})
    except github.GitHubError as error:
        return _fail(str(error))
    if args.json:
        print(json.dumps({"target": where, "secrets": rows}, indent=2))
        return 0
    for row in rows:
        if not row["valid"]:
            print(f"  {row['name']}: {row['error']}")
        else:
            print(f"  {row['name']}: " + (f"exists, updated {row['updatedAt']}" if row["exists"]
                                          else "new"))
    return 0


def _github_spec(where: dict, name: str) -> list[str]:
    """`passbook push` arguments for one secret at `where`."""
    if where.get("org"):
        return ["--to", f"gh-org:{where['org']}:{name}", "--visibility",
                where.get("visibility", "private")]
    spec = ["--to", f"gh:{where['repo']}:{name}"]
    return spec + (["--env", where["env"]] if where.get("env") else [])


def _github_run_plan(where: dict, items: list, overwrite: set, *, app: str, quiet: bool) -> list:
    """Send each (key, name) with `passbook push`, one process per key.

    One process each because on a machine that seals reads, a push re-runs
    itself under a grant for exactly its key; a single process holding every
    key the person picked would be a grant wider than any one push needs.
    """
    results = []
    for item in items:
        key, name = item["key"], item["name"]
        command = [*_self_command(), "push", key, *_github_spec(where, name)]
        if name in overwrite:
            command.append("--overwrite")
        environment = {**os.environ, "PASSBOOK_APP": app}
        done = subprocess.run(command, env=environment, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL)
        detail = ""
        for text in (done.stderr, done.stdout):
            lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
            if lines:
                detail = lines[-1]
                break
        results.append({"key": key, "name": name, "ok": done.returncode == 0,
                        "detail": detail[:300]})
        if not quiet:
            print(f"  {'ok  ' if done.returncode == 0 else 'FAIL'} {key} → {name}"
                  + ("" if done.returncode == 0 else f" — {detail}"), flush=True)
    return results


def _pick(prompt: str, options: list[str], *, many: bool, allow_empty: bool = False) -> list[str]:
    """Choose by number; a long list is searched first. Returns the choices."""
    if not options:
        if allow_empty:
            return []
        raise EOFError
    while True:
        if len(options) <= 12:
            print(f"{prompt}:")
            shown = list(options)
        else:
            query = input(f"{prompt} (type to search, Enter for all): ").strip().lower()
            shown = [option for option in options if query in option.lower()][:40]
            if not shown:
                print("  nothing matches")
                continue
        for index, option in enumerate(shown, start=1):
            print(f"  {index:>2}  {option}")
        answer = input("Pick " + ("one or more, e.g. 1,3" if many else "one")
                       + (" (Enter for none)" if allow_empty else "") + ": ").strip()
        if not answer and allow_empty:
            return []
        try:
            picked = [shown[int(part) - 1] for part in re.split(r"[,\s]+", answer) if part]
        except (ValueError, IndexError):
            print("  pick by the numbers shown")
            continue
        if picked and (many or len(picked) == 1):
            return list(dict.fromkeys(picked))
        print("  pick " + ("at least one" if many else "exactly one"))


def cmd_github_push(args: argparse.Namespace) -> int:
    """Send PassBook keys to GitHub as secrets: pick keys, a place, names; review; send.

    Everything shown is a name. Values are read, sealed to GitHub's key and
    sent by `passbook push`, one key per process, and recorded so a rotation
    sends them again under the same (possibly renamed) secret name.
    """
    import passbook_github as github

    who = caller("passbook-github", args)
    if args.plan_stdin:
        try:
            plan = json.loads(sys.stdin.read() or "{}")
            where = github.target(**{k: plan.get("target", {}).get(k, "") for k in ("repo", "env", "org")},
                                  visibility=plan.get("target", {}).get("visibility") or "private")
            items = [{"key": str(item["key"]), "name": github.secret_name(item.get("name") or item["key"])}
                     for item in plan.get("items", [])]
            overwrite = {github.secret_name(name) for name in plan.get("overwrite", [])}
        except (ValueError, KeyError, TypeError, github.GitHubError) as error:
            return _fail(f"The plan could not be read: {error}")
        missing = [item["key"] for item in items if item["key"] not in set(passbook.key_names())]
        if missing:
            return _fail(f"Not in this store: {', '.join(missing)}")
        results = _github_run_plan(where, items, overwrite, app=who, quiet=True)
        payload = {"ok": all(r["ok"] for r in results), "target": where, "results": results}
        print(json.dumps(payload, indent=2))
        return 0 if payload["ok"] else 1

    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    try:
        client = _github_client(who)
        keys = list(args.keys)
        held = [name for name in passbook.key_names() if not name.startswith("PASSBOOK_")]
        if not keys:
            if not interactive:
                return _fail("Name the keys:  passbook github push KEY… --repo OWNER/NAME")
            keys = _pick("Keys to send", held, many=True)
        unknown = [key for key in keys if key not in set(passbook.key_names())]
        if unknown:
            return _fail(f"Not in this store: {', '.join(unknown)}")

        repo, env, org, visibility = args.repo, args.env, args.org, args.visibility
        if not repo and not org:
            if not interactive:
                return _fail("Say where: --repo OWNER/NAME [--env ENV], or --org ORG.")
            kind = input("Send to a [r]epository or an [o]rganisation? [r] ").strip().lower()
            if kind.startswith("o"):
                org = _pick("Organisation", client.orgs(), many=False)[0]
                visibility = input("Which repositories may use it: [p]rivate ones or [a]ll? [p] "
                                   ).strip().lower().startswith("a") and "all" or "private"
            else:
                repos = client.repos()
                usable = [r["repo"] for r in repos if r["admin"]] or [r["repo"] for r in repos]
                repo = _pick("Repository", usable, many=False)[0]
                environments = client.environments(repo)
                if environments:
                    chosen = _pick(f"Environment in {repo}", environments, many=False,
                                   allow_empty=True)
                    env = chosen[0] if chosen else ""
        where = github.target(repo, env, org, visibility)

        renames = dict(part.split("=", 1) for part in (args.name or []) if "=" in part)
        items = []
        for key in keys:
            proposed = renames.get(key, key)
            while True:
                if interactive and not args.yes:
                    typed = input(f"GitHub secret name for {key} [{proposed}]: ").strip()
                    proposed = typed or proposed
                try:
                    items.append({"key": key, "name": github.secret_name(proposed)})
                    break
                except github.GitHubError as error:
                    if not interactive or args.yes:
                        raise
                    print(f"  {error}")
                    proposed = key if proposed != key else ""

        names = [item["name"] for item in items]
        if len(set(names)) != len(names):
            raise github.GitHubError("Two keys would land on the same secret name.")
        overwrite: set = set()
        for item in list(items):
            found = client.existing(where, item["name"])
            if not found:
                continue
            said = f"{item['name']} already exists in {github.describe(where)} (updated {found['updatedAt'] or 'at an unknown time'})"
            if args.overwrite:
                overwrite.add(item["name"])
            elif interactive:
                if input(f"{said}. Replace it? [y/N] ").strip().lower().startswith("y"):
                    overwrite.add(item["name"])
                else:
                    items.remove(item)
            else:
                raise github.GitHubError(f"{said}. Pass --overwrite to replace it.")
    except github.GitHubError as error:
        return _fail(str(error))
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        return _fail("Cancelled; nothing was sent.")

    if not items:
        print("Nothing to send.")
        return 0
    print(f"\nTo {github.describe(where)}:")
    for item in items:
        print(f"  {item['key']:<32} → {item['name']}"
              + ("   (replaces the existing one)" if item["name"] in overwrite else ""))
    if interactive and not args.yes:
        if not input(f"Send {len(items)} secret(s)? [y/N] ").strip().lower().startswith("y"):
            return _fail("Nothing was sent.")
    results = _github_run_plan(where, items, overwrite, app=who, quiet=False)
    failed = [r for r in results if not r["ok"]]
    print(f"\n{len(results) - len(failed)} of {len(results)} sent"
          + (". Each is recorded; `passbook rotate KEY` sends it again." if not failed else ""))
    return 1 if failed else 0


def _sink_help() -> str:
    try:
        import passbook_sinks

        return passbook_sinks.SPEC_HELP
    except ImportError:
        return ""


def _standing_source(name: str) -> tuple[str, str]:
    """Which workspace's store holds this key, and what it holds on disk.

    Resolved the way the broker resolves it — the most specific store that
    lists the name wins — so the escrow is keyed exactly where the broker will
    look for it. ("", "") when no store lists it.
    """
    here = passbook.workspace() or passbook.ROOT_WORKSPACE_ID
    selected = passbook.workspace_env_path(here)
    found = ("", "")
    for path in passbook._scoped_paths():
        try:
            raw = passbook.parse_env_text(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError):
            continue
        if name in raw:
            found = (here if path == selected else passbook.ROOT_WORKSPACE_ID, raw[name])
    return found


def _standing_stored() -> dict[str, dict[str, str]]:
    """{workspace: {name: what its store holds}}, for every workspace with escrow."""
    import passbook_standing as standing

    out: dict[str, dict[str, str]] = {}
    for row in standing.entries(root=passbook.root()):
        space = row["workspace"]
        if space in out:
            continue
        try:
            out[space] = passbook.parse_env_text(
                passbook.workspace_env_path(space).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            out[space] = {}
    return out


def cmd_standing(args: argparse.Namespace) -> int:
    """Which keys an app may use while the vault is locked. Never a value."""
    import passbook_standing as standing

    rows = standing.entries(root=passbook.root(), stored=_standing_stored())
    if getattr(args, "json", False):
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No key has standing access. Every sealed key waits for a sign-in.")
        print("Give one:  passbook standing add KEY --app <name>")
        return 0
    notes = {"current": "", "stale": "  (changed since; refreshed at the next sign-in)",
             "gone": "  (no longer in the store; not served)", "unknown": ""}
    for row in rows:
        where = "" if row["workspace"] == passbook.ROOT_WORKSPACE_ID else f" [{row['workspace']}]"
        print(f"{row['key']}{where}: {', '.join(row['apps'])}{notes.get(row['state'], '')}")
    return 0


def cmd_standing_add(args: argparse.Namespace) -> int:
    """Let named apps use named keys while the vault is locked."""
    import passbook_standing as standing

    ok, why = standing.available()
    if not ok:
        return _fail("Standing access needs an OS keystore on this machine.", why)
    try:
        apps = standing._clean_apps(args.app or [])
    except standing.StandingError as error:
        return _fail(str(error))

    plan: list[tuple[str, str, str]] = []
    for name in args.keys:
        owner, stored = _standing_source(name)
        if not owner:
            return _fail(f"{name} is not in this store.", f"Add it first:  passbook add {name}")
        if not str(stored).startswith("hive-sealed:"):
            print(f"{name} is readable without signing in already, so it needs no standing access.")
            continue
        plan.append((name, owner, stored))
    if not plan:
        return 0
    if len({owner for _, owner, _ in plan}) > 1:
        return _fail("Those keys live in different workspaces' stores.",
                     "Give standing access to one workspace's keys at a time.")

    names = ", ".join(name for name, _, _ in plan)
    if not args.yes:
        print(f"This lets {', '.join(apps)} use {names} while the vault is locked, "
              "with nobody signed in.")
        print("\nThe cost, stated plainly:")
        print("  · a copy is sealed under a key in the OS keystore, and ANY program")
        print("    running as you can fetch that key and open the copy")
        print("  · the app name is a claim unless you pin it:  passbook pin <app> -- <command>")
        print("\nWhat it narrows, against  passbook vault --stay-open on:  only these keys")
        print("are exposed that way, and only these apps are served them.")
        print("\nRe-run with --yes to accept that.")
        return 1

    module = _vault_or_fail()
    if module is None:
        return 1
    owner = plan[0][1]
    opened = _open_vault(module, "", from_stdin=getattr(args, "password_stdin", False),
                         workspace="" if owner == passbook.ROOT_WORKSPACE_ID else owner)
    if opened is None:
        return 1
    dek, profile = opened
    # `--app` names who RECEIVES access here, so it cannot also say who asked.
    who = os.environ.get("PASSBOOK_APP", "").strip() or "passbook-standing"
    kept = []
    for name, owner, stored in plan:
        try:
            if module.is_sealed(stored):
                value = module.unseal_value(name, stored, dek, profile_id=profile)
            else:
                import passbook_seal

                value = passbook_seal.unseal_value(stored)
            result = standing.keep(name, value, stored, apps=apps, workspace=owner,
                                   root=passbook.root(), by=who)
        except Exception as error:  # noqa: BLE001 — name the key that failed, never its value
            return _fail(f"Could not keep {name}: {error}")
        kept.append(result)
    try:
        import passbook_stamp

        for app in apps:
            passbook_stamp.stamp(op="keep", keys=[row["key"] for row in kept], app=app,
                                 granted=True, reason=f"standing access, given by {who}",
                                 workspace=owner)
    except Exception:  # noqa: BLE001 — a missing ledger must not undo the grant
        pass
    print(f"{names}: usable by {', '.join(apps)} while the vault is locked.")
    print(f"\nRun it under that name:  passbook run --app {apps[0]} --only {plan[0][0]} -- <command>")
    print("Take it back:           passbook standing remove "
          f"{plan[0][0]}{' --app ' + apps[0] if len(apps) == 1 else ''}")
    return 0


def cmd_standing_remove(args: argparse.Namespace) -> int:
    """Take standing access away. Narrowing needs no password."""
    import passbook_standing as standing

    worst = 0
    for name in args.keys:
        owner, _ = _standing_source(name)
        spaces = [owner] if owner else [row["workspace"] for row in
                                         standing.entries(root=passbook.root())
                                         if row["key"] == name]
        removed: list[str] = []
        for space in dict.fromkeys(spaces):
            removed += standing.release(name, apps=args.app or [], workspace=space,
                                        root=passbook.root())["removed"]
        if not removed:
            print(f"{name}: no standing access to take away"
                  + (f" from {', '.join(args.app)}" if args.app else ""), file=sys.stderr)
            worst = 1
            continue
        try:
            import passbook_stamp

            who = os.environ.get("PASSBOOK_APP", "").strip() or "passbook-standing"
            for app in removed:
                passbook_stamp.stamp(op="release", keys=[name], app=app, granted=True,
                                     reason=f"standing access, taken by {who}",
                                     workspace=owner or passbook.ROOT_WORKSPACE_ID)
        except Exception:  # noqa: BLE001
            pass
        print(f"{name}: {', '.join(removed)} now waits for a sign-in like everything else.")
    return worst


def cmd_remove(args: argparse.Namespace) -> int:
    """Delete keys. The one operation that can break another app on this box."""
    if not _confirm_change("delete", args.keys, reason="remove a credential",
                           app=caller("passbook-delete", args)):
        return 1
    try:
        result = passbook.remove_values(args.keys)
    except passbook.ContainerisedHomeError as error:
        return _fail(str(error))
    # Recorded, because this is the one mutation that can break another app and
    # it was the only one leaving no trace: the record showed credentials
    # arriving and never showed them going.
    if result["removed"]:
        try:
            import passbook_stamp

            passbook_stamp.stamp(op="remove", keys=result["removed"],
                                 app=caller("passbook-delete", args),
                                 reason="deleted from the store")
        except Exception:  # noqa: BLE001 — a missing ledger must not fail a delete
            pass
        try:
            import passbook_standing

            for name in result["removed"]:
                passbook_standing.forget_key(name, root=passbook.root())
        except Exception:  # noqa: BLE001 — the broker never serves a removed name anyway
            pass
        print(f"removed: {', '.join(result['removed'])}")
    if result["absent"]:
        print(f"not in the store: {', '.join(result['absent'])}")
    return 0


def _sealed_run(command: list[str], who: str, args: argparse.Namespace,
                reason: str = "") -> int | None:
    """Run under a grant, with the child's output scrubbed as it streams.

    Returns None when this machine has no reason to — no grants installed, no
    guarded key in the store, and reads left open — in which case `run` execs
    the child directly as it always has. Filtering a stream costs a pipe and two
    threads where an exec costs nothing, and imposing that on a machine that has
    not asked for the guarantee would be paying for a promise nobody made.

    When it does apply, the child still gets real values: this changes where the
    output goes, not what the process holds. `printenv` returns markers, and
    `wrangler deploy` deploys.
    """
    try:
        import passbook_access as access
        import passbook_broker
        import passbook_grant
    except ImportError:
        return None

    policy = access.read_policy()
    sealed = passbook_broker.reads_mode(policy) == "sealed"
    guarded = set(passbook_grant.guarded(policy))
    wanted = list(args.only or []) or passbook.key_names()
    # A stored value wins over the caller's environment by design, so that a
    # caller cannot substitute one under a trusted name. That is right for a
    # credential and wrong for a service's own configuration: the collector's
    # LaunchAgent sets AGENT_TELEMETRY_PORT=8798, the store happens to hold that
    # same NAME with another machine's port in it, and wrapping the collector
    # silently moved it to a port something else already had. It crash-looped
    # with an EADDRINUSE naming a port nobody configured.
    #
    # `--keep` is the caller saying which names are its own. Handled by not
    # requesting them at all rather than by reordering the merge: a key that is
    # never resolved cannot overwrite anything, cannot reach the child's
    # environment by another route, and does not appear in the grant.
    # getattr, not args.keep: `_sealed_run` is reached from more than one
    # verb and from tests that build their own Namespace, and a hard
    # attribute lookup turned a new flag into an AttributeError for every
    # caller that predates it.
    for name in (getattr(args, "keep", None) or []):
        while name in wanted:
            wanted.remove(name)
    involved = guarded.intersection(wanted)
    # A pin is checked where the spawn happens, which is the broker — so an app
    # with one has to go there, exactly as a guarded key does. Without this the
    # pin holds for every caller except the command a person actually types:
    # `run` would exec the child itself and consult nothing. It was written
    # that way, tested green against the broker, and did nothing at all the
    # first time it was tried from a shell.
    pinned = passbook_grant.pin_for(who, policy).get("mode") == "pinned"
    if not sealed and not involved and not pinned:
        return None
    if not passbook_broker.running():
        # Without a broker there is nobody to hold the values on our behalf, and
        # doing it here would mean this process reads them — which is the thing
        # sealed mode exists to stop. Saying so beats running the command with
        # no credentials and letting it fail as an auth error.
        if sealed or involved:
            return _fail("This machine seals credential reads, but no broker is running.",
                         "Start one:  passbook broker start")
        # A pin alone must not strand the machine. The standard is explicit that
        # a policy is enforced BY a broker and a box without one is never locked
        # out by one — and unlike sealed reads, refusing here would protect
        # nothing: on a store this process can already read, the values flow the
        # same way they always did. The threat a pin is for is a program that
        # quietly became different code, and that program does not stop the
        # broker; a person who does could read the store directly anyway.
        #
        # So it runs — and says plainly that it could not check, because the one
        # unacceptable outcome is implying a coverage that did not happen.
        print(f"warning: {who} is pinned, but no broker is running to check what "
              f"this is.", file=sys.stderr)
        print("warning: running it unchecked. Start one:  passbook broker start",
              file=sys.stderr)
        return None

    # `--capture` on this path is the broker's to do: it holds the values, so it
    # runs the proxy. Asked for only when capturing, so every other run sends
    # the request it always sent.
    capture: dict[str, Any] = {}
    if getattr(args, "capture", False):
        # A broker started before capture existed ignores a field it has never
        # heard of and hands the child real values, under a flag that promised
        # it would not. So ask first, and refuse rather than find out.
        if not passbook_broker.offers_capture():
            return _fail("The running broker predates --capture and would give the command real values.",
                         "Restart it:  passbook broker restart")
        capture = {"capture": {"hosts": getattr(args, "capture_hosts", None) or {}}}

    # The broker spawns the child and keeps the values. We get bytes it has
    # already scrubbed, which is why this is a socket round trip rather than the
    # `os.execvpe` below: an exec would need the values in THIS process first.
    answer = passbook_broker.spawn_streaming(
        command, wanted, app=who, reason=reason or f"run {Path(command[0]).name}",
        project=passbook.project(), named=bool(args.only), **capture)
    if answer is None:
        return _fail("The broker did not answer.", "Check it:  passbook broker start")
    if not answer.get("ok"):
        return _fail(answer.get("error", "could not run it"))
    begin = answer.get("begin") or {}
    unnamed = sorted(key for key, why in (begin.get("why") or {}).items() if why == passbook_broker.UNNAMED_WHY)
    for key, why in (begin.get("why") or {}).items():
        if why != passbook_broker.UNNAMED_WHY:
            print(f"note: {key} was withheld — {why}", file=sys.stderr)
    if unnamed:
        # One line, not one per key: a run that named nothing would list the whole connected store.
        shown = ", ".join(unnamed[:3]) + (f" and {len(unnamed) - 3} more" if len(unnamed) > 3 else "")
        print(f"note: left out {shown}: {'it needs' if len(unnamed) == 1 else 'they need'} the owner's yes, and "
              "this run named no keys. Ask for the ones this command uses by name, and its owner is asked:  "
              f"passbook run --only {','.join(unnamed[:2])} -- <command>", file=sys.stderr)
    unscrubbed = sorted(name for name, ok in (begin.get("redacted") or {}).items() if not ok)
    if unscrubbed:
        # Saying so beats implying a completeness that is not there. A value
        # under six characters cannot be searched for without wrecking the
        # output, and the person running this should hear it from us rather
        # than discover it in a log.
        #
        # Named, up to a point. A run that did not choose its keys gets the
        # whole store, and on a real one that is seventeen ports and booleans
        # listed in full on every single command — which is not a warning, it
        # is a reason to stop reading stderr. The count is the honest part and
        # is always printed; the names stop being useful once nobody reads them.
        if len(unscrubbed) <= 5:
            print(f"note: {', '.join(unscrubbed)} "
                  f"{'is' if len(unscrubbed) == 1 else 'are'} too short to redact from output.",
                  file=sys.stderr)
        else:
            print(f"note: {len(unscrubbed)} values are too short to redact from output "
                  f"(shortest: {', '.join(unscrubbed[:3])}…). "
                  f"Name what you need with --only to see the full list.",
                  file=sys.stderr)
    if capture:
        _capture_notes(answer.get("capture") or {}, int(answer.get("exit_code") or 0))
    return int(answer.get("exit_code") or 0)


def _capture_refusal(args: argparse.Namespace) -> tuple[str, str] | None:
    """Why this run cannot be captured as asked, before anything is read.

    Returns (message, remedy), or None when it can. On the way it works out
    where each key may be sent and leaves that on `args`, so the refusal for a
    key with no host comes before the store is opened and before the command
    exists: capture that quietly fell back to the real value would be the old
    behaviour under a flag that promises the new one.
    """
    if not getattr(args, "capture", False):
        return ("--capture-host needs --capture.", "")
    if not args.only:
        # Capture is a statement about particular keys: each needs a host it
        # may go to. "Everything in the store" has no such list, and a run that
        # captured some keys and passed the rest through as real values would
        # look protected and not be.
        return ("--capture needs --only KEY: it stands in for named keys, not the whole store.",
                "Like:  passbook run --only KEY --capture --capture-host KEY=api.example.com -- <command>")
    both = sorted(set(args.only).intersection(getattr(args, "keep", None) or []))
    if both:
        return (f"--keep and --capture both name {', '.join(both)}.",
                "--keep says a name is the caller's own setting; --capture says it is a credential.")
    try:
        import passbook_capture
    except ImportError:
        return ("capture is not installed on this machine.", "")
    try:
        import passbook_access as access

        policy = access.read_policy()
    except ImportError:
        policy = {}
    try:
        args.capture_hosts = passbook_capture.parse_host_flags(getattr(args, "capture_host", None))
        args.capture_allow = passbook_capture.allowlist(args.only, policy, args.capture_hosts)
    except passbook_capture.CaptureError as error:
        return (str(error), error.remedy)
    return None


def _capture_notes(report: dict, code: int) -> None:
    """After a captured command failed, say what capture saw. Names only.

    A program that ignores HTTPS_PROXY, or will not take the per-launch
    certificate, fails as an ordinary authentication error with nothing in it
    that points here. This is the line that does.
    """
    if code == 0:
        return
    for host in sorted(report.get("distrusted") or {}):
        print(f"note: the command refused the capture certificate for {host} "
              "(it pins certificates, or trusts only the system store), so nothing was sent there.",
              file=sys.stderr)
    for host in sorted(report.get("unreachable") or {}):
        print(f"note: capture could not reach {host}.", file=sys.stderr)
    if not report.get("swapped") and not report.get("distrusted"):
        print("note: no request carrying a captured key went through the capture proxy. "
              "If this was an authentication failure, the command may not use HTTPS_PROXY.",
              file=sys.stderr)


def _captured_run(command: list[str], child: dict[str, str], args: argparse.Namespace) -> int:
    """Run the command holding stand-ins, and stay to put the values on the wire.

    `child` is the environment a plain run would have exec'd with, real values
    and all. Each captured name in it is replaced by a stand-in, and this
    process does not exec: it has to outlive the child, because it is the only
    place the values now are. Everything capture made is gone when this
    returns, and the child's exit code is ours.
    """
    import passbook_capture

    values = {name: child.get(name, "") for name in args.only}
    empty = [name for name in args.only if not values[name]]
    if empty:
        # Said above, by name, as absent or locked. Running anyway would give
        # the command a variable that is not there and a proxy with nothing to
        # swap, and the failure would read as a bad key.
        return _fail(f"--capture has no value to stand in for: {', '.join(empty)}.",
                     "The command was not run.")
    try:
        session = passbook_capture.Session(values, args.capture_allow, base_env=child).start()
    except passbook_capture.CaptureError as error:
        return _fail(str(error), error.remedy)
    try:
        for note in session.notes:
            print(f"note: {note}.", file=sys.stderr)
        short = session.unredactable()
        if short:
            print(f"note: {', '.join(short)} {'is' if len(short) == 1 else 'are'} "
                  "too short to redact from responses.", file=sys.stderr)
        code = _run_and_wait(command, {**child, **session.environment()})
    finally:
        report = session.report()
        session.stop()
    _capture_notes(report, code)
    return code


def _run_and_wait(command: list[str], environment: dict[str, str]) -> int:
    """Start the command, wait for it, and return its exit code as a shell would."""
    import signal

    try:
        process = subprocess.Popen(command, env=environment)  # noqa: S603 — argv, never a shell string
    except FileNotFoundError:
        return _fail(f"{command[0]}: command not found")
    except OSError as error:
        return _fail(f"Could not run {command[0]}: {error}")

    def forward(signum, _frame):
        try:
            process.send_signal(signum)
        except (OSError, ValueError):
            pass

    # A plain run execs, so a signal sent to it lands on the command. This one
    # stays in between, and a SIGTERM that stopped here would leave the command
    # running with a proxy that had just gone.
    previous = {}
    for name in ("SIGTERM", "SIGHUP"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            previous[signum] = signal.signal(signum, forward)
        except (ValueError, OSError):  # not the main thread; nothing to forward from
            pass
    try:
        while True:
            try:
                code = process.wait()
                break
            except KeyboardInterrupt:
                continue  # Ctrl-C reached the command too; wait for it to finish
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return 128 - code if code < 0 else code


def _rerun_under_grant(app: str, reason: str, keys: Iterable[str] | None = None, *, guarded: bool = False) -> int | None:
    """Re-run this exact command as a child the broker started, holding values.

    Replication is the one job that genuinely needs plaintext: copying a key to
    another machine means reading it. That used to be permitted by putting
    `passbook-sync` on the approved list — which any caller could type, making
    the exemption a decryption oracle with a friendly name.

    A grant cannot be typed. So instead of asking to be trusted, sync asks the
    broker to start it, and reads its values out of the environment it was born
    with. Returns None when there is nothing to do — reads are open, or we ARE
    the child already, in which case re-running would recurse forever.
    """
    if os.environ.get("PASSBOOK_GRANT"):
        return None  # this IS the grant-backed child; carry on and do the work
    try:
        import passbook_access as access
        import passbook_broker
    except ImportError:
        return None
    # `guarded`: a guarded key is handed only to a process the broker started, whatever the reads mode.
    if not guarded and passbook_broker.reads_mode(access.read_policy()) != "sealed":
        return None
    if not passbook_broker.running():
        return _fail(f"{app} needs the broker to open encrypted values, and none is running.",
                     "Start one:  passbook broker start")

    # This exact command again (a guard pattern names it the same way: `_value_for_push`).
    command = [*_self_command(), *sys.argv[1:]]
    answer = passbook_broker.spawn_streaming(
        command, list(keys) if keys is not None else passbook.key_names(), app=app,
        reason=reason, project=passbook.project())
    if answer is None:
        return _fail("The broker did not answer.", "Check it:  passbook broker start")
    if not answer.get("ok"):
        return _fail(answer.get("error", "could not run it"))
    return int(answer.get("exit_code") or 0)


def _split_only(names: Iterable[str] | None) -> list[str]:
    """`--only A,B` is two keys, the same as `--only A --only B`.

    A key name never contains a comma, and reading `A,B` as one name that no
    key has used to hand the command neither key and then announce that the
    vault was locked, which sent people to `passbook signin` on a machine that
    was already signed in.
    """
    out: list[str] = []
    for item in names or []:
        for name in str(item).split(","):
            name = name.strip()
            if name and name not in out:
                out.append(name)
    return out


def _asks_for_reasons() -> bool:
    """A person at a terminal, who can be asked. Never a script, a service or CI."""
    if os.environ.get("PASSBOOK_GRANT") or os.environ.get("CI"):
        return False
    try:
        return sys.stdin.isatty() and sys.stderr.isatty()
    except (AttributeError, ValueError):
        return False


def _run_reason(args: argparse.Namespace, command: list[str]) -> tuple[str, str]:
    """Why this run uses credentials: what was said, and the line the record keeps.

    The record always said WHO used a key and, through the broker, the command;
    never what for. An owner reading it later ("why did something read
    CLOUDFLARE_API_TOKEN at 3am?") had the command line and had to guess the
    purpose, and an agent had nowhere to put it (Liam, 2026-10-12: "the key and
    whats using it and for what is all properly recorded").

    Said with `--reason` (or `--why`), or by `PASSBOOK_REASON`, which a harness or
    an outer run sets once for everything under it. At a terminal, unsaid, it is
    asked: saying why is the default. It is never required. A script, a service
    or an agent that gives none still runs, as it did before (CONTRIBUTING: a
    read that worked must not start needing something), quietly, and is recorded
    with the command alone. Agents learn to say it from the brief and from the
    MCP tools, where `reason` is a required field.
    """
    program = Path(command[0]).name
    said = (str(getattr(args, "reason", "") or "").strip()
            or os.environ.get("PASSBOOK_REASON", "").strip())
    if not said and _asks_for_reasons():
        keys = ", ".join(args.only) if args.only else "its keys"
        print(f"Why does {program} need {keys}? (one line, recorded; Enter to skip) ",
              end="", file=sys.stderr, flush=True)
        try:
            said = sys.stdin.readline().strip()
        except (OSError, ValueError):
            said = ""
    said = " ".join(said.split())[:150]
    return said, (f"{said} (run {program})" if said else f"run {program}")


def _owner_decides(keys: list[str], app: str, reason: str, *, named: bool = True) -> tuple[dict[str, str], set[str]]:
    """Ask the owner about the keys this run would otherwise simply be handed.

    Returns the keys to withhold, each with why, and the keys the broker allowed
    (it recorded those, so `run` does not record them again).

    A value that is not encrypted is read from the file, and the broker is not
    in that path, so a key set to `ask` was handed over without anyone being
    asked. `run` is the command an agent uses, so it asks here. This is the
    honest path being honest: a program can still read an unencrypted file for
    itself, and `passbook secure` is what closes that.

    When a key needs an answer and nothing is running that could ask for one, it
    is withheld. A setting that stops applying when a daemon stops is a
    suggestion, and this one was switched on by somebody who meant it.
    """
    try:
        import passbook_access as access

        policy = access.read_policy()
        project = passbook.project()
        agent = access.agent_runtime()
    except Exception:  # noqa: BLE001 - a policy that cannot be read withholds nothing
        return {}, set()
    need = []
    for key in keys:
        try:
            if access.mode_for(app, key, policy, agent=bool(agent)).get("mode") != "ask":
                continue
            if access.decide_key(app, key, policy, project=project, agent=agent)["outcome"] == "ask":
                need.append(key)
        except Exception:  # noqa: BLE001
            continue
    if not need:
        return {}, set()
    if not named:
        # A run that named no keys asks nobody (passbook_broker._decide_many, the same rule for a sealed store).
        import passbook_broker

        return {key: passbook_broker.UNNAMED_WHY for key in need}, set()
    shown = ", ".join(need[:4]) + (f" and {len(need) - 4} more" if len(need) > 4 else "")
    print(f"PassBook: waiting for the owner to allow {shown}. "
          "They answer in PassBook or on their phone.", file=sys.stderr)
    granted = None
    try:
        import passbook_broker

        if passbook_broker.running():
            granted = passbook_broker.request_through_broker(need, app=app, reason=reason)
    except Exception:  # noqa: BLE001
        granted = None
    if granted is None:
        why = "it needs its owner's approval, and nothing is running to ask them (passbook broker start)"
        return {key: why for key in need}, set()
    said = _owner_said(need)
    return ({key: said.get(key, _OWNER_WORDS["declined"]) for key in need if key not in granted},
            {key for key in need if key in granted})


_OWNER_WORDS = {"declined": "its owner did not allow it",
                "managed-connection-required": "this workspace requires a verified connection. Use passbook use to open an approval",
                # Not a no. An expired request leaves PassBook's screen (passbook_broker.pending, 2026-12-18); the
                # same command run again brings the same card back.
                "no answer in time": "its owner did not answer while it waited, and an expired request leaves "
                                     "PassBook. Tell them, and run the same command again when they are there"}


def _owner_said(keys: Iterable[str]) -> dict[str, str]:
    """Which of these keys their owner was asked about and did not allow, in words."""
    try:
        import passbook_broker

        return {key: _OWNER_WORDS.get(said, _OWNER_WORDS["declined"])
                for key, said in passbook_broker.owner_said(keys).items()}
    except Exception:  # noqa: BLE001
        return {}


def _say_not_allowed(withheld: Mapping[str, str]) -> None:
    """One line a key, or one line for all of them when a whole store was asked for."""
    if len(withheld) > 4 and len(set(withheld.values())) == 1:
        why = next(iter(withheld.values())).replace("its owner", "their owner").replace(" it", " them")
        print(f"Not allowed: {len(withheld)} keys: {why}. Running without them.", file=sys.stderr)
        return
    for name, why in withheld.items():
        print(f"Not allowed: {name}: {why}. Running without it.", file=sys.stderr)


def _record_run_reads(app: str, reason: str, names: Iterable[str],
                      resolved: dict[str, str], brokered: Iterable[str] | None) -> None:
    """Record the keys this run hands over that the broker did not.

    A sealed value is opened by the broker, which records that read itself; a
    plaintext one was read straight from the file and left no row at all, so on
    a store that is not encrypted the record could not say a key was ever used.
    Only names, as everywhere in the record. A failed receipt never fails the
    run: the child gets its environment either way.
    """
    skip = set(brokered or ())
    handed = sorted({name for name in names
                     if name not in skip and resolved.get(name) and not os.environ.get(name)})
    if not handed:
        return
    try:
        import passbook_stamp

        passbook_stamp.stamp(op="read", keys=handed, app=app, reason=reason[:200])
    except Exception:  # noqa: BLE001 — a receipt must not fail a read
        pass


def cmd_run(args: argparse.Namespace) -> int:
    """Run a command with the store loaded as a base. The process env wins."""
    args.only = _split_only(args.only)
    command = list(args.command)
    if command and command[0] == "--":
        command.pop(0)
    if not command:
        return _fail("Nothing to run.", "Usage: passbook-run -- your-command --flags")
    try:
        # Inside Claude Code, say which chat this run is in, so an Allow in that chat's
        # permission prompt (passbook_hook.py) can be matched to it. Said once, on this
        # run's first call to the broker, and forgotten when the run is done.
        import passbook_broker
    except ImportError:
        return _cmd_run(args, command)
    passbook_broker.carry_chat_ticket(command)
    try:
        return _cmd_run(args, command)
    finally:
        passbook_broker._carried_chat()


def _say_key_notes(keys: list[str]) -> None:
    """The owner's note on each named key, on stderr before the command starts, so whoever runs it (an agent
    without PassBook's Claude Code hook above all) reads it before the key is used. Only for keys named with
    --only: a whole-store run would print every note in the store. Never stops the run."""
    if not keys:
        return
    try:
        import passbook_accounts

        notes = passbook_accounts.notes_for(keys)
    except Exception:  # noqa: BLE001
        return
    for key in keys:
        if notes.get(key):
            print(f"passbook: the owner's note on {key}: {notes[key]}", file=sys.stderr)


def _cmd_run(args: argparse.Namespace, command: list[str]) -> int:
    who = caller("passbook-run", args)
    said, reason = _run_reason(args, command)
    # Where this command is about to put a key, worked out before it runs and
    # written down only if it succeeds. `--used-in` says it for a command that
    # cannot be read (a script); a recognised one says it for itself.
    if getattr(args, "used_in", "") and not args.only:
        return _fail("--used-in needs --only KEY, to say which key lives there.")
    if getattr(args, "push_command", "") and not getattr(args, "used_in", ""):
        return _fail("--push-command needs --used-in, to name the service it pushes to.")
    if getattr(args, "push_command", "") and len(set(args.only)) != 1:
        return _fail("--push-command pushes one key; give exactly one --only KEY.")
    capturing = bool(getattr(args, "capture", False))
    if capturing or getattr(args, "capture_host", None):
        refusal = _capture_refusal(args)
        if refusal:
            return _fail(*refusal)
    try:
        plan = _run_recording_plan(command, args)
    except Exception as error:  # noqa: BLE001 — a bad label fails before anything runs
        return _fail(str(error))
    if capturing and plan:
        # This command's job is to put the key's VALUE somewhere: a secret
        # store, a deploy target. Under capture it would put the stand-in
        # there, exit 0, and be recorded as a service that holds the key.
        return _fail("This command puts the key itself on a service, and under --capture "
                     "it would put the stand-in there instead.",
                     "Run it without --capture.")
    _say_key_notes(args.only)
    sealed = _sealed_run(command, who, args, reason)
    if sealed is not None:
        if plan and sealed == 0:
            _record_sinks(*plan)
        return sealed
    try:
        # What an owner answered belongs to one run. Kept from an earlier one, it would
        # report this run's locked key as "declined".
        import passbook_broker

        passbook_broker.forget_owner_said()
    except Exception:  # noqa: BLE001
        pass
    brokered = _use_broker_for_sealed_values(who, reason, args.only or ())
    resolved = dict(_store_values())
    child = dict(resolved)
    if args.only:
        # Named keys only. `run` handing over the whole store was the reason an
        # app that needed three credentials held three hundred, and every one of
        # those was a key some dependency could read, log or ship in a crash
        # report. The default stays "everything" for compatibility; this is how
        # a caller says what it actually needs.
        keep = set(args.only)
        child = {name: value for name, value in child.items()
                 if name in keep or name not in set(passbook.key_names())}
    for name in (getattr(args, "keep", None) or []):
        # Same meaning as on the brokered path: this name belongs to the caller.
        # The process environment is merged over `child` below and would win
        # anyway, but only if the caller actually has it set — dropping the
        # stored value here means an unset one stays unset rather than quietly
        # becoming whatever the store holds.
        child.pop(name, None)
    # A key its owner wants to be asked about is asked about here too. A sealed
    # value was already decided by the broker when it opened it; one that is not
    # encrypted came straight off the file, so nothing had asked.
    brokered = set(brokered or ())
    withheld, asked = _owner_decides(
        [name for name in passbook.key_names()
         if child.get(name) and name not in brokered and not os.environ.get(name)], who, reason,
        named=bool(args.only))
    # And a sealed one its owner was asked about and did not allow. It comes back
    # unopened, exactly like a key in a locked vault, and used to be reported as
    # one: "encrypted; sign in", to somebody who had just declined.
    withheld.update({name: why for name, why in _owner_said(args.only or passbook.key_names()).items()
                     if name not in withheld and not os.environ.get(name)
                     and (not resolved.get(name) or str(resolved[name]).startswith("hive-sealed:"))})
    for name in withheld:
        child.pop(name, None)
        resolved.pop(name, None)
    _say_not_allowed(withheld)
    brokered |= asked
    # `load()` merges the process environment, so an empty result never happens.
    # The question that matters is whether the STORE's own keys resolved: if it
    # lists keys and not one of them came back, the vault is shut rather than the
    # machine being empty. Saying so here saves the child failing later with an
    # auth error that names the wrong problem.
    #
    # Judged on the whole store, before `--only` narrows it. Judged after, a
    # name the store does not hold (a typo, or `A,B` before it was split) left
    # nothing resolved and read as a locked vault on a machine that was signed
    # in, and every agent that hit it told its owner to sign in again.
    stored = passbook.key_names()
    held = set(stored)
    # A key this caller is not allowed is not a locked vault. On a sealed store with open reads the broker
    # leaves a refused key sealed, and that read as "encrypted and locked; sign in" (2026-11-24, after
    # `passbook agents set KEY --only` named the agent that then ran without the key): signing in changes
    # nothing. Say which policy withheld it instead.
    refused = _refusals([name for name in args.only if name in held and not resolved.get(name)
                         and not os.environ.get(name)], who) if args.only else {}
    store_locked = (bool(stored) and not any(resolved.get(name) for name in stored)
                    and not refused and not withheld)
    shut = [name for name in args.only
            if name in held and not resolved.get(name) and not os.environ.get(name)
            and not _sealed_refusal([name]) and name not in refused and name not in withheld]
    for name, why in refused.items():
        print(f"Refused: {name} — {why}. Running without it; signing in does not change this.", file=sys.stderr)
    if refused:
        print(f"See what governs it:  passbook agents show {next(iter(refused))}", file=sys.stderr)
    unavailable = False
    if store_locked or shut:
        # Empty values are not proof of a locked vault: this process may be
        # unable to reach the broker. Read only its status, never another key;
        # this diagnosis must not change the child's environment or authority.
        import passbook_broker
        unavailable = passbook_broker.vault_status().get("status") == "unavailable"
    if store_locked:
        if unavailable:
            print("This process cannot access PassBook; running without the stored credentials.", file=sys.stderr)
        else:
            print("The credential store is encrypted and locked; running without it.", file=sys.stderr)
            print("Sign in first:  passbook signin", file=sys.stderr)
    elif args.only:
        absent = [name for name in args.only if name not in held and not os.environ.get(name)]
        if absent:
            detail = "Check the name" if unavailable else "Nothing is locked; check the name"
            print(f"Not in the store: {', '.join(absent)}. {detail} with  passbook list", file=sys.stderr)
        if shut:
            if unavailable:
                print(f"Present but this process cannot access PassBook: {', '.join(shut)}. "
                      "Running without those stored credentials.", file=sys.stderr)
            else:
                print(f"In the store but encrypted, and not readable here: {', '.join(shut)}. "
                      "Sign in to read them:  passbook signin", file=sys.stderr)
    child.update({key: value for key, value in os.environ.items() if value})
    _record_run_reads(who, reason, args.only or stored, resolved, brokered)
    # The reason goes down with the name: a script this runs that asks PassBook
    # for a key of its own is doing it for the same purpose, and says so.
    if said:
        child["PASSBOOK_REASON"] = said
    # Hand the name down. Whatever this runs may call PassBook itself — a test
    # script asking for one key, a tool that shells out — and those reads belong
    # to whoever asked for this environment, not to `passbook-run`. Set after
    # the merge so an explicit --app beats an inherited variable.
    child["PASSBOOK_APP"] = who
    if capturing:
        return _captured_run(command, child, args)
    # Windows has no exec. `os.execvpe` is emulated there by spawning and
    # exiting, so this process returns before the child has written anything
    # and whoever captured our output gets an empty string and a success code.
    # Wait for it instead, and hand its exit code back as our own.
    #
    # A run with something to record waits too, everywhere: an exec leaves
    # nobody behind to see the exit status, and a push that failed must not be
    # recorded as a service that holds the key.
    if plan:
        try:
            code = subprocess.run(command, env=child).returncode
        except FileNotFoundError:
            return _fail(f"{command[0]}: command not found")
        except KeyboardInterrupt:
            return 130
        if code == 0:
            _record_sinks(*plan)
        return code
    if os.name == "nt":
        try:
            return subprocess.run(command, env=child).returncode
        except FileNotFoundError:
            return _fail(f"{command[0]}: command not found")
    try:
        os.execvpe(command[0], command, child)
    except FileNotFoundError:
        return _fail(f"{command[0]}: command not found")
    except OSError as error:
        return _fail(f"Could not run {command[0]}: {error}")
    return 0  # unreachable; execvpe replaces this process


def _would_ask(keys: list[str], app: str) -> list[str]:
    """Which of these would wait on their owner if this caller used them now.

    The same decision `_owner_decides` makes, open unlocks included, taken here
    without asking: a check only needs to know, and the asking is for a use.
    """
    try:
        import passbook_access as access
        import passbook_broker

        policy = access.read_policy()
        project = passbook.project()
        agent = access.agent_runtime()
        workspace = passbook.workspace() or passbook.ROOT_WORKSPACE_ID
    except Exception:  # noqa: BLE001 - a policy that cannot be read asks nothing
        return []
    try:
        # A key of a store connected to an app waits on its owner's own answer (passbook_broker._owner_only).
        connected = passbook_broker._managed_owned_names(workspace, None)
    except Exception:  # noqa: BLE001 - nothing connected that can be read: the policy alone decides
        connected = set()
    found = []
    for key in keys:
        try:
            verdict = access.decide_key(app, key, policy, project=project, agent=agent)
            if key in connected:
                verdict = passbook_broker._owner_only(verdict, app, key, root=None, workspace=workspace, agent=agent)
            if verdict["outcome"] == "ask":
                found.append(key)
        except Exception:  # noqa: BLE001
            continue
    return found


def _refusals(keys: list[str], app: str) -> dict[str, str]:
    """Which of these the policy refuses, and in whose words.

    A key that is present, unsealed, and still did not arrive was REFUSED, and
    that is a third state beside "encrypted" and "missing". Reporting it as
    either sends the reader to the wrong repair: `passbook signin` unlocks
    nothing that was not locked, and `passbook add` overwrites a credential that
    was never gone. The reason is already computed by the thing that refused it,
    so it is quoted rather than guessed at.
    """
    try:
        import passbook_access as access
        import passbook_broker
    except ImportError:
        return {}
    # A bound is something the BROKER enforces. With none running, a caller
    # reads the file and the policy is not in the path at all — so reporting a
    # refusal here would be describing a machine other than this one.
    try:
        if not passbook_broker.running():
            return {}
    except Exception:  # noqa: BLE001
        return {}
    try:
        policy = access.read_policy()
        project = passbook.project()
    except Exception:  # noqa: BLE001 — a policy we cannot read refuses nothing
        return {}
    found = {}
    for key in keys:
        try:
            verdict = access.decide_key(app, key, policy, project=project)
        except Exception:  # noqa: BLE001
            continue
        if verdict.get("outcome") == "refuse":
            found[key] = str(verdict.get("why") or "refused by this machine's policy")
    return found


def _report_withheld(absent: list[str], app: str) -> None:
    """Say which of three things happened to each key that did not arrive."""
    held = set(passbook.key_names())
    gone = [key for key in absent if key not in held]
    present = [key for key in absent if key in held]
    refused = _refusals(present, app)
    locked = [key for key in present if key not in refused]

    if gone:
        print(f"Not in this store: {', '.join(gone)}", file=sys.stderr)
        print(f"Add with:  passbook add {gone[0]}", file=sys.stderr)
    for key, why in refused.items():
        print(f"Refused: {key} — {why}", file=sys.stderr)
    if refused:
        print("See:  passbook group list", file=sys.stderr)
    if locked:
        print(f"In the store but encrypted: {', '.join(locked)}", file=sys.stderr)
        print("Sign in to read them:  passbook signin", file=sys.stderr)


def _sealed_refusal(keys: list[str]) -> str:
    """Why these keys may not be printed, or "" if they may.

    Two reasons, and they read differently on purpose. A guarded key is refused
    on a machine that is otherwise wide open, because somebody bound that
    specific key and meant it. Sealed reads refuse everything, because somebody
    decided this machine does not hand values to callers it did not start.
    """
    try:
        import passbook_access as access
        import passbook_broker
        import passbook_grant
    except ImportError:
        return ""
    if os.environ.get(passbook_grant.GRANT_ENV):
        # Already inside a grant: this process was given these on purpose and
        # printing them changes nothing about where they have got to.
        return ""
    policy = access.read_policy()
    guarded = set(passbook_grant.guarded(policy)).intersection(keys)
    if guarded:
        return (f"{', '.join(sorted(guarded))} "
                f"{'is' if len(guarded) == 1 else 'are'} guarded and never printed.")
    if passbook_broker.reads_mode(policy) == "sealed":
        return "This machine does not print credential values."
    return ""


def cmd_get(args: argparse.Namespace) -> int:
    """Named values, as JSON, for a script that cannot ask the broker itself.

    Deliberately named keys rather than "everything": a script that says what it
    needs leaves a receipt that says the same, and gets held to a policy that
    can be written about it. `run` fills a whole environment because it has to;
    this does not.
    """
    wanted = [key.strip() for key in args.keys if key.strip()]
    if not wanted:
        return _fail("Which keys?", "Usage: passbook get --json KEY [KEY …]")
    blocked = _sealed_refusal(wanted)
    if blocked:
        return _fail(blocked, "Run what needs it instead:  passbook run -- <command>")
    granted = passbook.request(wanted, app=caller("passbook-get", args),
                               reason=args.reason or "read by a script")
    if args.json:
        print(json.dumps(granted, indent=2 if args.pretty else None))
    else:
        for key in wanted:
            if key in granted:
                print(f"{key}={granted[key]}")
    absent = [key for key in wanted if key not in granted]
    if absent:
        # Same three answers as `check`. "Not available" over a key that is
        # present but shut sends a reader off to re-create a credential that
        # was never gone.
        _report_withheld(absent, caller("passbook-get", args))
        return 1
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    """Key names. Safe to paste anywhere. `--accounts` adds whose account each key is in, which is personal
    data (an email), so it is never part of the default output."""
    names = passbook.key_names()
    if getattr(args, "accounts", False):
        import passbook_accounts as accounts

        records = accounts.read()
        if args.json:
            print(json.dumps({name: accounts.public(records.get(name)) for name in names}, indent=2))
            return 0
        width = max((len(name) for name in names), default=0)
        for name in names:
            line = accounts.describe(records.get(name))
            print(f"{name:<{width}}  {line}".rstrip() if line else name)
        return 0
    if args.json:
        print(json.dumps(names, indent=2))
    else:
        for name in names:
            print(name)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    state = passbook.status()
    if args.json:
        print(json.dumps(state, indent=2))
        return 0 if not state["home_is_container"] else 1
    print(passbook.describe())
    print(f"workspace: {state['workspace'] or 'main'}")
    if state["workspaces"]:
        print(f"workspaces: {', '.join(state['workspaces'])}")
    if not state["inherits_machine_store"]:
        print("this workspace does not inherit the machine store")
    if state["writes_to"] != state["path"]:
        print(f"writes to: {state['writes_to']}")
    # The vault is the current answer; the v1 module only knows about its own
    # sealing and would call a v2-sealed value "plaintext on disk".
    vault_module = _vault()
    if vault_module is not None:
        vault_state = vault_module.status()
        print(f"at rest: {vault_state['detail']}")
        if vault_state["profiles"]:
            import passbook_broker

            live = passbook_broker.vault_status()
            print(f"vault: {'unavailable to this process' if live.get('status') == 'unavailable' else 'open' if live.get('unlocked') else 'locked'}"
                  f" ({len(vault_state['profiles'])} profile"
                  f"{'' if len(vault_state['profiles']) == 1 else 's'})")
    else:
        try:
            import passbook_seal

            print(f"at rest: {passbook_seal.status()['detail']}")
        except ImportError:
            pass
    # Whether the optional half is usable is the question `status` is asked
    # right before someone tries to seal or link and finds out the hard way.
    ready = _has_crypto(sys.executable)
    print(f"sealing and linking: {'ready' if ready else 'not set up — run `passbook install`'}")

    # `uv tool install` and `pipx install` put the commands on PATH and run
    # nothing, so an install that never went through `passbook install` or the
    # app has told no agent that any of this exists. Said here rather than fixed
    # here: writing into a person's ~/.claude/CLAUDE.md as a side effect of
    # asking for status is the kind of thing that makes people stop trusting a
    # tool, and this is the command they run to find out what is wrong.
    brief = _brief()
    if brief is not None:
        try:
            unbriefed = [entry for entry in brief.status() if not entry["current"]]
        except Exception:  # noqa: BLE001 — a status line must not be able to fail
            unbriefed = []
        if unbriefed:
            names = ", ".join(entry["label"] for entry in unbriefed[:4])
            more = f" and {len(unbriefed) - 4} more" if len(unbriefed) > 4 else ""
            print(f"agents:    {len(unbriefed)} not briefed ({names}{more})")
            print("           they will report a sealed key as missing:  passbook brief install")

    # A duplicate makes two readers disagree about one key, so say so here —
    # with the fix, not just the complaint.
    duplicates = passbook.duplicate_keys()
    if duplicates:
        if getattr(args, "repair", False):
            result = passbook.drop_duplicate_lines()
            print(result["detail"])
        else:
            for key, where in sorted(duplicates.items()):
                print(f"duplicate: {key} on lines {', '.join(str(n) for n in where)}"
                      f" — readers that take the first match see line {where[0]}")
            print("Fix with:  passbook status --repair")
    if state["home_is_container"]:
        return _fail(f"\n{state['detail']}")
    return 0


BALANCES_REASON = "read service balances"


def _balance_values(app: str, wanted: list[str], reason: str = BALANCES_REASON) -> tuple[dict[str, str], set[str]] | int:
    """The store's values for the balance readers, and which of them the broker opened (it records those).

    Read as `push` reads (`_value_for_push`): the store's own values, never the caller's environment, which
    can hold a stale copy. A grant's environment is trusted: the broker filled it a moment ago. On a machine
    that seals reads the command runs itself again under a grant, as `sync` does; then the int is its exit.
    """
    if os.environ.get("PASSBOOK_GRANT"):
        return {name: os.environ.get(name, "") for name in wanted}, set(wanted)
    # One reading is one question. Keys only a run can be handed (a guarded one, or any on a machine that seals
    # reads) are asked about as that run and nothing before it: a plain read asked for them first, was refused
    # them whatever the owner answered, and the run then asked again. Liam, 2026-12-25, got the 43-key card back
    # two seconds after Deny; Allow would have brought it back too.
    run_only, guarded = _needs_a_run(wanted)
    if run_only:
        again = _rerun_under_grant(app, reason, wanted, guarded=guarded)
        if again is not None:
            return again
    try:
        import passbook_broker

        passbook_broker.forget_owner_said()  # an answer belongs to one reading
    except ImportError:
        pass
    brokered = _use_broker_for_sealed_values(app, reason, wanted) or set()
    values: dict[str, str] = {}
    for path in passbook._scoped_paths():
        values.update({name: value for name, value in passbook._read(path).items() if name in wanted})
    # Sealed, or not handed over at all. One its owner has answered for is settled: asking again is not a repair.
    settled = _owner_said(wanted)
    shut = [name for name in wanted if name not in settled
            and (not values.get(name) or str(values[name]).startswith("hive-sealed:"))]
    if shut:
        again = _rerun_under_grant(app, reason, [name for name in wanted if name not in settled],
                                   guarded=bool(_guarded_keys(shut)) and _broker_running())
        if again is not None:
            return again
    return values, brokered


def _broker_running() -> bool:
    try:
        import passbook_broker
    except ImportError:
        return False
    return bool(passbook_broker.running())


def _needs_a_run(wanted: Iterable[str]) -> tuple[bool, bool]:
    """Whether some of these keys, as they stand in the store, reach only a process the broker starts, and
    whether that is because of a guard. Judged on the files alone, so finding out asks nobody anything."""
    names, closed = set(wanted), set()
    for path in passbook._scoped_paths():
        try:
            held = passbook.parse_env_text(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
        closed.update(name for name, value in held.items()
                      if name in names and str(value).startswith("hive-sealed:"))
    if not closed or not _broker_running():
        return False, False
    guarded = bool(_guarded_keys(closed))
    import passbook_access as access
    import passbook_broker

    return guarded or passbook_broker.reads_mode(access.read_policy()) == "sealed", guarded


def _balance_line(row: dict) -> str:
    if row.get("status") != "ready":
        return f"{row['name']}: {row['message']}"
    parts = []
    insight = row.get("insights") or {}
    if row.get("balance") is not None:
        meter = insight.get("meter") or {}
        left = f", {round(meter['fraction'] * 100)}% of {meter['full']:,.2f}" if meter.get("kind") == "balance" and meter.get("basis") != "highest" else ""
        parts.append(f"{row['balance']:,.2f} {row.get('unit') or ''}".strip() + left)
    if row.get("allowance"):
        left = row["allowance"]
        parts.append(f"{left['used']:,.0f} of {left['limit']:,.0f} {left['unit']} used")
    if row.get("usageUsd") is not None:
        parts.append(f"{row['usageUsd']:,.2f} USD used ({row.get('usagePeriod') or 'reported'})")
    spend = insight.get("spend") or {}
    if spend.get("weekWatched"):
        parts.append(f"{spend['week']:,.2f} {spend['unit']} in the last 7 days")
    if insight.get("runwayDays") is not None:
        parts.append(f"about {insight['runwayDays']:,.0f} days left at this rate")
    if not parts and row.get("details"):
        # Figures shown as reported (a brokerage, money held for you): the first few, as the provider named them.
        parts = [f"{item['label']} {item['value']}" for item in row["details"][:3]]
    return f"{'LOW  ' if insight.get('low') else ''}{row['name']}: {'; '.join(parts) or row['message']}"


def _balance_alerts(args: argparse.Namespace, root: Path, words: list[str]) -> int:
    """`passbook balances alerts [status|on|off|test|chats] [--key NAME] [--chat ID]` (passbook_alerts.py)."""
    import passbook_alerts as alerts

    step = (words[0] if words else "status").lower()
    if step not in ("status", "on", "off", "test", "chats", "set"):
        return _fail("Alerts take: status, on, off, set, test or chats.",
                     "For example:  passbook balances alerts on --chat 123456789 --key PASSBOOK_TELEGRAM_BOT_TOKEN")
    key = (getattr(args, "key", "") or "").strip() or None
    chat = (getattr(args, "chat", "") or "").strip() or None
    say = lambda record, extra=None: print(json.dumps({**record, **(extra or {})}) if args.json else (  # noqa: E731
        f"Alerts are {'on' if record['on'] else 'off'}" + (f": chat {record['chat']}, bot token in {record['key']}." if record["chat"] else ".")))
    try:
        # `on` is only recorded once a test message has arrived, below.
        if step == "off":
            record = alerts.configure(root, on=False, key=key, chat=chat)
        elif key or chat:
            record = alerts.configure(root, key=key, chat=chat)
        else:
            record = alerts.settings(root)
    except ValueError as error:
        return _fail(str(error))
    held = record["key"] in set(passbook.key_names())
    if step in ("status", "off", "set"):
        say(record, {"keyHeld": held})
        return 0
    if not held:
        return _fail(f"There is no key named {record['key']} here.",
                     f"Make a bot with @BotFather in Telegram, then save its token:  passbook add {record['key']}")
    who = caller("passbook-balances", args)
    got = _balance_values(who, [record["key"]], alerts.REASON)
    if isinstance(got, int):
        return got
    values, brokered = got
    _record_run_reads(who, alerts.REASON, [record["key"]], values, brokered)
    token = values.get(record["key"], "")
    if not token or token.startswith("hive-sealed:"):
        return _fail(f"{record['key']} could not be read here. Open the vault and try again.")
    if step == "chats":
        found, why = alerts.chats(token)
        if why:
            return _fail(why)
        if args.json:
            print(json.dumps({"chats": found}))
        else:
            print("\n".join(f"{chat['id']}  {chat['name']} ({chat['kind']})" for chat in found)
                  or "No chat has written to the bot lately. Send it a message in Telegram, then ask again.")
        return 0
    # `test`, and `on`: turning alerts on proves they arrive, or says why not and stays off.
    if not record["chat"]:
        return _fail("Say which chat first:  passbook balances alerts chats", "Then:  passbook balances alerts on --chat ID")
    sent, why = alerts.send(token, record["chat"], alerts.TEST)
    if not sent:
        return _fail(f"The test message did not arrive, so alerts were left as they were. {why}")
    if step == "on":
        alerts.configure(root, on=True)
    say(alerts.settings(root), {"keyHeld": True, "tested": True})
    return 0


def cmd_balances(args: argparse.Namespace) -> int:
    """What each service account has left, read with the keys held here (passbook_balances.py)."""
    import passbook_balances as balances

    root = passbook.root()
    action = args.action or "list"
    ids = [str(name).strip() for name in (args.provider or []) if str(name).strip()]
    if action in ("enable", "disable"):
        record = balances.set_enabled(root, action == "enable")
        print(json.dumps(record) if args.json else ("Balances are on." if record["enabled"] else "Balances are off."))
        return 0
    if action == "status":
        record = balances.settings(root)
        print(json.dumps(record) if args.json else ("Balances are on." if record["enabled"] else "Balances are off."))
        return 0
    if action == "alerts":
        return _balance_alerts(args, root, ids)
    if action == "icons":
        # Each provider's own logo, from its own site (passbook_logos.py). No key is involved.
        import passbook_logos

        held = set(passbook.key_names())
        found = passbook_logos.icons(root, balances._chosen(held, everything=args.all, only=ids))
        print(json.dumps({"icons": found}) if args.json else "\n".join(sorted(found)) or "No logos found.")
        return 0
    if action == "full":
        # What "full" is for a meter: `passbook balances full openrouter 200`, or `... clear`.
        import passbook_insights as insights

        entry = balances.provider(ids[0]) if len(ids) == 2 else None
        clear = len(ids) == 2 and ids[1].lower() in ("clear", "none", "0")
        amount = None
        if entry and not clear:
            try:
                amount = float(ids[1])
            except ValueError:
                entry = None
        if not entry or (not clear and not (amount and 0 < amount < 1e12)):
            return _fail("Say which provider and how much is full:  passbook balances full openrouter 200",
                         "Take a mark off with:  passbook balances full openrouter clear")
        kept = insights.set_mark(root, entry["id"], amount)
        print(json.dumps({"full": kept}) if args.json
              else (f"{entry['name']} is full at {amount:,.2f}." if amount else f"{entry['name']} has no set mark."))
        return 0
    if action == "monthly":
        # `passbook balances monthly ACCOUNT AMOUNT|max|ultra [DAY]|clear`: credits a plan adds each month (Claude
        # plans that include API credits; `max` and `ultra` are their published amounts). Nothing is read: what
        # is spent since each refill is counted at every reading.
        import passbook_insights as insights

        target, amount_text, day_text = (ids + ["", "", ""])[:3]
        entry = balances.provider(target) if target else None
        clear = amount_text.lower() in ("clear", "none")
        try:
            amount = None if clear else balances.PLAN_CREDITS.get(amount_text.lower()) or float(amount_text.replace("$", "").replace(",", ""))
            day = int(day_text or 1)
        except ValueError:
            amount, day = -1.0, 0
        if (not entry or not entry.get("entered_balance") or not 1 <= day <= 31
                or (not clear and not (amount is not None and 0 < amount < 1e12))):
            return _fail("Say which account, its monthly credits and the day they refill:  passbook balances monthly anthropic 200 1",
                         "Only providers that report spend and not credit take one (OpenAI, Anthropic). Take it off with:  ... clear")
        if clear:
            balances.set_entered(root, target, None)
            (root / balances.CACHE_FILE).unlink(missing_ok=True)
            print(json.dumps({"monthly": None}) if args.json else f"{entry['name']}: the monthly credits are cleared.")
            return 0
        record = balances.monthly_record(amount, day)
        balances.set_entered(root, target, record)
        # A Console figure, when there is one, is measured against the monthly amount.
        if target not in insights.marks(root):
            insights.set_mark(root, target, amount)
        (root / balances.CACHE_FILE).unlink(missing_ok=True)
        print(json.dumps({"monthly": record}) if args.json
              else f"{entry['name']}: {amount:,.2f} USD of credits each month, refilled on day {day}.")
        return 0
    if action == "console-login":
        # Where the window opens to sign in, and the cookie that says it is done (passbook_balances.CONSOLE).
        spec = balances.CONSOLE.get(ids[0] if ids else "")
        if not spec:
            return _fail("Which console?  passbook balances console-login anthropic")
        print(json.dumps({"provider": ids[0], "name": spec["name"], "login": spec["login"], "cookieUrl": spec["base"] + "/",
                          "cookie": spec["cookie"], "userAgent": balances.CONSOLE_AGENT}))
        return 0
    if action == "console-save":
        # The window's cookies after a console sign-in, on stdin: kept as one key per login, sealed, for the
        # balance readers only, and never sent to another machine.
        spec = balances.CONSOLE.get(ids[0] if ids else "")
        cookie = sys.stdin.read().strip() if not sys.stdin.isatty() else ""
        if not spec or f"{spec['cookie']}=" not in cookie:
            return _fail("Nothing to keep: the console's sign-in cookie was not given.",
                         "PassBook's window passes it after you sign in; it is never typed.")
        found = balances.console_login_name(ids[0], cookie)
        who = caller("passbook-balances", args)
        name = found["key"]
        if not _confirm_change("add", [name], reason=f"keep a {spec['name']} sign-in for balances", app=who):
            return 1
        try:
            if _write_values({name: cookie}, overwrite=True, app=who, interactive=False) is None:
                return 1
        except (passbook.ContainerisedHomeError, ValueError) as error:
            return _fail(str(error))
        import passbook_access as access

        policy = access.read_policy()
        access.set_audience(name, "include", list(balances.BALANCE_KEY_READERS), policy)
        access.write_policy(policy)
        print(json.dumps({"saved": name, "account": found.get("account"), "organizations": found["orgs"],
                          "read": found["ok"], "status": found["status"]}) if args.json
              else f"Kept {name} for {spec['name']}: {', '.join(o['name'] or o['id'] for o in found['orgs']) or 'no organization read yet'}.")
        return 0
    if action == "open":
        entry = balances.provider(ids[0]) if len(ids) == 1 else None
        # `--keys`: where to make a key (a balance-only one), from the catalog, never from the caller.
        url = ((balances.balance_key(entry) or {}).get("createUrl", "") if getattr(args, "keys", False)
               else balances.top_up_url(entry)) if entry else ""
        if not url:
            return _fail("Name one provider to open, as `passbook balances --all` lists them.")
        import webbrowser

        webbrowser.open(url)
        print(json.dumps({"opened": url}) if args.json else url)
        return 0

    who = caller("passbook-balances", args)
    present = set(passbook.key_names())
    # `known ID AMOUNT` reads only that account's provider; its words are not provider ids.
    scope = [str((balances.provider(ids[0]) or {}).get("base") or (balances.provider(ids[0]) or {}).get("id") or "")] \
        if action == "known" and ids else ids
    wanted = balances.wanted_keys(present, everything=args.all, only=scope)
    # Alerts (passbook_alerts.py) go out with a whole reading, through your own bot: its token is one more
    # key to open, and its read is recorded with the rest.
    import passbook_alerts as alerts

    alerting = alerts.settings(root)
    bot_key = alerting["key"] if alerting["on"] and not ids and action == "list" and alerting["key"] in present else ""
    if bot_key and bot_key not in wanted:
        wanted = [*wanted, bot_key]
    got = _balance_values(who, wanted)
    if isinstance(got, int):
        return got
    values, brokered = got
    _record_run_reads(who, BALANCES_REASON, wanted, values, brokered)
    # The keys are read every time, so a reading from the last two minutes is reused only for the same key:
    # a rotated key is asked afresh, never shown the old account's numbers.
    recent = {} if args.fresh else balances.cached(root)
    if action == "known":
        # `passbook balances known ID AMOUNT|clear`: the credit balance a person read in the provider's console,
        # for a provider that reports only spend. Read now, so what today had already cost is not taken off it.
        target, amount_text = (ids + ["", ""])[:2]
        entry = balances.provider(target)
        clear = amount_text.lower() in ("clear", "none")
        try:
            amount = None if clear else float(amount_text)
        except ValueError:
            amount = -1.0
        if not entry or not entry.get("entered_balance") or (not clear and not (amount is not None and 0 <= amount < 1e12)):
            return _fail("Say which account and its balance:  passbook balances known anthropic 247.57",
                         "Only providers that report spend and not credit take one (OpenAI, Anthropic). Take it off with:  ... clear")
        if clear:
            balances.set_entered(root, target, None)
            print(json.dumps({"entered": None}) if args.json else f"{entry['name']}: the entered balance is cleared.")
            return 0
        known = balances.identities(root)
        found = next((row for row in balances.readings(values, present, only=[entry.get("base") or entry["id"]],
                                                       salt=balances.salt_for(root), known=known)
                      if row["providerId"] == target), None)
        if not found or found.get("status") != "ready" or found.get("_days") is None:
            return _fail(f"{entry['name']}'s spend could not be read just now, so the balance was not kept.",
                         (found or {}).get("message") or "Try again in a moment.")
        record = balances.entered_record(amount, found["_days"])
        balances.set_entered(root, target, record)
        # The meter measures against what was entered until a fuller figure is set or seen.
        import passbook_insights

        if target not in passbook_insights.marks(root):
            passbook_insights.set_mark(root, target, amount)
        (root / balances.CACHE_FILE).unlink(missing_ok=True)
        print(json.dumps({"entered": record}) if args.json else f"{found['name']}: {amount:,.2f} USD from now on, less what is spent.")
        return 0
    known = balances.identities(root)
    rows = balances.readings(values, present, everything=args.all, only=ids, salt=balances.salt_for(root),
                             fresh_from=recent, known=known, entered=balances.entered(root))
    balances.remember_identities(root, known)
    # A cost report's own days are real spend history at once (as OpenRouter's are), and never leave the command.
    import passbook_insights as _insights

    for row in rows:
        days = row.pop("_days", None)
        if days and row.get("connection"):
            _insights.remember_daily(root, row["providerId"], row["connection"], days)
    asked = [row for row in rows if row.get("status") == "ready" and row is not recent.get(row["providerId"])]
    if asked or args.fresh:
        balances.remember(root, [*rows, *[row for pid, row in recent.items() if pid not in {r["providerId"] for r in rows}]])
    from_cache = bool(recent) and not asked
    # What the numbers mean over time (passbook_insights.py): each reading just taken is kept, numbers
    # only, and every live row gets its meter, spend and runway worked out from that record.
    import passbook_insights as insights

    insights.append(root, asked)
    balances.refresh_daily(root, rows, values, force=args.fresh)
    summary = balances.enrich(root, rows)
    told = alerts.run(root, rows, values.get(bot_key, "")) if bot_key else {"on": alerting["on"], "sent": 0, "failed": 0,
        "error": f"The bot token ({alerting['key']}) is not in this store." if alerting["on"] and not ids else ""}
    # Whose account each row is (passbook_accounts.py), added after the alerts went out and after the rows were
    # remembered, so an email is never in a message or the readings cache; and only to what a person reads,
    # never to `--json`, which other apps take the rows from.
    _owners_for_rows(rows, values, attach=not args.json)
    if args.json:
        print(json.dumps({"enabled": balances.settings(root)["enabled"], "cached": from_cache, "providers": rows,
                          "summary": summary, "issues": balances.issues(rows), "alerts": {**alerting, **told},
                          "balanceKeyReaders": list(balances.BALANCE_KEY_READERS)}))
        return 0
    if not rows:
        print("No key here belongs to a provider PassBook can read a balance for. See them all:  passbook balances --all")
        return 0
    # What needs doing first, worst first, with the fix; then the readings.
    todo = [item for item in balances.issues(rows) if item["kind"] != "no-api"]
    if todo:
        print(f"Needs a look ({len(todo)}):")
        for item in todo:
            print(f"  {item['name']}: {item['title']}. {item['fix']}")
            if item.get("keys"):
                print(f"      keys in this account: {', '.join(item['keys'])}")
            if item.get("action") == "add-key":
                print(f"      add it:  passbook add {item['key']}   then:  passbook agents set {item['key']} --only "
                      + " ".join(balances.BALANCE_KEY_READERS) + (f"\n      make one: {item['createUrl']}" if item.get("createUrl") else ""))
        print()
    for row in rows:
        print(_balance_line(row))
        if row.get("topUpUrl") and row.get("status") != "missing":
            print(f"    top up: {row['topUpUrl']}")
        if (row.get("owner") or {}).get("line"):
            print(f"    account: {row['owner']['line']}")
    return 0


def _owners_for_rows(rows: list[dict], values: dict[str, str], *, attach: bool = True) -> None:
    """Ask who owns the keys this reading already opened, where the provider will say and it was not asked
    with this very key before, and (`attach`) put each row's account on it as `owner`. Best effort."""
    try:
        import passbook_accounts as accounts
        import passbook_balances as balances

        opened = [name for name, value in values.items() if value and balances.owner_provider(name)]
        if opened:
            accounts.lookup(values, opened)
        if not attach:
            return
        records = accounts.read()
        for row in rows:
            keys = [*(row.get("accountKeys") or []), *([row["keyName"]] if row.get("keyName") else [])]
            row["owner"] = accounts.summary(keys, records=records)
    except Exception:  # noqa: BLE001 — a reading never fails over whose account it is
        return


def cmd_access(args: argparse.Namespace) -> int:
    """Who read which key. Names, times and apps — never values."""
    try:
        import passbook_stamp
    except ImportError:
        return _fail("Access stamping is not installed on this machine.")
    verification = _verify_record()
    if args.verify:
        print(verification["detail"])
        return 0 if verification["ok"] else 1
    for row in passbook_stamp.read_stamps(limit=args.limit):
        keys = ", ".join(row.get("keys") or []) or "—"
        # `ask` is a question, and the verdict is its own row a moment later.
        # Marking it DENIED would read as two refusals for one request.
        flag = "" if row.get("granted", True) or row.get("op") == "ask" else "  DENIED"
        print(f"{row.get('at', '?')}  {row.get('app', '?'):<28} {row.get('op', '?'):<10} {keys}{flag}")
        if row.get("reason"):
            print(f"{'':22}for: {row['reason']}")
    print(f"\n{verification['detail']}")
    return 0 if verification["ok"] else 1


def _vault():
    try:
        import passbook_vault

        return passbook_vault
    except ImportError:
        return None


def _vault_or_fail():
    module = _vault()
    if module is None:
        return None
    ok, why = module.available()
    if not ok:
        print(f"The vault needs a runtime that setup has not provided yet ({why}).", file=sys.stderr)
        print("Run:  passbook install", file=sys.stderr)
        return None
    return module


NEW_PASSWORD_PROMPT = "New vault password (12 characters or more): "


def _new_password_problem(password: str) -> str:
    """Why this cannot be a new vault password, or "" (passbook_vault.password_problem)."""
    module = _vault()
    return module.password_problem(password) if module is not None else ""


def _ask_password(prompt: str = "Vault password: ", *, confirm: bool = False,
                  from_stdin: bool = False, new: bool = False) -> str:
    """Read a password without echoing it, and never from argv.

    A password on a command line lands in the shell history, in `ps` output, and
    in any process listing anyone on the machine can read, so there is no flag
    here that takes one — only `--password-stdin`, which is how the app and any
    other caller hands one over out of sight.

    `new` is a password being chosen. One the vault would refuse is refused
    after the first typing, not after the second: being told it is too short
    once you have typed it twice is how a rule gets resented.
    """
    if from_stdin:
        supplied = sys.stdin.readline().rstrip("\n")
        if not supplied:
            raise ValueError("No password arrived on stdin")
        if new and _new_password_problem(supplied):
            raise ValueError(_new_password_problem(supplied))
        return supplied
    first = hidden_input(prompt)
    if new and _new_password_problem(first):
        raise ValueError(_new_password_problem(first))
    if not confirm:
        return first
    again = hidden_input("Again: ")
    if first != again:
        raise ValueError("Those did not match")
    return first


def _open_vault(module, profile: str, *, from_stdin: bool = False,
                workspace: str = "") -> tuple[bytes, str] | None:
    """Get a data key for a maintenance command, by asking the person running it."""
    root = module.workspace_root(workspace) if workspace else None
    profile = profile or module.active_profile_id(root=root)
    if not profile:
        print("There is no profile yet.", file=sys.stderr)
        print("Run:  passbook profile create <name>", file=sys.stderr)
        return None
    try:
        password = _ask_password(from_stdin=from_stdin)
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return None
    try:
        return module.unlock_with_password(profile, password, root=root), profile
    except module.VaultError as error:
        print(str(error), file=sys.stderr)
        return None


def cmd_seal(args: argparse.Namespace) -> int:
    module = _vault_or_fail()
    if module is None:
        return _fail("Encryption at rest is not installed on this machine.", "Run:  passbook install")

    if getattr(args, "repair", None):
        import passbook_broker
        if args.status or args.skip or args.profile or args.password_stdin:
            return _fail("Use --repair alone with the names to encrypt.")
        answer = passbook_broker._ask({"op": "repair-plaintext", "keys": args.repair,
                                       "workspace": passbook.workspace() or passbook.ROOT_WORKSPACE_ID},
                                      timeout=30) or {}
        if not answer.get("ok"):
            return _fail(answer.get("detail") or answer.get("error") or "The service is unavailable.")
        print(f"Encrypted and verified {len(answer['sealed'])} entries.")
        return 0
    workspace = passbook.workspace() or passbook.ROOT_WORKSPACE_ID
    target = passbook.target_path(workspace)
    if args.status:
        state = module.status(root=target.parent, path=target)
        if getattr(args, "json", False):
            print(json.dumps(state, indent=2))
            return 0
        print(state["detail"])
        for profile in state["profiles"]:
            marker = "*" if profile["active"] else " "
            print(f"  {marker} {profile['label']}  ({', '.join(profile['kinds']) or 'no factors'})")
        return 0

    if not module.profiles(root=target.parent):
        return _fail("There is no profile to seal under.",
                     "Run:  passbook profile create <name>")
    opened = _open_vault(module, getattr(args, "profile", ""),
                         from_stdin=getattr(args, "password_stdin", False), workspace=workspace)
    if opened is None:
        return 1
    dek, profile = opened
    result = module.seal_store(dek, profile_id=profile, root=target.parent, path=target,
                               skip=getattr(args, "skip", []) or [])
    print(result.get("detail", ""))
    if result.get("skipped"):
        print(f"Left readable: {', '.join(result['skipped'])}")
    if result.get("ok") and result.get("sealed"):
        print("Values are now unreadable until something signs in.")
        print("Undo with:  passbook unseal")
    return 0 if result.get("ok") else 1


def cmd_secure(args: argparse.Namespace) -> int:
    """Turn this machine's store from readable to signed-in, in one step.

    Creating a profile, sealing, starting a broker and signing in are four
    commands that are never useful apart, and asking for the same password four
    times is how a security feature earns a reputation for being annoying. This
    is the whole thing, once.
    """
    module = _vault_or_fail()
    if module is None:
        return _fail("The vault is not installed on this machine.", "Run:  passbook install")
    import passbook_broker

    existing = module.profiles()
    names = passbook.key_names()
    if not names:
        return _fail("There is nothing in the store to secure.")

    skip = list(module.DEFAULT_SKIP) + list(getattr(args, "skip", []) or [])
    exposed = sorted(n for n in names if module.matches_skip(n, skip))

    print(f"{len(names)} key(s) in {passbook.env_path()}")
    if exposed:
        print(f"{len(exposed)} will stay readable — they are compiled into client")
        print("code or read before sign-in, so encrypting them protects nothing:")
        for name in exposed:
            print(f"   {name}")
    print()

    if existing:
        profile = args.profile or module.active_profile_id()
        print(f"Signing in to {next((p['label'] for p in existing if p['id'] == profile), profile)}.")
        opened = _open_vault(module, profile, from_stdin=getattr(args, "password_stdin", False))
        if opened is None:
            return 1
        dek, profile = opened
        password = None
    else:
        print("Choose a password for this machine's vault. It is the only thing")
        print("that opens these credentials, and nothing else on this machine")
        print("stores it — so pick something you will not lose.")
        try:
            password = _ask_password(NEW_PASSWORD_PROMPT, confirm=True, new=True,
                                     from_stdin=getattr(args, "password_stdin", False))
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
        except ValueError as error:
            return _fail(str(error))
        try:
            made = module.create_profile(args.profile_name or "Owner", password=password)
        except module.VaultError as error:
            return _fail(str(error))
        profile = made["id"]
        dek = module.unlock_with_password(profile, password)
        print(f"Created profile {made['label']}.")

    result = module.seal_store(dek, profile_id=profile, skip=skip)
    if not result.get("ok"):
        return _fail(result.get("detail", "Sealing failed."))
    print(result["detail"])

    started = passbook_broker.start()
    if not started.get("ok"):
        print("The broker would not start, so nothing can read the store yet.", file=sys.stderr)
        print(f"Start it by hand:  passbook broker start   ({started.get('detail', '')})", file=sys.stderr)
        return 1
    if password is None:
        print("Now sign in so apps can read it again:  passbook signin")
        return 0
    answer = passbook_broker.signin(profile=profile, password=password, duration=args.duration)
    if not answer.get("ok"):
        print(f"Sealed, but signing in failed: {answer.get('error', '')}", file=sys.stderr)
        print("Try:  passbook signin", file=sys.stderr)
        return 1
    print(answer.get("detail", "Signed in."))
    _say_rules_at_signin(answer)
    print()
    print("Done. The store is encrypted and apps read it through the broker.")
    print("  passbook signout   lock it now")
    print("  passbook unseal    put everything back in the clear")
    return 0


def cmd_unseal(args: argparse.Namespace) -> int:
    """The way back. A security feature you cannot reverse is one people refuse."""
    module = _vault_or_fail()
    if module is None:
        return _fail("The vault is not installed on this machine.", "Run:  passbook install")
    opened = _open_vault(module, getattr(args, "profile", ""),
                         from_stdin=getattr(args, "password_stdin", False))
    if opened is None:
        return 1
    dek, profile = opened
    result = module.unseal_store(dek, profile_id=profile, only=getattr(args, "only", []) or [])
    print(result.get("detail", ""))
    if result.get("opened") and getattr(args, "only", None):
        print("They will stay readable through future seals.")
    if result.get("absent"):
        print(f"Not in this store: {', '.join(result['absent'])}", file=sys.stderr)
    if result.get("stuck"):
        print(f"Still sealed: {', '.join(result['stuck'])}", file=sys.stderr)
        print("Those were sealed under a different profile.", file=sys.stderr)
    return 0 if result.get("ok") else 1


def cmd_profile(args: argparse.Namespace) -> int:
    module = _vault_or_fail()
    if module is None:
        return _fail("The vault is not installed on this machine.", "Run:  passbook install")
    where = getattr(args, "workspace", "") or ""
    listed = module.profiles(root=module.workspace_root(where) if where else None)
    if getattr(args, "json", False):
        print(json.dumps(listed, indent=2))
        return 0
    if not listed:
        print("No profiles yet.")
        print("Create one with:  passbook profile create <name>")
        return 0
    for profile in listed:
        marker = "*" if profile["active"] else " "
        factors = ", ".join(f"{f['kind']}:{f['label']}" for f in profile["factors"])
        print(f" {marker} {profile['label']}")
        print(f"     {factors or 'no factors'}")
    return 0


def cmd_profile_create(args: argparse.Namespace) -> int:
    module = _vault_or_fail()
    if module is None:
        return _fail("The vault is not installed on this machine.", "Run:  passbook install")
    try:
        # The same password as another workspace is that workspace's password, asked once and checked below, never
        # judged as a new one.
        matching = bool((getattr(args, "same_as", "") or "").strip())
        password = _ask_password("That workspace's password: " if matching else NEW_PASSWORD_PROMPT,
                                 confirm=not matching, new=not matching,
                                 from_stdin=getattr(args, "password_stdin", False))
    except (EOFError, KeyboardInterrupt):
        print()
        return 1
    except ValueError as error:
        return _fail(str(error))
    where = getattr(args, "workspace", "") or ""
    same_as = (getattr(args, "same_as", "") or "").strip()
    try:
        # "The same password as" another workspace: taken only when it opens that workspace, so nobody can give a
        # workspace a password its owner never proved. Two locks that share a password, not one: changing either
        # later leaves the other as it was.
        if same_as and same_as == where:
            return _fail("A workspace cannot share its own password; name another workspace.")
        if same_as and not module.password_opens(password, root=module.workspace_root(same_as)):
            return _fail(f"That is not the password of {same_as}.")
        # A workspace's key lives beside its own store. Naming one here is how a
        # workspace stops sharing the machine's vault and gets its own.
        root = module.workspace_root(where) if where else None
        if root is not None:
            root.mkdir(parents=True, exist_ok=True)
        made = module.create_profile(args.label, password=password, root=root,
                                     make_active=getattr(args, "use", False), proven=bool(same_as))
    except module.VaultError as error:
        return _fail(str(error))
    except (OSError, ValueError) as error:
        return _fail(str(error))
    print(f"Created profile {made['label']}" + (f" in {where}." if where else "."))
    if made["active"]:
        print(f"It is now the profile you sign in to.")
    else:
        # Its data key opens nothing that is already sealed, so switching to it
        # is a separate decision with consequences worth seeing first.
        print(f"You are still signed in to whatever you were. To use it:  "
              f"passbook profile use {made['label']}")
    print("Nothing is encrypted yet. Seal the store with:  passbook seal")
    return 0


def cmd_profile_use(args: argparse.Namespace) -> int:
    module = _vault_or_fail()
    if module is None:
        return 1
    wanted = args.label
    match = next((p for p in module.profiles()
                  if p["id"] == wanted or p["label"] == wanted), None)
    if match is None:
        return _fail(f"No such profile: {wanted}")
    module.set_active_profile(match["id"])
    print(f"Active profile is now {match['label']}.")
    return 0


def cmd_profile_remove(args: argparse.Namespace) -> int:
    module = _vault_or_fail()
    if module is None:
        return 1
    match = next((p for p in module.profiles()
                  if p["id"] == args.label or p["label"] == args.label), None)
    if match is None:
        return _fail(f"No such profile: {args.label}")
    if not args.yes:
        print(f"Removing {match['label']} makes everything it sealed unreadable, permanently.")
        print("Re-run with --yes if that is what you want.")
        return 1
    module.remove_profile(match["id"])
    print(f"Removed {match['label']}.")
    return 0


def cmd_profile_device(args: argparse.Namespace) -> int:
    """Let this machine open the vault unattended. Weaker, and says so."""
    module = _vault_or_fail()
    if module is None:
        return 1
    import passbook_keystore

    if getattr(args, "app_key", False):
        return _trust_device_with_app_key(module, args)
    if not passbook_keystore.available():
        return _fail(f"This machine has {passbook_keystore.describe()}.",
                     "A device factor needs one. Sign in with a password instead.")
    opened = _open_vault(module, getattr(args, "profile", ""),
                         from_stdin=getattr(args, "password_stdin", False))
    if opened is None:
        return 1
    dek, profile = opened
    if not args.yes:
        print("A device factor lets ANY program running as you open the vault")
        print(f"without asking, by way of {passbook_keystore.describe()}.")
        print("It exists so jobs can start at boot. Re-run with --yes to accept that.")
        return 1
    try:
        made = module.add_device_factor(profile, dek=dek)
    except module.VaultError as error:
        return _fail(str(error))
    print(f"This machine can now open the vault unattended ({made['backend']}).")
    return 0


def _app_key_from_stdin() -> tuple[str, bytes] | None:
    """`<factor id> <key>` on one line of stdin: a device key the PassBook app made and keeps.

    Stdin and never an argument, for the reason a password is: an argument is in every process listing.
    """
    name, _, text = sys.stdin.readline().strip().partition(" ")
    try:
        key = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None
    return (name, key) if name and len(key) == 32 else None


def _trust_device_with_app_key(module, args: argparse.Namespace) -> int:
    """`passbook profile trust-device --app-key`: the PassBook app keeps the key, this wraps the vault under it.

    The app makes the key, puts it in a keychain item only the app may read, and hands it here once on stdin.
    Nothing is written to this machine's keystore and nothing is printed that opens anything. The vault's key
    comes from the password (first line of stdin), or with `--from-device` from the keystore copy this
    replaces, which is forgotten with its factor: that is how a machine set up before moves over without its
    owner typing anything.
    """
    workspace = getattr(args, "workspace", "") or passbook.workspace() or passbook.ROOT_WORKSPACE_ID
    try:
        root = module.workspace_root(workspace)
        profile = getattr(args, "profile", "") or module.active_profile_id(root=root)
    except (ValueError, OSError) as error:
        return _fail(str(error))
    if not profile:
        return _fail("There is no profile yet.", "Run:  passbook profile create <name>")
    try:
        if getattr(args, "from_device", False):
            dek = module.unlock_with_device(profile, root=root)
        elif getattr(args, "password_stdin", False):
            dek = module.unlock_with_password(profile, _ask_password(from_stdin=True), root=root)
        else:
            return _fail("--app-key reads the password from stdin: add --password-stdin, or --from-device.")
    except (module.VaultError, ValueError) as error:
        return _fail(str(error))
    handed = _app_key_from_stdin()
    if handed is None:
        return _fail("No device key arrived on stdin.")
    try:
        made = module.add_held_device_factor(profile, dek=dek, key=handed[1], factor_id=handed[0], root=root)
    except module.VaultError as error:
        return _fail(str(error))
    print(json.dumps({"ok": True, "workspace": workspace, "profile": profile, "factor": made["id"],
                      "retired": made["retired"]}))
    return 0


def cmd_profile_device_factors(args: argparse.Namespace) -> int:
    """`passbook profile device`: this vault's device factors and who keeps each key. No key material."""
    module = _vault_or_fail()
    if module is None:
        return 1
    workspace = getattr(args, "workspace", "") or passbook.workspace() or passbook.ROOT_WORKSPACE_ID
    try:
        root = module.workspace_root(workspace)
        profile = getattr(args, "profile", "") or module.active_profile_id(root=root)
        rows = module.device_factors(profile, root=root) if profile else []
    except (module.VaultError, ValueError, OSError) as error:
        return _fail(str(error))
    if getattr(args, "json", False):
        print(json.dumps({"workspace": workspace, "profile": profile, "factors": rows}))
        return 0
    if not rows:
        print("No device factor. Opening this vault needs a password, a passkey or the recovery code.")
    for row in rows:
        where = "the PassBook app" if row["holder"] == module.APP_HELD else "this machine's keystore"
        print(f"  {row['id']}  {row['label']}  (key kept by {where})")
    return 0


def cmd_profile_untrust_device(args: argparse.Namespace) -> int:
    """Take back the unattended-open capability.

    `trust-device` could grant this and nothing could revoke it, which is the
    wrong way round for the one factor whose own warning says it lets any
    program running as you open the vault. `remove_factor` was already in the
    vault module, exported, and never wired to anything — so the capability was
    grantable and, short of destroying the profile and everything it sealed,
    permanent.
    """
    module = _vault_or_fail()
    if module is None:
        return 1
    one = getattr(args, "factor", "") or ""
    if one:
        # One factor, by id, in a named workspace: the PassBook app dropping a factor whose key it no longer has.
        workspace = getattr(args, "workspace", "") or passbook.workspace() or passbook.ROOT_WORKSPACE_ID
        try:
            root = module.workspace_root(workspace)
            wanted = getattr(args, "profile", "") or module.active_profile_id(root=root)
            if not any(row["id"] == one for row in module.device_factors(wanted, root=root)):
                return _fail(f"No device factor is called {one}.")
            module.remove_factor(wanted, one, root=root)
        except (module.VaultError, ValueError, OSError) as error:
            return _fail(str(error))
        print(f"Removed device factor {one}.")
        return 0
    vault = module.read_vault()
    wanted = getattr(args, "profile", "") or module.active_profile_id()
    profile = next((p for p in vault.get("profiles", []) if p.get("id") == wanted), None)
    if profile is None:
        return _fail(f"No such profile: {wanted}")

    devices = [f for f in profile.get("factors", []) if f.get("kind") == "device"]
    if not devices:
        print(f"{profile.get('label', wanted)} has no device factor. "
              "Opening the vault already needs a person.")
        return 0

    if not args.yes:
        print(f"{profile.get('label', wanted)} can currently be opened by anything")
        print("running as you, with no password — that is what a device factor is.")
        print("\nRemoving it means:")
        print("  · `passbook signin` needs your password or a passkey again")
        print("  · a job that starts at boot cannot open the vault by itself")
        print("  · restarting the broker locks the store until you sign in")
        print("\nRe-run with --yes to remove it.")
        return 1

    removed = []
    for factor in devices:
        try:
            module.remove_factor(profile["id"], factor["id"])
            removed.append(factor.get("label") or factor["id"])
        except module.VaultError as error:
            return _fail(str(error))
    print(f"Removed {len(removed)} device factor(s): {', '.join(removed)}.")
    print("Opening this vault needs a person again.")
    print("\nThe key it kept in the OS keystore has been forgotten too.")
    print("Check:  passbook harden")
    return 0


def cmd_stay_open(args: argparse.Namespace) -> int:
    """Whether a reboot opens the vault by itself, and switching that.

    Off by default, and off is not a new restriction — it is what the machine
    already did. A device factor on its own only makes the manual sign-in
    passwordless; nothing was running it at boot. This makes the two halves one
    switch so the answer to "does my machine open its own vault?" stops being
    something you have to go and read three files to work out.
    """
    try:
        import passbook_harden
    except ImportError:
        return _fail("Process hardening is not installed on this machine.")
    module = _vault_or_fail()
    if module is None:
        return 1

    state = passbook_harden.stay_open_state()
    if not args.stay_open:
        print(f"stay open between reboots: {'on' if state['on'] else 'off'}")
        kept = ("no" if not state["device_factor"] else
                "yes, key in this machine's keystore" if state.get("key_in_keystore") else
                "yes, key kept by the PassBook app")
        print(f"  device factor: {kept}")
        print(f"  starts at login: {'yes' if state['boot_agent'] else 'no'}")
        print(f"\n{state['why']}.")
        if not state["on"]:
            print("\nTurn it on:  passbook vault --stay-open on")
        else:
            print("\nTurn it off:  passbook vault --stay-open off")
        return 0

    plist = Path(state["plist"])
    if args.stay_open == "off":
        undone = []
        if plist.exists():
            subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}", str(plist)],
                           capture_output=True)
            plist.unlink()
            undone.append("the login agent")
        vault = module.read_vault()
        for profile in vault.get("profiles", []):
            # A key the PassBook app keeps is Touch ID in its window, not this switch: it stays.
            for factor in [f for f in profile.get("factors", [])
                           if f.get("kind") == "device" and module.device_holder(f) != module.APP_HELD]:
                try:
                    module.remove_factor(profile["id"], factor["id"])
                    undone.append("the device factor")
                except module.VaultError as error:
                    return _fail(str(error))
        if not undone:
            print("Already off. A reboot leaves the vault shut until you sign in.")
            return 0
        print(f"Removed {', '.join(undone)}.")
        print("A reboot now leaves the vault shut until you sign in.")
        if "the device factor" in undone:
            print("The key it kept in the OS keystore has been forgotten.")
        return 0

    app_program = getattr(args, "app_agent", "") or ""
    if app_program:
        # The PassBook app asked, having made its own key and checked its owner (main.rs, `set_stay_open`).
        # All that is installed here is the login agent that starts the app to open the vault: there is no
        # key for this command to make, and none goes into the keystore.
        program = Path(app_program)
        if not program.is_absolute() or not program.is_file():
            return _fail("--app-agent takes the full path of the PassBook app's program.")
        if not state.get("key_in_app"):
            return _fail("The PassBook app holds no key for this vault yet.",
                         "Turn on Touch ID in PassBook first.")
        plist.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}", str(plist)], capture_output=True)
        with plist.open("wb") as handle:
            plistlib.dump(passbook_harden.app_vault_agent_plist(program), handle)
        started = subprocess.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(plist)],
                                 capture_output=True, text=True)
        if started.returncode != 0:
            return _fail("Could not start the login agent.", (started.stderr or "").strip()[:200])
        print("On. PassBook opens the vault when you log in to this Mac.")
        print(f"  agent: {plist}")
        return 0

    # Turning it on. The password is required — this grants the machine the
    # ability to open the vault without one from here, so it is the last moment
    # anybody is asked for it.
    if not args.yes:
        print("This lets this machine open the vault after a reboot with nobody present.")
        print("\nThe cost, stated plainly:")
        print("  · the opening key sits in the OS keystore, and ANY program")
        print("    running as you can fetch it — no password, no prompt")
        print("  · so an agent on this machine can open your vault")
        print("\nWhat it buys: jobs that start at boot keep working without you.")
        print("\nRe-run with --yes to accept that.")
        return 1

    opened = _open_vault(module, "", from_stdin=getattr(args, "password_stdin", False))
    if opened is None:
        return 1
    dek, profile = opened
    if not state.get("key_in_keystore"):
        try:
            module.add_device_factor(profile, dek=dek)
        except module.VaultError as error:
            return _fail(str(error))

    program = Path(sys.argv[0]).resolve()
    if program.name.startswith("python"):
        program = Path(shutil.which("passbook") or "passbook")
    plist.parent.mkdir(parents=True, exist_ok=True)
    with plist.open("wb") as handle:
        plistlib.dump(passbook_harden.vault_agent_plist(program), handle)
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}", str(plist)],
                   capture_output=True)
    started = subprocess.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(plist)],
                             capture_output=True, text=True)
    if started.returncode != 0:
        return _fail("Could not start the login agent.",
                     (started.stderr or "").strip()[:200])
    print("On. A reboot opens the vault by itself.")
    print(f"  agent: {plist}")
    print("\nCheck it:  passbook vault --stay-open")
    return 0


def cmd_focus(args: argparse.Namespace) -> int:
    """Whether a request for a key can reach its owner, or a Focus mode will hide it."""
    import passbook_focus

    if args.open:
        if passbook_focus.open_settings(args.open):
            return 0
        return _fail(f"PassBook cannot open the {args.open} settings on this computer.")
    report = passbook_focus.focus_report()
    if args.json:
        print(json.dumps(report))
        return 0
    for line in passbook_focus.describe(report):
        print(line)
    return 0


def cmd_vault(args: argparse.Namespace) -> int:
    """Locked or open, which profiles exist, and what the store still exposes.

    `--stay-open` is answered by `cmd_stay_open`, including with no value, so
    "what is it set to" and "set it" are one flag rather than two commands that
    could disagree.

    One call, because a sign-in screen needs all of it at once and asking three
    commands would let the answers disagree with each other mid-render.
    """
    if getattr(args, "stay_open", None) is not None:
        return cmd_stay_open(args)

    module = _vault()
    import passbook_broker

    if module is None:
        answer = {"supported": False, "unlocked": False, "profiles": [], "running": False,
                  "detail": "The vault is not installed on this machine."}
    else:
        target = passbook.target_path()
        state = module.status(root=target.parent, path=target)
        live = passbook_broker.vault_status()
        answer = {
            "supported": state["supported"],
            "running": live.get("running") if live.get("status") == "unavailable" else bool(live.get("running")),
            "unlocked": live.get("unlocked") if live.get("status") == "unavailable" else bool(live.get("unlocked")),
            "status": live.get("status", "open" if live.get("unlocked") else "locked"),
            **({"error": live["error"]} if live.get("status") == "unavailable" else {}),
            "signed_in_profile": live.get("profile", ""),
            "factor": live.get("factor", ""),
            "expires_in": live.get("expires_in", 0),
            # How many sealed values the held key opens. "Unlocked" says a key
            # is held; this says whether it is the right one.
            "opens": live.get("opens", 0),
            # Which workspaces have a key held for them right now, so the
            # picker can say which are open without asking one by one.
            "unlocked_workspaces": live.get("unlocked_workspaces", []),
            "workspace": live.get("workspace", ""),
            "profiles": state["profiles"],
            "active": state["active"],
            "sealed": state["sealed"],
            "legacy_v1": state["legacy_v1"],
            "plaintext": state["plaintext"],
            "unexpected_plaintext": state["unexpected_plaintext"],
            "readable_settings": state["readable_settings"],
            "readable_rules": state["readable_rules"],
            "fully_sealed": state["fully_sealed"],
            "keystore": _keystore_note(),
            # Whether a reboot opens this vault by itself. The window had no way
            # to know this setting existed, so after a reboot it could not say
            # why everything was shut, and offered nothing to change it — the
            # answer lived only in `passbook vault --stay-open`.
            "stay_open": _stay_open_state(),
            "detail": state["detail"],
        }
    if getattr(args, "json", False):
        print(json.dumps(answer, indent=2))
        return 1 if answer.get("status") == "unavailable" else 0
    print(answer["detail"])
    if answer.get("status") == "unavailable":
        print(answer["error"])
        return 1
    if answer.get("supported"):
        print("Vault is open." if answer["unlocked"] else "Vault is locked.")
    return 0


def _stay_open_state() -> dict[str, Any]:
    """Whether a reboot opens the vault by itself, for the window.

    Absent rather than guessed at when hardening is not installed: a window
    that showed `off` there would be describing a setting the machine does not
    have, and the two read identically to a person.
    """
    try:
        import passbook_harden

        return passbook_harden.stay_open_state()
    except Exception:  # noqa: BLE001 — not installed, or a platform without it
        return {}


def _keystore_note() -> dict[str, Any]:
    try:
        import passbook_keystore

        return {"available": passbook_keystore.available(),
                "describe": passbook_keystore.describe(),
                "backend": passbook_keystore.backend()}
    except ImportError:
        return {"available": False, "describe": "not installed", "backend": ""}


def cmd_passkey(args: argparse.Namespace) -> int:
    """List the passkeys that can open a profile."""
    module = _vault_or_fail()
    if module is None:
        return 1
    listed = module.profiles()
    if getattr(args, "json", False):
        print(json.dumps([{"profile": p["label"],
                           "passkeys": [f for f in p["factors"] if f["kind"] == "passkey"]}
                          for p in listed], indent=2))
        return 0
    for profile in listed:
        keys = [f for f in profile["factors"] if f["kind"] == "passkey"]
        print(f"{profile['label']}: {len(keys)} passkey{'' if len(keys) == 1 else 's'}")
        for factor in keys:
            print(f"   {factor['label']}  added {factor['created_at']}")
    return 0


def cmd_passkey_enrol(args: argparse.Namespace) -> int:
    """Wrap the data key with a passkey's PRF output.

    The PRF secret arrives on stdin, base64url, because it is key material and
    an argument would put it in every process listing on the machine. It is used
    once and never stored — storing it would make the ceremony decorative.

    The ceremony itself belongs in a browser: HivemindOS and Hivemind Content
    Studio already run one, and WebAuthn's PRF extension returns the same 32
    bytes for the same credential and salt on macOS, Windows, Linux and iOS.
    That is why the passkey factor is portable while an OS keystore is not.
    """
    module = _vault_or_fail()
    if module is None:
        return 1
    supplied = sys.stdin.readline().strip()
    if not supplied:
        return _fail("No PRF secret arrived on stdin.",
                     "Pipe the base64url PRF output from the WebAuthn ceremony.")
    try:
        prf = base64.urlsafe_b64decode(supplied + "=" * (-len(supplied) % 4))
    except Exception:  # noqa: BLE001
        return _fail("That is not base64url.")
    where = getattr(args, "workspace", "") or ""
    opened = _open_vault(module, getattr(args, "profile", ""), workspace=where,
                         from_stdin=getattr(args, "password_stdin", False))
    if opened is None:
        return 1
    dek, profile = opened
    try:
        made = module.add_passkey_factor(
            profile, dek=dek, credential_id=args.credential_id, prf_secret=prf,
            label=args.label or "passkey", rp_id=args.rp_id,
            root=module.workspace_root(where) if where else None)
    except module.VaultError as error:
        return _fail(str(error))
    print(f"Enrolled {made['label']}. It can now open this profile on any device it syncs to.")
    return 0


def _oauth():
    try:
        import passbook_oauth

        return passbook_oauth
    except ImportError:
        return None


def cmd_oauth(args: argparse.Namespace) -> int:
    """Every sign-in this machine holds, and whether it still works."""
    module = _oauth()
    if module is None:
        return _fail("Sign-ins are not installed on this machine.", "Run:  passbook install")
    listed = module.describe()
    if getattr(args, "json", False):
        print(json.dumps(listed, indent=2))
        return 0
    if not listed:
        print("No sign-ins yet.")
        print("Add one with:  passbook oauth add google --client-id <id>")
        return 0
    for entry in listed:
        marker = {"connected": " ", "expiring": "!", "expired": "!",
                  "no-refresh": "!", "disconnected": "x"}.get(entry["state"], " ")
        print(f" {marker} {entry['id']}")
        print(f"     {entry['detail']}")
    return 0


def cmd_oauth_add(args: argparse.Namespace) -> int:
    module = _oauth()
    if module is None:
        return 1
    secret = ""
    if args.client_secret_stdin:
        secret = sys.stdin.readline().strip()
        if not secret:
            return _fail("No client secret arrived on stdin.")
    try:
        made = module.add_grant(
            args.provider, args.label, client_id=args.client_id, client_secret=secret,
            authorize_url=args.authorize_url, token_url=args.token_url,
            scope=args.scope, key_prefix=args.key_prefix, redirect_port=args.redirect_port)
    except module.GrantError as error:
        return _fail(str(error))
    print(f"Added {made['id']}.")
    print("Its tokens will live in this store as:")
    for role, name in sorted(made["keys"].items()):
        print(f"   {name}   ({role.replace('_', ' ')})")
    print(f"\nConnect it with:  passbook oauth connect {made['id']}")
    return 0


def cmd_oauth_connect(args: argparse.Namespace) -> int:
    """Open the provider's sign-in page and catch the callback."""
    module = _oauth()
    if module is None:
        return 1
    try:
        grant = module.find_grant(args.id)
    except module.GrantError as error:
        return _fail(str(error))

    port = args.port or int(grant.get("redirect_port") or 0)
    try:
        server, actual_port = _callback_server(port)
    except OSError as error:
        return _fail(f"Could not listen for the callback: {error}",
                     "Another process may already own that port — a vendor CLI mid-login, usually.")
    redirect_uri = f"http://localhost:{actual_port}{_CALLBACK_PATH}"
    started = module.authorize_url(args.id, redirect_uri=redirect_uri)

    print(f"Opening {grant['provider']} to sign in.")
    print("If a browser does not open, paste this:\n")
    print(f"  {started['url']}\n")
    if not args.no_browser:
        import webbrowser

        webbrowser.open(started["url"])

    print(f"Waiting for the callback on {redirect_uri} …")
    # This command then blocks on a person. Anyone piping it to a log would see
    # nothing at all until it finished, including the URL they were meant to
    # paste, so the buffer has to go out now rather than at exit.
    sys.stdout.flush()
    result = _await_callback(server, expect_state=started["state"], timeout=args.timeout)
    if not result.get("code"):
        return _fail(result.get("error") or "No authorization code arrived.",
                     "Nothing was stored. Run the command again to retry.")
    try:
        module.complete_login(args.id, code=result["code"], verifier=started["verifier"],
                              redirect_uri=redirect_uri)
    except module.GrantError as error:
        return _fail(str(error))
    print(f"Connected {args.id}.")
    print("Agents reading its access token now get a live one; the broker renews it.")
    return 0


_CALLBACK_PATH = "/auth/callback"


class _CallbackListeners:
    """The sign-in callback, listening on both loopback addresses and nowhere else."""

    def __init__(self, servers: list, captured: dict) -> None:
        self._servers = servers
        self.captured = captured
        self.server_address = servers[0].server_address

    def serve_forever(self) -> None:
        import threading

        others = [threading.Thread(target=server.serve_forever, daemon=True) for server in self._servers[1:]]
        for thread in others:
            thread.start()
        self._servers[0].serve_forever()

    def shutdown(self) -> None:
        for server in self._servers:
            server.shutdown()

    def server_close(self) -> None:
        for server in self._servers:
            server.server_close()


def _callback_server(port: int):
    """A listener on 127.0.0.1 and on ::1, the two addresses `localhost` means.

    `localhost` resolves to ::1 first on macOS, so a server bound only to
    127.0.0.1 is never reached and the login hangs on a page that never loads.
    This used to answer that by binding every interface (`::`, dual stack) and
    refusing callers that were not loopback. The refusal held, but a sign-in
    was then a port open to the whole network for as long as it waited, and the
    only thing between the network and the authorization code was one
    comparison. Each loopback address is bound by name now, so nothing off this
    machine can connect at all.

    Both or neither: a port another process holds on either address is refused.
    The browser picks the address, and the one it picks must be ours, or the
    authorization code goes to whatever that other process is.
    """
    import http.server
    import socket

    captured: dict = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):  # noqa: D102 — no request logging, ever
            pass

        def do_GET(self):  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != _CALLBACK_PATH:
                self.send_error(404)
                return
            query = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            # Only a provider's answer is kept: it names the `state` this login sent, with a code or an
            # error. Anything else that finds the port (a page in a browser, a scanner) is answered and
            # forgotten, so it cannot end a login that is still waiting.
            if query.get("state") and (query.get("code") or query.get("error")):
                captured.setdefault("answers", []).append(query)
            body = (b"<!doctype html><meta charset=utf-8>"
                    b"<title>PassBook</title>"
                    b"<body style='font:15px system-ui;padding:3rem'>"
                    b"<h1>Signed in.</h1><p>You can close this tab and go back to your terminal.</p>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class Four(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET
        allow_reuse_address = True

    class Six(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6
        allow_reuse_address = True

    def held(address: str, family: int, number: int) -> bool:
        probe = socket.socket(family, socket.SOCK_STREAM)
        try:
            probe.settimeout(1.0)
            return probe.connect_ex((address, number)) == 0
        except OSError:
            return False
        finally:
            probe.close()

    if port:
        for address, family in (("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)):
            if held(address, family, port):
                raise OSError(f"port {port} is already served on {address} by another process")

    four = Four(("127.0.0.1", port), Handler)
    servers = [four]
    try:
        servers.append(Six(("::1", four.server_address[1]), Handler))
    except OSError as error:
        import errno

        # No IPv6 loopback on this machine: then nothing else can hold it either, and 127.0.0.1 is the
        # whole of `localhost`. A port somebody already has on ::1 is a different matter.
        if getattr(error, "errno", None) == errno.EADDRINUSE:
            four.server_close()
            raise OSError(f"port {four.server_address[1]} is already served on ::1 by another process") from None
    return _CallbackListeners(servers, captured), four.server_address[1]


def _await_callback(server, *, expect_state: str, timeout: float) -> dict:
    import secrets
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    deadline = time.monotonic() + timeout
    found: dict = {}
    try:
        while time.monotonic() < deadline and not found:
            # The state is the only thing tying a callback to the request we made. One that names another
            # state belongs to a different login (or to nobody), so it is passed over and the wait goes on.
            for answer in list(server.captured.get("answers") or []):
                if secrets.compare_digest(str(answer.get("state") or ""), expect_state):
                    found = answer
                    break
            if not found:
                time.sleep(0.2)
    except KeyboardInterrupt:
        return {"error": "Cancelled."}
    finally:
        server.shutdown()
        server.server_close()

    if not found:
        return {"error": f"Nothing arrived within {int(timeout)}s."}
    if found.get("error"):
        return {"error": f"{found['error']}: {found.get('error_description', '')}".strip(": ")}
    return {"code": found.get("code", "")}


def cmd_oauth_refresh(args: argparse.Namespace) -> int:
    module = _oauth()
    if module is None:
        return 1
    try:
        grant = module.find_grant(args.id)
        if os.environ.get("PASSBOOK_OWN_STEP") and not module.at_its_provider(grant):
            # The service renews nobody's sign-in at an address that changed since it looked (passbook_broker._own_step).
            return _fail(f"{args.id} does not renew at its provider's own address.")
        keys = module.grant_keys(grant)
        values = module.token_values(grant, app="passbook-cli")
        fresh = module.exchange_refresh(grant, values.get(keys["refresh_token"], ""))
    except module.GrantError as error:
        return _fail(str(error), "Sign in again:  passbook oauth connect " + args.id)
    if _record_write_age(passbook.set_values(fresh, overwrite=True)) is None:
        return 1
    state = module.status(grant, module.token_values(grant, app="passbook-cli"))
    print(f"Renewed {grant['id']}. {state['detail']}")
    return 0


def cmd_oauth_remove(args: argparse.Namespace) -> int:
    module = _oauth()
    if module is None:
        return 1
    if not args.yes:
        print(f"Removing {args.id} forgets its tokens; you would have to sign in again.")
        print("Re-run with --yes if that is what you want.")
        return 1
    try:
        gone = module.remove_grant(args.id, forget_tokens=not args.keep_tokens)
    except module.GrantError as error:
        return _fail(str(error))
    print(f"Removed {gone['removed']}." + (f" Forgot {len(gone['forgot'])} key(s)." if gone["forgot"] else ""))
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    """Speak MCP on stdio, so any agent can find these credentials."""
    try:
        import passbook_mcp
    except ImportError:
        return _fail("MCP support is not installed on this machine.", "Run:  passbook install")
    return passbook_mcp.serve()


def _catalog():
    try:
        import passbook_catalog

        return passbook_catalog
    except ImportError:
        return None


def cmd_group(args: argparse.Namespace) -> int:
    """How the store is arranged, and what it suggests arranging."""
    catalog = _catalog()
    if catalog is None:
        return _fail("Grouping is not installed on this machine.", "Run:  passbook install")
    import passbook_access as access

    policy = access.read_policy()
    names = passbook.key_names()
    arranged = catalog.groups(names, policy)
    if getattr(args, "json", False):
        print(json.dumps(arranged, indent=2))
        return 0
    loose = arranged.get(catalog.UNGROUPED, [])
    named = {g: m for g, m in arranged.items() if g != catalog.UNGROUPED}
    for group, members in named.items():
        print(f"{group}  ({len(members)})")
        if args.verbose:
            for name in members:
                print(f"    {name}")
    if loose:
        print(f"\n{catalog.UNGROUPED}  ({len(loose)})")
        if args.verbose:
            for name in loose:
                print(f"    {name}")
    print(f"\n{len(names)} keys in {len(named)} groups"
          + (f", {len(loose)} ungrouped" if loose else ""))
    return 0


def cmd_group_set(args: argparse.Namespace) -> int:
    catalog = _catalog()
    if catalog is None:
        return 1
    import passbook_access as access

    policy = access.read_policy()
    held = set(passbook.key_names())
    missing = [k for k in args.keys if k not in held]
    if missing:
        return _fail(f"Not in this store: {', '.join(missing)}")
    for key in args.keys:
        catalog.set_group(key, args.group, policy)
    access.write_policy(policy)
    where = args.group or "inferred from the name"
    print(f"{len(args.keys)} key(s) -> {where}")
    return 0


def _umbrella_policy():
    import passbook_access as access
    return access, access.read_policy()


def _show_umbrella(record: dict, policy=None) -> None:
    reach = "every project" if record["reach"] == "everyone" else "its own projects"
    seen = "agents can see it" if record["listed"] else "not shown to agents"
    print(f"{record['label']}  ({reach}, {seen})")
    if record["tags"]:
        print(f"    tags:     {', '.join(record['tags'])}")
    if record["note"]:
        print(f"    note:     {record['note']}")
    if record["projects"]:
        print(f"    projects: {', '.join(record['projects'])}")
    elif record["reach"] != "everyone":
        print("    projects: none yet — so nothing can read its keys")
    if policy is not None:
        import passbook_access as access
        held = access.umbrella_keys(record["id"], policy)
        print(f"    keys:     {len(held)}" + (f"  ({', '.join(held[:4])}"
              + (" ..." if len(held) > 4 else "") + ")" if held else ""))


def _warn_conflicts(access, record, policy) -> None:
    """Say where another bound already refuses what this umbrella promises."""
    try:
        import passbook
        here = passbook.workspace()
    except Exception:  # noqa: BLE001
        here = ""
    clashes = access.umbrella_conflicts(record["id"], policy, workspace=here)
    if not clashes:
        return
    # stderr is unbuffered and stdout is not, so without this the warning
    # arrives above the thing it is warning about.
    sys.stdout.flush()
    print("\nThese will not do what this umbrella says:", file=sys.stderr)
    for clash in clashes:
        print(f"  {clash['why']}", file=sys.stderr)


def cmd_umbrella(args: argparse.Namespace) -> int:
    """Every umbrella, what it covers, and how far it reaches."""
    access, policy = _umbrella_policy()
    records = sorted(access.read_umbrellas(policy).values(), key=lambda r: r["id"])
    if getattr(args, "json", False):
        print(json.dumps([{**r, "keys": access.umbrella_keys(r["id"], policy)}
                          for r in records], indent=2))
        return 0
    if not records:
        print("No umbrellas yet.  passbook umbrella new \"<name>\"")
        return 0
    for record in records:
        _show_umbrella(record, policy)
    return 0


def cmd_umbrella_new(args: argparse.Namespace) -> int:
    access, policy = _umbrella_policy()
    try:
        record = access.create_umbrella(
            args.name, policy, tags=args.tag or (), note=args.note or "",
            reach="everyone" if args.everyone else access.DEFAULT_REACH,
            listed=bool(args.listed))
    except ValueError as error:
        return _fail(str(error))
    access.write_policy(policy)
    _show_umbrella(record, policy)
    if record["reach"] != "everyone":
        print(f"\nClosed from now, not from when you finish. Nothing reads its keys until"
              f" it covers a project:\n  passbook umbrella cover {record['id']} <project>")
    return 0


def cmd_umbrella_cover(args: argparse.Namespace) -> int:
    """Put a project under an umbrella."""
    access, policy = _umbrella_policy()
    try:
        record = access.add_umbrella_projects(args.umbrella, args.projects, policy)
    except ValueError as error:
        return _fail(str(error), "See:  passbook umbrella")
    access.write_policy(policy)
    _show_umbrella(record, policy)
    _warn_conflicts(access, record, policy)
    return 0


def cmd_umbrella_uncover(args: argparse.Namespace) -> int:
    access, policy = _umbrella_policy()
    try:
        record = access.remove_umbrella_projects(args.umbrella, args.projects, policy)
    except ValueError as error:
        return _fail(str(error), "See:  passbook umbrella")
    access.write_policy(policy)
    _show_umbrella(record, policy)
    return 0


def cmd_umbrella_add(args: argparse.Namespace) -> int:
    """Put keys under an umbrella. Says what it did to them."""
    access, policy = _umbrella_policy()
    held = set(passbook.key_names())
    missing = [k for k in args.keys if k not in held]
    if missing:
        return _fail(f"Not in this store: {', '.join(missing)}")
    try:
        record = access.put_under_umbrella(args.umbrella, args.keys, policy)
    except ValueError as error:
        return _fail(str(error), "See:  passbook umbrella")
    access.write_policy(policy)
    print(f"{len(args.keys)} key(s) under {record['label']}")
    if record["reach"] == "everyone":
        print("Every project can read them.")
    elif record["projects"]:
        print(f"They now read from {', '.join(record['projects'])} and nowhere else.")
    else:
        print(f"{record['label']} covers no projects, so NOTHING can read them now."
              f"\n  passbook umbrella cover {record['id']} <project>"
              f"\n  passbook umbrella remove {' '.join(args.keys[:3])}"
              f"{' ...' if len(args.keys) > 3 else ''}   # to undo")
    _warn_conflicts(access, record, policy)
    return 0


def cmd_umbrella_remove(args: argparse.Namespace) -> int:
    access, policy = _umbrella_policy()
    freed = access.take_from_umbrella(args.keys, policy)
    if not freed:
        return _fail("None of those were under an umbrella.")
    access.write_policy(policy)
    print(f"Out from under: {', '.join(freed)}")
    return 0


def cmd_umbrella_reach(args: argparse.Namespace) -> int:
    """Who may USE it. Separate from whether agents can see it."""
    access, policy = _umbrella_policy()
    try:
        record = access.set_umbrella_reach(args.umbrella, args.reach, policy)
    except ValueError as error:
        return _fail(str(error), "See:  passbook umbrella")
    access.write_policy(policy)
    _show_umbrella(record, policy)
    return 0


def cmd_umbrella_show_agents(args: argparse.Namespace) -> int:
    """Whether agents are told it exists. Separate from who may use it."""
    access, policy = _umbrella_policy()
    try:
        record = access.set_umbrella_listed(args.umbrella, not args.hide, policy)
    except ValueError as error:
        return _fail(str(error), "See:  passbook umbrella")
    access.write_policy(policy)
    _show_umbrella(record, policy)
    if record["listed"] and record["reach"] != "everyone":
        print("\nAgents can see this umbrella and will be told they may not use it, "
              "which is more useful to them than seeing nothing.")
    return 0


def cmd_umbrella_open(args: argparse.Namespace) -> int:
    """The common corner: every project, and agents can see it."""
    access, policy = _umbrella_policy()
    try:
        access.set_umbrella_reach(args.umbrella, "everyone", policy)
        record = access.set_umbrella_listed(args.umbrella, True, policy)
    except ValueError as error:
        return _fail(str(error), "See:  passbook umbrella")
    access.write_policy(policy)
    _show_umbrella(record, policy)
    return 0


def cmd_umbrella_close(args: argparse.Namespace) -> int:
    """The other corner: its own projects, and not advertised."""
    access, policy = _umbrella_policy()
    try:
        access.set_umbrella_reach(args.umbrella, "members", policy)
        record = access.set_umbrella_listed(args.umbrella, False, policy)
    except ValueError as error:
        return _fail(str(error), "See:  passbook umbrella")
    access.write_policy(policy)
    _show_umbrella(record, policy)
    return 0


def cmd_umbrella_tag(args: argparse.Namespace) -> int:
    access, policy = _umbrella_policy()
    existing = access.umbrella_record(args.umbrella, policy)
    if not existing:
        return _fail(f"there is no umbrella called {args.umbrella!r}", "See:  passbook umbrella")
    wanted = sorted(set(existing["tags"]) | {t for t in (args.tag or []) if t.strip()})
    record = access.set_umbrella_tags(args.umbrella, wanted, policy, note=args.note)
    access.write_policy(policy)
    _show_umbrella(record, policy)
    return 0


def cmd_umbrella_delete(args: argparse.Namespace) -> int:
    access, policy = _umbrella_policy()
    try:
        gone = access.delete_umbrella(args.umbrella, policy)
    except ValueError as error:
        return _fail(str(error))
    if not gone:
        return _fail(f"there is no umbrella called {args.umbrella!r}", "See:  passbook umbrella")
    access.write_policy(policy)
    print(f"{args.umbrella} removed. Its keys are no longer limited by it.")
    return 0


# ── keeping this copy current ───────────────────────────────────────────────
#
# PassBook installs from a git URL, which resolves once and then never moves.
# HivemindOS's setup script made that worse by design: `install_passbook` skips
# when a `passbook` is already on PATH, so a machine set up months ago keeps the
# version it was set up with for as long as it exists, and every later update
# confirms it is "already installed".
#
# The cost is not abstract. A dead end fixed before 1.0.0 — `add` on a sealed
# store sending you to `signin`, which refused because no broker was running —
# was still being hit on a machine whose CLI predated the fix. Nothing on that
# machine could say so: there was no version to print and no way to move.

REPOSITORY = "https://github.com/LiamVisionary/passbook"
# The file every installed app reads to learn of a release (scripts/update-manifest.py), at the address the
# app's updater uses (app/src-tauri/tauri.conf.json). It is a download, not an API call, so it has no hourly
# allowance to run out of.
LATEST_MANIFEST = f"{REPOSITORY}/releases/latest/download/latest.json"
RELEASES_API = "https://api.github.com/repos/LiamVisionary/passbook/releases/latest"


def installed_version() -> str:
    """What THIS copy is, from the metadata its installer wrote.

    `importlib.metadata` answers about a distribution on `sys.path`, which is
    not necessarily the one that got imported: run a checkout on a machine that
    also has PassBook installed and it cheerfully reports the installed copy's
    version for code that did not come from it. Reporting a different copy's
    version is worse than reporting none, because it is the number somebody
    will put in a bug report.
    """
    # The copy inside the app: its build leaves the release beside the modules (scripts/stage-runtime.py).
    try:
        return Path(passbook.__file__).resolve().with_name("VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        pass
    try:
        from importlib.metadata import version

        found = version("passbook")
    except Exception:  # noqa: BLE001 — a checkout has no metadata, and that is fine
        return ""
    # Only trust it when the module actually came from an installed location.
    return found if "site-packages" in str(Path(passbook.__file__).resolve()) else ""


def latest_version(*, timeout: float = 10.0) -> tuple[str, str]:
    """The newest published release, as (version, tag). Empty when unreachable.

    Anonymous: this is a public repository, and a self-update that needed a
    token would be one nobody could run.

    It reads the release's `latest.json`, the file the app reads too, and asks
    GitHub's API only for a release published without one. Until 1.10.89 it
    asked the API first, which answers a machine without a sign-in 60 times an
    hour: on 2026-12-18 a Mac running many agents was refused (403), and
    `passbook update` said it "could not check" while the release was out.
    """
    import urllib.request

    headers = {"User-Agent": "passbook-update"}
    try:
        with urllib.request.urlopen(urllib.request.Request(LATEST_MANIFEST, headers=headers),
                                    timeout=timeout) as response:
            manifest = json.loads(response.read().decode("utf-8"))
            # `latest` redirects to the release's own address, which names its tag: .../download/v1.10.88/latest.json
            parts = str(response.geturl() or "").rstrip("/").split("/")
        version = str(manifest.get("version") or "").strip().lstrip("v")
        if version:
            tag = parts[-2] if len(parts) > 2 and parts[-3] == "download" and parts[-2].lstrip("v") == version \
                else f"v{version}"
            return version, tag
    except Exception:  # noqa: BLE001 — offline, or a release without the file: try the API
        pass
    try:
        request = urllib.request.Request(
            RELEASES_API, headers={"Accept": "application/vnd.github+json", **headers})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception:  # noqa: BLE001 — offline is not an error worth a traceback
        return "", ""
    tag = str(payload.get("tag_name") or "").strip()
    return tag.lstrip("v"), tag


def _as_numbers(text: str) -> tuple:
    parts = []
    for chunk in str(text).split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def _installer_folders() -> list[str]:
    """Folders an installer is kept in that a short PATH leaves out.

    The app, a launchd agent, cron and a non-interactive ssh all start with a
    short PATH: an app opened from the Dock gets /usr/bin:/bin:/usr/sbin:/sbin,
    with no Homebrew and none of the person's own bin folders in it. On
    2026-11-25 the app's Update button answered with a FileNotFoundError
    traceback for `uv`, which that Mac keeps in /opt/homebrew/bin.
    passbook_fleet._TAILSCALE_PLACES is the same miss, for Tailscale.
    """
    home = Path.home()
    folders = [home / ".local" / "bin",   # uv's own installer (0.5 on), pipx, pip --user
               home / ".cargo" / "bin"]   # uv's installer before 0.5, and cargo install
    if os.name != "nt":
        folders += [Path("/opt/homebrew/bin"),                # Homebrew, Apple silicon
                    Path("/usr/local/bin"),                   # Homebrew, Intel; manual installs
                    Path("/home/linuxbrew/.linuxbrew/bin")]   # Homebrew on Linux
    return [str(folder) for folder in folders]


def _installer(name: str) -> str:
    """Where `name` (uv, pipx) is: on PATH, else in a folder a short PATH leaves out. "" when neither."""
    return (shutil.which(name)
            or shutil.which(name, path=os.pathsep.join(_installer_folders()))
            or "")


def install_method() -> tuple[str, list[str]]:
    """How this copy got here, and the command that would replace it.

    Asked of the path the module actually loaded from rather than of the
    machine, because a box can have uv AND pipx AND a pip install, and
    upgrading the one this process is not running from would report success
    and change nothing.

    The installer is named by its full path wherever it can be found (see
    _installer_folders), and by its bare name when it cannot, so that the
    failure names what is missing.
    """
    here = str(Path(passbook.__file__).resolve())
    source = os.environ.get("PASSBOOK_SOURCE", f"git+{REPOSITORY}")

    if "/uv/tools/" in here.replace("\\", "/"):
        # Changing Python minor versions removes the old broker's import path.
        # Use the base runtime: Windows copies its venv launcher, while POSIX
        # normally symlinks it. The tool tree itself is about to be replaced.
        return "uv tool", [_installer("uv") or "uv", "tool", "install", "--force", "--python",
                           str(Path(getattr(sys, "_base_executable", None) or sys.executable).resolve()), source]
    if "/pipx/venvs/" in here:
        return "pipx", [_installer("pipx") or "pipx", "install", "--force", source]
    # The app carries its own copy under `cli/`, beside a private runtime. That
    # one is replaced when the app is, and pip would write into the bundle.
    if f"{os.sep}cli{os.sep}" in here or ".app/Contents/" in here:
        return "bundled with the app", []
    # A checkout on PYTHONPATH is somebody's working copy and `git pull` is its
    # update. Anything that reached site-packages was installed by something and
    # can be replaced in place.
    if "site-packages" not in here:
        return "a checkout", []
    # `uv venv` does not put pip in the environment it makes, so the obvious
    # `python -m pip install --upgrade` fails there with "No module named pip"
    # on exactly the machines most likely to have uv. Ask this interpreter
    # whether it has pip rather than assuming every environment does.
    has_pip = subprocess.run([sys.executable, "-c", "import pip"],
                             capture_output=True).returncode == 0
    if has_pip:
        return "pip", [sys.executable, "-m", "pip", "install", "--upgrade", source]
    uv = _installer("uv")
    if uv:
        return "uv", [uv, "pip", "install", "--python", sys.executable, source]
    return "pip", [sys.executable, "-m", "pip", "install", "--upgrade", source]


def _root_here() -> bool:
    """Are we root? Asked through the module that gets it right on Windows."""
    try:
        import passbook_harden

        return passbook_harden.is_root()
    except ImportError:
        getter = getattr(os, "geteuid", None)
        return getter is not None and getter() == 0


def _tree_is_locked() -> bool:
    """Whether PassBook's own installed tree is root-owned.

    Its own question rather than a flag, because the answer decides how an
    unrelated failure gets explained: a permission error from uv means one thing
    on a machine somebody deliberately locked and another on a machine with a
    broken install.
    """
    try:
        import passbook_harden

        tree = passbook_harden.runtime_root()
        return tree is not None and not os.access(tree, os.W_OK)
    except ImportError:
        return False


def cmd_update(args: argparse.Namespace) -> int:
    """Say what this copy is, what the newest one is, and move to it."""
    current = installed_version()
    newest, tag = latest_version()
    method, command = install_method()

    if getattr(args, "json", False):
        # `service` is the version the background service is running, which an update does not change:
        # it replaces the files, not the process started from them. The app's Updates page shows the gap.
        service = _running_broker_version()
        print(json.dumps({"installed": current, "latest": newest, "tag": tag,
                          "method": method, "can_update": bool(command),
                          "behind": bool(current and newest
                                         and _as_numbers(current) < _as_numbers(newest)),
                          "service": service,
                          "service_behind": bool(service and current and _as_numbers(service) < _as_numbers(current))},
                         indent=2))
        return 0

    print(f"installed: {current or 'unknown (installed from a checkout)'}")
    if not newest:
        print("latest:    could not reach GitHub")
    else:
        print(f"latest:    {newest}")
    print(f"installed by: {method}")

    if not newest:
        return _fail("Could not check for a newer version.",
                     f"Update by hand:  uv tool install --force git+{REPOSITORY}")
    if current and _as_numbers(current) >= _as_numbers(newest):
        print("\nThis is the newest release.")
        return 0
    if args.check:
        print(f"\n{newest} is available.  passbook update")
        return 0
    if not command:
        return _fail(
            f"This copy is {method}, so it is not this command's to replace.",
            "Update the app itself; the command line inside it comes with it."
            if "app" in method else
            f"From a checkout:  git pull\nOr install it properly:  uv tool install --force git+{REPOSITORY}")

    # Pinned to the release rather than to the branch: the tag is the build that
    # was tested and published, and `update` that lands on an untested commit is
    # a worse thing to have than no `update` at all.
    pinned = [part if not part.startswith("git+") else f"{part}@{tag}" for part in command]
    print(f"\nUpdating to {newest} ...")
    try:
        done = subprocess.run(pinned, capture_output=True, text=True)
    except OSError as error:
        # The installer is not in any folder _installer looked in, or will not
        # start. Said in a sentence: the app shows this text as it is, and on
        # 2026-11-25 what it showed was a Python traceback.
        name = Path(pinned[0]).name
        return _fail(f"Could not run {name}, which installed this copy: {error.strerror or error}.",
                     f"In a terminal where {name} runs:  passbook update")
    if done.returncode != 0:
        # A locked tree fails here as a bare permission error from uv, which
        # names a path and not a reason — the exact shape of dead end this
        # project keeps trying to remove. If we locked it, say so, because the
        # answer is one word and nothing else on screen suggests it.
        if _tree_is_locked() and not _root_here():
            return _fail(
                "PassBook's own code is locked, so updating it needs root.",
                "That is the lock working rather than a fault:\n"
                "  sudo passbook update\n"
                "To take the lock off instead:  sudo passbook harden --undo")
        return _fail("The update did not go through.",
                     (done.stderr or done.stdout).strip()[:400]
                     or f"Run it by hand:  {' '.join(pinned)}")
    print(f"Updated to {newest}.")
    _warn_stale_broker(newest)
    return 0


def _running_broker_version() -> str:
    """The version the background service says it is, or "" when none is running or it will not say."""
    try:
        import passbook_broker as broker_module

        if not broker_module.running():
            return ""
        return str((broker_module._ask({"op": "ping"}, timeout=1.0) or {}).get("version") or "")
    except Exception:  # noqa: BLE001 — a question about the service never fails the command asking it
        return ""


def _warn_stale_broker(newest: str) -> None:
    """An update replaces the files, not the broker already running from them."""
    try:
        import passbook_broker as broker_module

        if not broker_module.running():
            return
        running = (broker_module._ask({"op": "ping"}, timeout=1.0) or {}).get("version") or "an older version"
    except Exception:  # noqa: BLE001 — the update itself succeeded
        return
    if running != newest:
        print(f"\nThe background service is still running {running}. To finish:\n"
              "  passbook broker restart\n"
              "then sign in again (passbook signin): the restart closes the vault.")


def _brief():
    try:
        import passbook_brief
        return passbook_brief
    except ImportError:
        return None


def _chosen_runtimes(brief, only: str = ""):
    found = brief.detected()
    if not only:
        return found
    wanted = {w.strip().lower() for w in only.split(",") if w.strip()}
    known = {r.id for r in brief.RUNTIMES}
    unknown = wanted - known
    if unknown:
        raise ValueError(f"not a runtime this knows about: {', '.join(sorted(unknown))}\n"
                         f"Known: {', '.join(sorted(known))}")
    # Named explicitly means brief it whether or not it left a footprint —
    # somebody naming a runtime knows better than the probe does.
    return [r for r in brief.RUNTIMES if r.id in wanted]


def cmd_brief(args: argparse.Namespace) -> int:
    """Which agents on this machine have been told PassBook is here."""
    brief = _brief()
    if brief is None:
        return _fail("Briefing is not installed on this machine.", "Run:  passbook install")
    found = brief.status()
    if getattr(args, "json", False):
        print(json.dumps(found, indent=2))
        return 0
    if not found:
        print("No agent runtimes found on this machine.")
        print("Briefing writes into a runtime's own context file, so there is")
        print("nothing to write into until one is installed.")
        return 0
    for entry in found:
        mark = "current" if entry["current"] else ("out of date" if entry["briefed"] else "not briefed")
        tools = "tools" if entry.get("mcp") else ("no tools" if entry.get("mcp_possible")
                                                  else "brief only")
        if entry.get("prompt") is not None:
            tools += ", prompt" if entry["prompt"] else ", no prompt"
        print(f"{entry['label']:<18} {mark:<12} {tools:<11} {entry['path']}")
    stale = [e for e in found if not e["current"]]
    if stale:
        print(f"\n{len(stale)} runtime(s) to brief:  passbook brief install")
    return 0


def cmd_brief_install(args: argparse.Namespace) -> int:
    brief = _brief()
    if brief is None:
        return _fail("Briefing is not installed on this machine.", "Run:  passbook install")
    try:
        runtimes = _chosen_runtimes(brief, getattr(args, "only", "") or "")
    except ValueError as error:
        return _fail(str(error))
    if not runtimes:
        print("No agent runtimes found on this machine; nothing to brief.")
        return 0
    for entry in brief.install(runtimes):
        print(f"  {entry['state']:<16} {entry['path']}")
    if not getattr(args, "no_mcp", False):
        print("\nMCP server:")
        for entry in brief.register(runtimes):
            where = entry["path"] or "—"
            print(f"  {entry['state']:<20} {where}")
    if not getattr(args, "no_prompt", False):
        for entry in brief.register_hook(runtimes):
            print(f"\nClaude Code's prompt:\n  {entry['state']:<20} {entry['path']}")
    print(f"\n{len(runtimes)} runtime(s). Agents read this at the start of a session, "
          f"so open a new one to pick it up.")
    return 0


def cmd_brief_remove(args: argparse.Namespace) -> int:
    brief = _brief()
    if brief is None:
        return 1
    try:
        runtimes = _chosen_runtimes(brief, getattr(args, "only", "") or "")
    except ValueError as error:
        return _fail(str(error))
    gone = brief.remove(runtimes)
    for entry in gone:
        print(f"  removed  {entry['path']}")
    for entry in brief.register(runtimes, remove=True):
        if entry["state"] == "unregistered":
            print(f"  removed  {entry['path']} (MCP server)")
    for entry in brief.register_hook(runtimes, remove=True):
        if entry["state"] == "unregistered":
            print(f"  removed  {entry['path']} (Claude Code's prompt)")
    if not gone:
        print("Brief removed where present.")
    return 0


def cmd_agents(args: argparse.Namespace) -> int:
    """Who each key is for. The inverse of `policy`, which is per-app."""
    catalog = _catalog()
    import passbook_access as access

    policy = access.read_policy()
    names = passbook.key_names()
    if args.key:
        if args.key not in names:
            return _fail(f"Not in this store: {args.key}")
        rule = access.audience_for(args.key, policy)
        if getattr(args, "json", False):
            print(json.dumps(rule, indent=2))
            return 0
        if rule["mode"] == "all":
            print(f"{args.key}: every app")
        else:
            print(f"{args.key}: {rule['mode']} {', '.join(rule['agents'])}")
        return 0

    restricted = [(n, access.audience_for(n, policy)) for n in names]
    restricted = [(n, r) for n, r in restricted if r["mode"] != "all"]
    if getattr(args, "json", False):
        print(json.dumps({n: r for n, r in restricted}, indent=2))
        return 0
    if not restricted:
        print(f"All {len(names)} keys are readable by every app (the default).")
        print("Narrow one with:  passbook apps set KEY --only APP")
        return 0
    for name, rule in restricted:
        print(f"  {name}: {rule['mode']} {', '.join(rule['agents'])}")
    print(f"\n{len(restricted)} of {len(names)} keys are restricted.")
    return 0


def cmd_agents_set(args: argparse.Namespace) -> int:
    import passbook_access as access

    policy = access.read_policy()
    if args.key not in passbook.key_names():
        return _fail(f"Not in this store: {args.key}")
    if args.everyone:
        mode, agents = "all", []
    elif args.only:
        mode, agents = "include", args.only
    elif args.block:
        mode, agents = "exclude", args.block
    else:
        return _fail("Say who.", "Use --everyone, --only APP [...], or --block APP [...]")
    try:
        rule = access.set_audience(args.key, mode, agents, policy)
    except ValueError as error:
        return _fail(str(error))
    access.write_policy(policy)
    if rule["mode"] == "all":
        print(f"{args.key}: every app")
    else:
        print(f"{args.key}: {rule['mode']} {', '.join(rule['agents'])}")
    return 0


SCOPE_WORDS = {
    "workspace": "this workspace only",
    "machine": "every workspace on this machine",
    "tailnet": "every workspace here, and lendable to linked machines",
}


def cmd_scope(args: argparse.Namespace) -> int:
    """How far each key reaches, and who decides."""
    import passbook_access as access

    policy = access.read_policy()
    here = passbook.workspace()
    names = passbook.key_names()
    if args.key:
        if args.key not in names:
            return _fail(f"Not in this store: {args.key}")
        names = [args.key]

    rows = []
    for name in names:
        rule = access.scope_for(name, policy)
        rows.append({"key": name, **rule,
                     "may_change": access.may_change_scope(here, name, policy)["allowed"]})
    if getattr(args, "json", False):
        print(json.dumps({"workspace": here, "scopes": list(access.SCOPES), "keys": rows}, indent=2))
        return 0

    print(f"acting for workspace: {here or '(none configured)'}\n")
    narrowed = [r for r in rows if r["explicit"]] if not args.key else rows
    if not narrowed:
        print(f"Every key is scoped to {SCOPE_WORDS[access.DEFAULT_SCOPE]} (the default).")
        print("Narrow one with:  passbook scope set KEY --workspace")
        return 0
    for row in narrowed:
        lock = "" if row["may_change"] else f"   (owned by {row['owner']})"
        print(f"  {row['key']}: {SCOPE_WORDS[row['scope']]}{lock}")
    return 0


def cmd_scope_set(args: argparse.Namespace) -> int:
    """Set the reach of one key or many. A refused key does not stop the rest."""
    import passbook_access as access

    policy = access.read_policy()
    here = passbook.workspace()
    held = set(passbook.key_names())
    scope = ("workspace" if args.workspace else "machine" if args.machine
             else "tailnet" if args.tailnet else "")
    if not scope:
        return _fail("How far?", "Use --workspace, --machine or --tailnet.")

    changed, missing, refused = [], [], []
    for name in args.keys:
        if name not in held:
            missing.append(name)
            continue
        try:
            access.set_scope(name, scope, policy, workspace=here)
            changed.append(name)
        except PermissionError as error:
            refused.append((name, str(error)))
        except ValueError as error:
            return _fail(str(error))
    if changed:
        access.write_policy(policy)

    if changed:
        print(f"{len(changed)} key(s) -> {SCOPE_WORDS[scope]}")
        for name in changed:
            print(f"   {name}")
    for name, why in refused:
        print(f"{name}: {why}", file=sys.stderr)
    if missing:
        print(f"Not in this store: {', '.join(missing)}", file=sys.stderr)
    if refused:
        print("A key's reach is decided by the workspace it came from.", file=sys.stderr)
    return 0 if changed and not refused and not missing else (0 if changed else 1)


def _export_values(app: str, reason: str) -> dict[str, str] | None:
    """Every value this scope can read, opened, or None if the vault is shut.

    Goes through the broker like any other read, so an export is policy-checked
    and lands in the ledger. An export is the largest read anybody ever does
    here; it would be a strange one to leave out of the record.
    """
    _use_broker_for_sealed_values(app, reason)
    values = _store_values()
    stored = passbook.key_names()
    readable = {name: values[name] for name in stored if values.get(name)}
    if stored and not readable:
        _fail("The store is encrypted and locked, so there is nothing to export.",
              "Sign in first:  passbook signin")
        return None
    return readable


def cmd_projects(args: argparse.Namespace) -> int:
    """Which projects each key is for."""
    import passbook_access as access

    policy = access.read_policy()
    names = sorted(passbook.key_names())
    here = passbook.project()
    rows = [(name, access.project_for(name, policy)) for name in names]
    if args.json:
        print(json.dumps({
            "project": here,
            "modes": list(access.PROJECT_MODES),
            "seen": access.projects_seen(policy),
            "keys": [{"key": name, **rule} for name, rule in rows],
        }, indent=2))
        return 0
    print(f"working in project: {here or '(none — no git root, and PASSBOOK_PROJECT is unset)'}\n")
    limited = [(name, rule) for name, rule in rows if rule["mode"] != "all"]
    if not limited:
        print("Every key is readable from every project.")
        print("Narrow one with:  passbook projects set KEY --only <project>")
        return 0
    for name, rule in limited:
        word = "only" if rule["mode"] == "include" else "all except"
        print(f"  {name}\n      {word} {', '.join(rule['projects'])}")
    print(f"\n{len(rows) - len(limited)} other key(s) are readable from every project.")
    return 0


def cmd_projects_set(args: argparse.Namespace) -> int:
    """Limit a key to named projects, or exclude named projects from it."""
    import passbook_access as access

    if args.every:
        mode, names = "all", []
    elif args.only:
        mode, names = "include", args.only
    elif args.without:
        mode, names = "exclude", args.without
    else:
        return _fail("Which projects?",
                     "Use --every, --only <project>… or --without <project>…")
    policy = access.read_policy()
    changed = []
    for key in args.keys:
        try:
            access.set_projects(key, mode, names, policy)
        except ValueError as error:
            return _fail(str(error))
        changed.append(key)
    access.write_policy(policy)
    if mode == "all":
        print(f"{len(changed)} key(s) are readable from every project again.")
    else:
        word = "only" if mode == "include" else "all except"
        print(f"{len(changed)} key(s): {word} {', '.join(sorted(names))}.")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    """Write the store to a file: encrypted by default, GPG or plain on request."""
    try:
        import passbook_backup
    except ImportError:
        return _fail("Export is not installed on this machine.", "Run:  passbook install")

    target = Path(args.file).expanduser()
    values = _export_values("passbook-export", f"export to {target.name}")
    if values is None:
        return 1
    if not values:
        return _fail("There is nothing in this store to export.")

    meta = {"workspace": passbook.workspace(), "machine": platform.node(),
            "note": args.note or ""}
    try:
        if args.plain:
            # Two separate acts of consent. "Export" reads like "back up", and a
            # plaintext backup is a copy of every credential you own — so the
            # flag that chooses the shape is not also the flag that accepts what
            # the shape means.
            if not args.i_understand:
                return _fail(
                    "A plaintext export puts every value in the clear in that file.",
                    "If that is what you want:  passbook export --plain --i-understand "
                    f"{args.file}")
            text = passbook_backup.plain(values, path=str(target))
        elif args.gpg or args.recipient:
            passphrase = ""
            if not args.recipient:
                passphrase = _ask_password("Passphrase for the export: ", confirm=True,
                                           from_stdin=args.password_stdin)
            text = passbook_backup.gpg_encrypt(values, recipient=args.recipient,
                                               passphrase=passphrase, **meta)
        else:
            passphrase = _ask_password("Passphrase for the export: ", confirm=True,
                                       from_stdin=args.password_stdin)
            text = passbook_backup.encrypt(values, passphrase, **meta)
        written = passbook_backup.write_private(target, text)
    except passbook_backup.BackupError as error:
        return _fail(str(error))
    except (EOFError, KeyboardInterrupt):
        print()
        return 1
    except ValueError as error:
        return _fail(str(error))
    except OSError as error:
        return _fail(f"Could not write {target}: {error}")

    _record_export("export", sorted(values), str(written))
    shape = "plaintext" if args.plain else ("GPG" if (args.gpg or args.recipient) else "encrypted")
    print(f"Exported {len(values)} key(s) to {written} ({shape}).")
    if args.plain:
        print("Every value in that file is readable. Move it and destroy it.", file=sys.stderr)
    return 0



def free_name(name: str, taken: set[str]) -> str:
    """A name like `name` that nothing is using yet.

    `OPENAI_API_KEY` becomes `OPENAI_API_KEY_2`, then `_3`. Numbering rather
    than a word like `_NEW`, because the second import of the same file would
    then collide with the first and there would be nowhere left to go.
    """
    if name not in taken:
        return name
    stem, suffix = name, 2
    # An earlier `_2` should become `_3`, not `_2_2`.
    if "_" in name:
        head, _, tail = name.rpartition("_")
        if tail.isdigit() and head:
            stem, suffix = head, int(tail) + 1
    while f"{stem}_{suffix}" in taken:
        suffix += 1
    return f"{stem}_{suffix}"


def cmd_import(args: argparse.Namespace) -> int:
    """Read an export of any shape into this store."""
    try:
        import passbook_backup
    except ImportError:
        return _fail("Import is not installed on this machine.", "Run:  passbook install")

    source = Path(args.file).expanduser()
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as error:
        return _fail(f"Could not read {source}: {error}")

    shape = passbook_backup.detect(text)
    passphrase = ""
    if shape in ("encrypted", "gpg"):
        needs = shape == "encrypted" or args.password_stdin or not args.recipient_key
        if needs:
            try:
                passphrase = _ask_password(f"Passphrase for {source.name}: ",
                                           from_stdin=args.password_stdin)
            except (EOFError, KeyboardInterrupt):
                print()
                return 1
    try:
        document = passbook_backup.read(text, passphrase=passphrase)
        incoming = passbook_backup.keys_of(document)
    except passbook_backup.BackupError as error:
        return _fail(str(error))

    if not incoming:
        return _fail("That export has no keys in it.")

    held = set(passbook.key_names())

    # `--json` describes the file and changes nothing. The window uses this to
    # draw the list, so it carries names, not values: a file the person is
    # about to import is still a file full of credentials.
    if args.dry_run and getattr(args, "json", False):
        taken = set(held)
        rows = []
        for name in sorted(incoming):
            clashes_here = name in held
            suggested = free_name(name, taken) if clashes_here else name
            if clashes_here:
                # Reserve it, so two clashing keys cannot be offered the same
                # replacement name.
                taken.add(suggested)
            rows.append({"key": name, "clashes": clashes_here, "suggested": suggested})
        print(json.dumps({
            "shape": shape,
            "file": str(source),
            "name": source.name,
            "keys": rows,
            "held": len(held),
        }, indent=2))
        return 0

    wanted = getattr(args, "only", None)
    if wanted:
        asked = {name.strip() for name in wanted if name.strip()}
        unknown = sorted(asked - set(incoming))
        if unknown:
            return _fail(f"Not in that file: {', '.join(unknown)}")
        incoming = {name: value for name, value in incoming.items() if name in asked}
        if not incoming:
            return _fail("Nothing was selected to import.")

    # `--as OLD=NEW` is how a key gets kept alongside the one already here,
    # rather than overwriting it.
    for pair in (getattr(args, "rename", None) or []):
        old_name, _, new_name = pair.partition("=")
        old_name, new_name = old_name.strip(), new_name.strip()
        if not old_name or not new_name:
            return _fail(f"--as wants OLD=NEW, not {pair!r}")
        if old_name not in incoming:
            return _fail(f"Not in that file: {old_name}")
        if not passbook._KEY.match(new_name):
            return _fail(f"{new_name} is not a usable key name.")
        if new_name in incoming:
            return _fail(f"{new_name} is already coming in from that file.")
        incoming[new_name] = incoming.pop(old_name)

    clashes = sorted(name for name in incoming if name in held)
    fresh = sorted(name for name in incoming if name not in held)

    if args.dry_run:
        where = document.get("machine") or ""
        made = document.get("exported_at") or "at an unknown time"
        print(f"{source} is a {shape} export of {len(incoming)} key(s), made {made}"
              + (f" on {where}" if where else "") + ".")
        if fresh:
            print(f"\nWould add {len(fresh)}:")
            for name in fresh:
                print(f"  + {name}")
        if clashes:
            print(f"\n{len(clashes)} already here"
                  f"{' and would be overwritten' if args.overwrite else ', and would be kept'}:")
            for name in clashes:
                print(f"  {'~' if args.overwrite else '='} {name}")
        return 0

    if clashes and not args.overwrite:
        print(f"{len(clashes)} key(s) are already in this store and were kept. "
              f"Use --overwrite to replace them.", file=sys.stderr)

    try:
        result = _write_values(incoming, overwrite=args.overwrite, exact=True,
                               app="passbook-import")
        if result is None:
            return 1
    except (ValueError, OSError, passbook.ContainerisedHomeError) as error:
        return _fail(str(error))

    _record_export("import", sorted(incoming), str(source))
    added, updated = result.get("added", []), result.get("updated", [])
    print(f"Imported into {result.get('path')}: {len(added)} added, "
          f"{len(updated)} updated, {len(result.get('kept', []))} kept.")
    if result.get("sealed"):
        print(f"They went in sealed, like the rest of this store.")
    return 0


def _sealed_store_present() -> bool:
    try:
        import passbook_vault

        target = passbook.target_path()
        state = passbook_vault.status(root=target.parent, path=target)
        skips = passbook_vault.skip_list(root=target.parent)
        # A newly initialized empty vault (or one holding only public settings)
        # must encrypt its first secret too. A deliberately unsealed store has
        # non-exempt plaintext, so its later writes stay readable as requested.
        only_exempt = all(passbook_vault.matches_skip(name, skips)
                          for name in state.get("plaintext", []))
        return bool(state.get("sealed") or (state.get("profiles")
                    and only_exempt and not state.get("legacy_v1")))
    except Exception:
        return False


def _record_export(op: str, names: list[str], where: str) -> None:
    """Note the largest read (or write) anyone does, by name, never by value."""
    try:
        import passbook_stamp

        passbook_stamp.stamp(op=op, keys=names, app=f"passbook-{op}",
                             reason=f"{op} {len(names)} key(s) — {Path(where).name}",
                             granted=True)
    except Exception:
        # A record that cannot be written must not stop the thing it records;
        # the alternative is an export that fails because of its own audit line.
        pass


def cmd_recovery(args: argparse.Namespace) -> int:
    """Mint a recovery code that can open this vault without the password.

    The one thing a password-only vault cannot survive is a forgotten password:
    the data key is wrapped by the password and by nothing else, so the store is
    gone. A recovery code is a second wrapping, with enough entropy that it does
    not need a slow KDF to be safe, and it is shown exactly once.
    """
    module = _vault_module()
    if module is None:
        return 1
    opened = _open_vault(module, args.profile, from_stdin=args.password_stdin)
    if opened is None:
        return 1
    dek, profile_id = opened
    try:
        code, factor = module.add_recovery_factor(profile_id, dek=dek, label=args.label)
    except module.VaultError as error:
        return _fail(str(error))

    _record_export("recovery", [], f"profile {profile_id}")
    print("Write this down and put it somewhere this machine is not.\n")
    print(f"    {code}\n")
    print("It opens the vault on its own, so it is as good as the password.")
    print("It is shown once — PassBook keeps only what it needs to check it.")
    print(f"\nUse it with:  passbook signin --recovery")
    return 0


def cmd_forget(args: argparse.Namespace) -> int:
    """Stop counting a tailnet machine as holding this store."""
    module = _link_or_fail()
    if module is None:
        return 1
    try:
        result = module.forget(args.host)
    except module.LinkError as error:
        return _fail(str(error))
    print(f"{args.host} is no longer recorded as holding this store.")
    if result.get("rotate"):
        print("\nThis does not unsend anything. That machine still has these "
              "until they are changed at the provider:", file=sys.stderr)
        for key in result["rotate"][:12]:
            print(f"  {key}", file=sys.stderr)
        if len(result["rotate"]) > 12:
            print(f"  ... and {len(result['rotate']) - 12} more", file=sys.stderr)
    return 0


def _other_machines(peers: list[dict]) -> list[dict]:
    """`peers` without this machine.

    A machine's own Hivemind Link node is on the tailnet as a peer of the machine it runs on, so every
    plan listed the machine as one of its own peers: "unreachable", owed keys, and offered its own keys
    back (seen 2026-10-13). A collector says which machine it is in `/health`; the one that names this
    machine is left out.
    """
    try:
        import passbook_fleet

        mine = (Path(passbook.root()) / "machine-id").read_text(encoding="utf-8").strip()
    except (OSError, ImportError):
        return peers
    if not mine:
        return peers
    if not peers:
        return []
    # Asked together: one at a time, each machine's health read waited for the one before it.
    from concurrent.futures import ThreadPoolExecutor

    def whose(peer: dict) -> str:
        health = passbook_fleet.collector_health(peer.get("address", ""), peer.get("port", "")) or {}
        return str(health.get("machineId") or "")

    with ThreadPoolExecutor(max_workers=min(8, len(peers))) as pool:
        owners = list(pool.map(whose, peers))
    return [peer for peer, owner in zip(peers, owners) if owner != mine]


def _sync_status(args: argparse.Namespace) -> int:
    """`passbook sync --status`: which machines have which keys, and when keys last moved."""
    import passbook_fleet
    import passbook_sync

    # `--progress` is for the window, which had nothing to show for the length of this check but
    # "Checking the other devices…": up to 48 s on 2026-11-24. Each step is a line on stderr, so stdout
    # stays the one JSON answer. Host names and counts only, never an address.
    def progress(**said: object) -> None:
        if getattr(args, "progress", False):
            print("@progress " + json.dumps(said), file=sys.stderr, flush=True)

    progress(stage="finding")
    peers = _other_machines(passbook_fleet.reachable())
    progress(stage="asking", hosts=[peer["host"] for peer in peers])

    # Every machine is asked at once. They were asked one after another, so one that did not answer
    # held the rest up for its whole timeout (20 s each) before the next was even asked.
    def ask(peer: dict) -> dict | None:
        started = time.time()
        got = passbook_sync.fetch(peer["host"], peer["port"], address=peer["address"])
        # Names and lists of names only: the values a peer sent are dropped here, unread.
        kept = None if got is None else {**got, "values": dict.fromkeys(got.get("values") or {}, "")}
        progress(stage="answered", host=peer["host"], ok=kept is not None,
                 seconds=round(time.time() - started, 1))
        return kept

    payloads, unreachable = [], []
    if peers:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=min(8, len(peers))) as pool:
            answers = list(pool.map(ask, peers))
        for peer, got in zip(peers, answers):
            if got is None:
                unreachable.append(peer["host"])
            else:
                payloads.append((peer["host"], got))
    policy = _access().read_policy() if _access() is not None else None
    said = passbook_sync.summarize(passbook.key_names(), payloads, unreachable=unreachable, policy=policy,
                                   exchanges=passbook_sync.read_exchanges())
    said["pairing"] = _pairing_rows(said, payloads)
    # Never report a key as overdue at an unpaired device.
    paired = {row["host"] for row in said["devices"] if (row.get("pairing") or {}).get("pairedHere")
              and row["pairing"].get("pairedThere")}
    said["missingOnPaired"] = {key: [h for h in hosts if h in paired]
                             for key, hosts in said["notEverywhere"].items() if paired.intersection(hosts)}
    said["checkedAt"] = time.time()
    said["owed"] = {key: sorted((entry or {}).get("hosts") or []) if isinstance(entry, dict) else []
                    for key, entry in passbook_sync.read_pending().items()}
    if args.json:
        print(json.dumps(said))
        return 0
    if not said["devices"]:
        print("No other machine on this network is running a collector.")
        return 0
    for row in said["devices"]:
        if not row["reachable"]:
            print(f"{row['host']}: not answering")
            continue
        parts = [f"serves {row['serves']} keys"]
        if row["heldBack"]:
            parts.append(f"holds {len(row['heldBack'])} it cannot hand over yet")
        if row.get("guardedThere"):
            parts.append(f"keeps {len(row['guardedThere'])} guarded there (passbook guard; never sent to a peer)")
        if row["missingThere"]:
            parts.append(f"lacks {len(row['missingThere'])} of this machine's")
        if row["missingHere"]:
            parts.append(f"has {len(row['missingHere'])} this machine lacks")
        print(f"{row['host']}: " + ", ".join(parts))
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    """Exchange keys with the machines paired with this one. Dry unless `--apply`.

    Every key that leaves this machine is sealed to a machine its owner paired, inside the broker
    (passbook_guardsync), and a key is taken only from an envelope a paired machine signed. This command
    carries the envelopes: it reads what each machine's collector holds for this one, hands that to the
    broker, and has the broker seal this machine's keys for the others to collect.

    Until 2026-11-29 it also did the opposite for every key without a guard: read each machine's keys in
    plaintext over http from anything on the tailnet that answered a collector port, wrote the newer ones
    here, and posted this machine's to them. Nothing checked who was answering. That is gone, with the
    flags that steered it (`--repair`, `--push-missing`, `--retry-pending`, `--conflict`), which are still
    accepted so a collector that passes them is answered.
    """
    try:
        import passbook_fleet
        import passbook_sync
    except ImportError:
        return _fail("Fleet sync is not installed on this machine.",
                     "Run:  passbook install")

    def answer(**said) -> int:
        """The JSON a collector and the window read. Every field they ever read is there, so an answer is
        never mistaken for a failure: a collector that gets none falls back to its own older sync."""
        shape = {"peers": [], "companyHosts": [], "unreachable": [], "wouldPull": [], "pulled": [],
                 "skippedUnknownAge": [], "skippedSealedShut": [], "refusedSealedFromPeer": [],
                 "withheldByReach": [], "stampedMissingMeta": [], "wouldSeed": {}, "wouldRetry": {},
                 "sent": {}, "stillOwed": {}, "pairedOnly": True}
        print(json.dumps({**shape, **said}, indent=2))
        return 0

    # A company host neither takes the store nor sends its keys anywhere. Its
    # HivemindOS maintenance already skips this; a person running it by hand
    # would otherwise have pulled every peer's store onto a rented box.
    if passbook_fleet.company_host_mode():
        if args.json:
            return answer(companyHost=True, note=COMPANY_HOST_SELF_NOTE)
        print(f"Nothing to sync: {COMPANY_HOST_SELF_NOTE}.")
        return 0

    # Where every key is, in names and counts. It opens nothing: it reads which names this machine holds
    # and which names each other machine says it has.
    if getattr(args, "status", False):
        return _sync_status(args)

    if getattr(args, "live", False):
        if not args.apply or args.from_peer:
            return _fail("Direct sync requires --apply and works with all online paired devices.")
        import passbook_broker

        result = passbook_broker._ask({"op": "guardsync", "step": "live"}, timeout=20) or {}
        if not result.get("ok"):
            return _fail(str(result.get("error") or "Live sync did not answer."))
        if args.json:
            return answer(checked=result["checked"])
        print(f"Verified shared keys with {result['checked']} device(s).")
        return 0

    passbook_sync.mark_paired_only()

    # Company hosts are not peers here: never asked for anything, never sent a
    # value, and not "unreachable" either. They keep only keys shared to them.
    peers = _other_machines(passbook_fleet.reachable())
    company_hosts = passbook_fleet.company_hosts_seen()
    if args.from_peer:
        wanted = args.from_peer.split("@")[-1].strip().lower()
        if wanted in (h.lower() for h in company_hosts):
            return _fail(f"{args.from_peer} keeps only the keys you share to it, "
                         "so PassBook does not sync with it.")
        peers = [p for p in peers
                 if wanted in (str(p.get("host", "")).lower(), str(p.get("address", "")).lower())]
        if not peers:
            return _fail(f"No peer here matches {args.from_peer}.",
                         "See who is reachable:  passbook sync --json")

    # Keys the old sync still owed a machine were owed in plaintext. They are not sent, so they are not owed.
    if args.apply and passbook_sync.read_pending():
        passbook_sync.write_pending({})

    store = passbook.env_path()
    # A key with no timestamp is held where it is: a value from a paired machine never replaces one this
    # machine cannot date. Dating it here lets it take part in the next pass.
    stamped: list[str] = []
    if args.backfill_meta or args.maintenance:
        stamped = passbook_sync.plan_backfill(passbook.key_names(), passbook_sync.read_meta(store))
        if stamped and args.apply:
            passbook_sync.touch_meta(store, stamped)

    payloads: list[tuple[str, dict]] = []
    unreachable: list[str] = []
    if peers:
        from concurrent.futures import ThreadPoolExecutor

        def ask(peer: dict):
            got = passbook_sync.fetch(peer["host"], peer["port"], address=peer["address"])
            # A collector older than this still answers with its machine's keys in plaintext. They are
            # dropped here unread: only what it holds sealed for this machine is kept.
            return None if got is None else {**got, "values": dict.fromkeys(got.get("values") or {}, "")}

        with ThreadPoolExecutor(max_workers=min(8, len(peers))) as pool:
            for peer, got in zip(peers, pool.map(ask, peers)):
                if got is None:
                    unreachable.append(peer["host"])
                else:
                    payloads.append((peer["host"], got))

    # With paired machines, inside the broker: take what each sealed for this one, seal this machine's for each.
    sealed_sync = _guardsync_pass(payloads, apply=args.apply)
    took = sorted(set(sealed_sync.get("written") or []))
    if args.apply:
        if took:
            passbook_sync.note_exchange("pulled", [host for host, _ in payloads])
        # This pass runs every ten minutes on every machine: a value that changed is looked for at once,
        # and the whole home folder once a day (passbook_stale.py).
        _stale_tick(bool(took))

    paired = int(sealed_sync.get("paired") or 0)
    note = ""
    if not peers and not company_hosts:
        seen, why = passbook_fleet.available()
        note = "No other machine on this network is running a collector." if seen else f"No tailnet here: {why}"
    elif not paired:
        note = sealed_sync.get("note") or ("No machine is paired with this one, so no key leaves it and none "
                                           "arrives. Pair on the Devices page, or:  passbook pair")
    if args.json:
        return answer(peers=[p["host"] for p in peers], companyHosts=company_hosts, unreachable=unreachable,
                      wouldPull=[] if args.apply else took, pulled=took if args.apply else [],
                      stampedMissingMeta=stamped, **({"guardedSync": sealed_sync} if sealed_sync else {}),
                      **({"note": note} if note else {}))

    for host in company_hosts:
        print(f"skipped {host}: it keeps only the keys you share to it")
    if not peers:
        print(note or "No peers on this tailnet are running a collector.")
        return 0
    print(f"machines with a collector: {len(peers)}")
    for peer in peers:
        print(f"  {peer['host']}  ({'unreachable' if peer['host'] in unreachable else 'ok'})")
    if not paired:
        print(f"\n{note}")
        return 0
    print(f"\npaired machines: {paired}")
    print(f"{'took' if args.apply else 'would take'}: {len(took)} key(s)")
    for key in took[:20]:
        print(f"  + {key}")
    for label, names in (("guards taken", sealed_sync.get("guarded")), ("guards cleared", sealed_sync.get("cleared")),
                         ("envelopes refused", sealed_sync.get("refused"))):
        if names:
            print(f"{label}: {len(names)}")
    if sealed_sync.get("error"):
        print(sealed_sync["error"], file=sys.stderr)
    if args.apply:
        print(f"sealed this machine's keys for {sealed_sync.get('sealedFor', 0)} paired machine(s)")
    else:
        if stamped:
            print(f"keys with no timestamp: {len(stamped)}  (add --apply to stamp them)")
        print("\nNothing was changed. Add --apply to take what is listed above.")
    return 0


def cmd_workspace(args: argparse.Namespace) -> int:
    """Which workspace this machine is acting for, and what else it has."""
    here = passbook.workspace()
    names = passbook.workspaces()
    if args.json:
        print(json.dumps({
            "active": here,
            "pinned": passbook.workspace_pinned(),
            "workspaces": [{"id": name, "label": passbook.workspace_label(name),
                            "active": name == here,
                            "inherits": passbook.workspace_inherits(name)}
                           for name in names],
        }, indent=2))
        return 0
    if passbook.workspace_pinned():
        print(f"acting for: {here}  (pinned by HIVE_WORKSPACE, not the manifest)")
    else:
        print(f"acting for: {here or '(none configured)'}")
    for name in names:
        label = passbook.workspace_label(name)
        mark = "*" if name == here else " "
        extra = "" if passbook.workspace_inherits(name) else "  (does not inherit the machine store)"
        print(f" {mark} {name}{'' if label == name else f'  — {label}'}{extra}")
    if not names:
        print("This machine has no workspaces; everything lives in the machine store.")
    return 0


def cmd_workspace_use(args: argparse.Namespace) -> int:
    """Switch the machine's active workspace."""
    try:
        was = passbook.set_active_workspace(args.name)
    except ValueError as error:
        known = ", ".join(passbook.workspaces()) or "none"
        return _fail(str(error), f"On this machine: {known}")
    except OSError as error:
        return _fail(f"Could not write the workspace manifest: {error}")
    if was == args.name:
        print(f"Already acting for {args.name}.")
    else:
        print(f"Now acting for {args.name}{f' (was {was})' if was else ''}.")
    if passbook.workspace_pinned():
        # Saying nothing here would leave someone staring at a command that
        # reported success while this shell went on using the old workspace.
        print("HIVE_WORKSPACE is set in this environment, so THIS shell still acts for "
              f"{passbook.workspace()}. Unset it to follow the manifest.", file=sys.stderr)
    return 0


def cmd_matrix(args: argparse.Namespace) -> int:
    """Which apps can read which keys, as a grid you can actually scan."""
    catalog = _catalog()
    if catalog is None:
        return _fail("The matrix needs the catalogue module.", "Run:  passbook install")
    import passbook_access as access

    policy = access.read_policy()
    names = passbook.key_names()
    agents = args.agent or catalog.agents_seen(policy=policy)
    if not agents:
        print("No apps have asked for a credential yet, and none are configured.")
        print("Name one to preview:  passbook matrix --app claude-code")
        return 0
    if args.group:
        names = [n for n in names if catalog.group_of(n, policy).lower() == args.group.lower()]
    grid = catalog.matrix(names, agents, policy)
    if getattr(args, "json", False):
        print(json.dumps(grid, indent=2))
        return 0

    width = max([len(n) for n in grid["keys"]] + [3])
    width = min(width, 38)
    header = " " * (width + 2) + "  ".join(a[:10].ljust(10) for a in grid["agents"])
    print(header)
    print("-" * len(header))
    shown = 0
    for row in grid["rows"]:
        if args.restricted and row["audience"]["mode"] == "all" and all(
                c["outcome"] == "grant" for c in row["agents"].values()):
            continue
        cells = []
        for agent in grid["agents"]:
            outcome = row["agents"][agent]["outcome"]
            cells.append({"grant": "yes", "refuse": "NO", "ask": "ask"}[outcome].ljust(10))
        print(f"{row['key'][:width].ljust(width)}  " + "  ".join(cells))
        shown += 1
    if not shown:
        print("(every key is readable by every app — nothing is restricted yet)")
    print(f"\n{shown} key(s) x {len(grid['agents'])} app(s).  yes = granted, "
          f"ask = waits for you, NO = refused")
    return 0


def _signin_bootstrap(module, args: argparse.Namespace, *, root: Path,
                      store: Path, workspace: str) -> tuple[str, str] | None:
    """Finish first-run setup, recovering old fleet ciphertext before prompting."""
    import passbook_broker

    try:
        expected = store.read_text(encoding="utf-8") if store.exists() else ""
        raw = passbook.parse_env_text(expected)
        # read_vault intentionally treats unreadable files as an empty listing;
        # that is not permission to replace one with a new encryption key.
        if module.vault_path(root).exists():
            saved = json.loads(module.vault_path(root).read_text(encoding="utf-8"))
            if not isinstance(saved, dict) or saved.get("profiles") != []:
                raise ValueError("The existing vault file is not an empty vault")
    except (OSError, ValueError, UnicodeError):
        _fail("This Mac's vault or store could not be read. Nothing was changed.",
              "Restore the original vault file before signing in.")
        return None

    if args.device or args.passkey or getattr(args, "recovery", False):
        _fail("This workspace has no local vault for that sign-in method.",
              "Set it up with:  passbook signin")
        return None
    sealed = [key for key, value in raw.items() if value.startswith("hive-sealed:")]
    if any(not module.is_sealed(raw[key]) for key in sealed):
        _fail("This store uses an older encryption format. Nothing was changed.",
              "Open it on the machine that encrypted it before moving these credentials.")
        return None

    recovered = {}
    if sealed:
        if workspace != passbook.ROOT_WORKSPACE_ID:
            _fail("This workspace has encrypted credentials but its vault file is missing.",
                  "Restore this workspace's vault file before signing in.")
            return None
        # These used to be fetched from the other machines on the tailnet: whatever answered a collector
        # port was asked for the values, in plaintext, and they were sealed under the new vault. Anything
        # on the tailnet could answer, so a new vault could be started on values somebody else chose. A
        # machine with no vault cannot open what a paired machine seals for it either (its device keys were
        # sealed under the vault that is gone), so there is nothing to recover from here.
        _fail("This computer has encrypted credentials but no vault to open them. Nothing was changed.",
              "Put this workspace's vault file back, or restore a backup:  passbook backup restore\n"
              "Encrypted and unopenable: " + ", ".join(sorted(sealed)[:12])
              + (f" and {len(sealed) - 12} more" if len(sealed) > 12 else ""))
        return None

    # Start the service only once recovery is possible, and check it before
    # asking for a password or saving anything to the real store.
    started = passbook_broker.start()
    if not started.get("ok"):
        _fail("PassBook could not start its background service. Nothing was changed.",
              str(started.get("detail") or "Try passbook signin again."))
        return None
    print("Choose a password for PassBook on this Mac. This completes setup and signs you in.")
    try:
        password = _ask_password(NEW_PASSWORD_PROMPT, confirm=True, new=True,
                                 from_stdin=getattr(args, "password_stdin", False))
        made = module.initialize_store(password, root=root, path=store,
                                       expected=expected, recovered=recovered)
    except (EOFError, KeyboardInterrupt):
        _fail("Cancelled; nothing was written.")
        return None
    except (ValueError, module.VaultError) as error:
        _fail(str(error))
        return None
    if recovered:
        print(f"Recovered {len(recovered)} credential(s) into this Mac's encrypted vault.")
    else:
        print("PassBook is set up on this Mac.")
    return made["id"], password


def _signin_broker_ready(workspace: str) -> bool:
    """Recover a legacy broker whose runtime was replaced during an update."""
    import passbook_broker

    if not passbook_broker.running():
        return True
    state = passbook_broker.vault_status(workspace=workspace) or {}
    if state.get("ok") is True and state.get("supported") is True:
        return True
    if state.get("ok") is not True or state.get("supported") is not False:
        _fail("Could not check PassBook's background service. Nothing was changed.",
              "Try passbook signin again.")
        return False

    # v1.2 cannot import its vault after uv replaces its Python environment.
    # It also predates broker-managed jobs. A modern broker can have live jobs
    # even when its grants listing is empty, so only this exact legacy response
    # permits a refresh; missing or failed probes must leave it running.
    grants = passbook_broker._ask({"op": "grants"})
    if grants != {"ok": False, "error": "unknown operation"} or grants.get("ok") is not False:
        _fail("PassBook's background service cannot open the vault. Nothing was changed.",
              "Finish any running PassBook jobs, then run:  passbook broker restart")
        return False
    stopped = passbook_broker.stop()
    started = passbook_broker.start() if stopped.get("ok") else stopped
    if started.get("ok"):
        state = passbook_broker.vault_status(workspace=workspace) or {}
        if state.get("ok") is True and state.get("supported") is True:
            return True
    _fail("PassBook could not refresh its background service. Your vault and credentials were not changed.",
          str(started.get("detail") or "Try passbook signin again."))
    return False


def _signin_by_asking(args: argparse.Namespace, *, workspace: str, has_profiles: bool) -> int:
    """`passbook signin --ask WHY`: the person approves in PassBook's window.

    For an agent, which must never be handed the password: it opens
    passbook://signin naming who asks and why, and waits for the vault to
    open (passbook_signin_ask.py).
    """
    import passbook_signin_ask

    if (args.passkey or args.device or getattr(args, "recovery", False)
            or getattr(args, "password_stdin", False) or args.profile or args.duration):
        return _fail("--ask leaves the factor and the session length to the person in PassBook's window.",
                     "Drop the other options, or sign in yourself without --ask.")
    if not has_profiles:
        return _fail("This workspace has no password yet, so there is nothing to approve.",
                     "Set one up first, in PassBook or with:  passbook signin")
    answer = passbook_signin_ask.ask(
        workspace=workspace, reason=args.ask, by=args.by, wait=args.wait,
        on_asked=lambda _link: print(
            "Asked in PassBook's window. Waiting for the owner to approve it there…",
            file=sys.stderr, flush=True),
    )
    if not answer.get("ok"):
        return _fail(answer.get("error", "Not signed in."))
    print("Already signed in." if answer.get("already") else "Signed in: the owner approved it in PassBook.")
    return 0


def cmd_signin(args: argparse.Namespace) -> int:
    import passbook_broker

    module = _vault_or_fail()
    if module is None:
        return _fail("The vault is not installed on this machine.", "Run:  passbook install")
    if getattr(args, "device_key_stdin", False):
        # The same sign-in as --device, with the key handed over instead of looked for in the keystore.
        args.device = True
    try:
        workspace = args.workspace or passbook.workspace() or passbook.ROOT_WORKSPACE_ID
        root = module.workspace_root(workspace)
        store = passbook.workspace_env_path(workspace)
        profiles = module.profiles(root=root)
        profile = args.profile or module.active_profile_id(root=root)
        if args.duration and args.duration.strip().lower() not in passbook_broker.FOREVER_WORDS:
            import passbook_access

            passbook_access.parse_duration(args.duration)
    except (TypeError, AttributeError):
        return _fail("This workspace's vault file is malformed. Nothing was changed.",
                     "Restore the original vault file before signing in.")
    except (ValueError, OSError) as error:
        return _fail(str(error))
    if profile and not any(p["id"] == profile for p in profiles):
        return _fail(f"No such profile: {profile}", "See available profiles:  passbook profile")
    if getattr(args, "ask", None) is not None:
        return _signin_by_asking(args, workspace=workspace, has_profiles=bool(profiles))
    if not _signin_broker_ready(workspace):
        return 1

    created = None
    if not profiles:
        created = _signin_bootstrap(module, args, root=root, store=store, workspace=workspace)
        if created is None:
            return 1
        profile = created[0]
    elif not profile:
        return _fail("No active profile is selected.", "Choose one with:  passbook profile use <name>")

    explicit_factor = (args.passkey or args.device or getattr(args, "recovery", False)
                       or getattr(args, "password_stdin", False))
    if not created and not explicit_factor and not args.duration:
        live = passbook_broker.vault_status(workspace=workspace)
        if live.get("unlocked") and live.get("workspace") == workspace and live.get("profile") == profile:
            print("Already signed in.")
            return 0

    factor: dict[str, Any]
    if created:
        factor = {"password": created[1]}
    elif args.passkey:
        supplied = sys.stdin.readline().strip()
        if not supplied:
            return _fail("No PRF secret arrived on stdin.")
        factor = {"credential_id": args.passkey,
                  "prf_secret": base64.urlsafe_b64decode(supplied + "=" * (-len(supplied) % 4))}
    elif getattr(args, "device_key_stdin", False):
        handed = _app_key_from_stdin()
        if handed is None:
            return _fail("No device key arrived on stdin.")
        factor = {"device": True, "device_factor": handed[0],
                  "device_key": base64.urlsafe_b64encode(handed[1]).decode("ascii").rstrip("=")}
    elif args.device:
        factor = {"device": True}
    elif getattr(args, "recovery", False):
        try:
            code = _ask_password("Recovery code: ",
                                 from_stdin=getattr(args, "password_stdin", False))
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
        except ValueError as error:
            return _fail(str(error))
        factor = {"recovery": code}
    else:
        try:
            password = _ask_password(from_stdin=getattr(args, "password_stdin", False))
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
        except ValueError as error:
            return _fail(str(error))
        factor = {"password": password}

    # The service can exit while the owner is at the prompt. Check just before
    # sending the factor, and never replay it if the reply is lost.
    if not passbook_broker.running():
        started = passbook_broker.start()
        if not started.get("ok"):
            return _fail("PassBook could not start its background service.",
                         str(started.get("detail") or "Try passbook signin again."))
    answer = passbook_broker.signin(profile=profile, workspace=workspace, duration=args.duration, **factor)
    if not answer.get("ok"):
        error = answer.get("error", "Sign-in failed.")
        # The broker is long-running, so it can be older than the command
        # talking to it: `always` means "no expiry" to this CLI and is not a
        # duration to a broker that started before that existed. It reads as a
        # typo, and the fix is nothing to do with what you typed.
        if "is not a duration" in error and str(args.duration).strip().lower() \
                in getattr(passbook_broker, "FOREVER_WORDS", frozenset()):
            return _fail(error,
                         "That broker started before this option existed. "
                         "Restart it:  passbook broker restart")
        return _fail(error)
    print(answer.get("detail", "Signed in."))
    _say_rules_at_signin(answer)
    if answer.get("factor") == "password" and not created and _new_password_problem(factor["password"]):
        # Only the moment of signing in knows what the password is like. Said every time, in one line,
        # because a vault made under the old floor of eight characters has nothing else to tell its owner.
        print("\nThis vault's password would not be accepted as a new one today. "
              "Change it when you can:  passbook password", file=sys.stderr)
    return 0


def cmd_password(args: argparse.Namespace) -> int:
    """Change the password of this machine's vault, by typing the one it has."""
    module = _vault_or_fail()
    if module is None:
        return _fail("The vault is not installed on this machine.", "Run:  passbook install")
    where = getattr(args, "workspace", "") or ""
    root = module.workspace_root(where) if where else None
    profile = module.active_profile_id(root=root)
    if not profile:
        return _fail("There is no vault here yet, so there is no password to change.", "Run:  passbook signin")
    from_stdin = getattr(args, "password_stdin", False)
    try:
        current = _ask_password("Current vault password: ", from_stdin=from_stdin)
        if not from_stdin:
            # Checked before the new one is asked for: a mistyped current password is not something to
            # find out about after choosing and typing a new one twice.
            module.unlock_with_password(profile, current, root=root)
        fresh = _ask_password(NEW_PASSWORD_PROMPT, confirm=True, from_stdin=from_stdin, new=True)
        module.replace_password(profile, current, fresh, root=root)
    except (EOFError, KeyboardInterrupt):
        print()
        return _fail("Cancelled; the password is unchanged.")
    except (ValueError, module.VaultError) as error:
        return _fail(str(error), "The password is unchanged.")
    print("The vault password is changed. You are still signed in, and every other way in "
          "(a passkey, this device, the recovery code) is as it was.")
    print("It is this machine's password. Another machine keeps its own until you change it there.")
    return 0


def cmd_signout(args: argparse.Namespace) -> int:
    import passbook_broker

    answer = passbook_broker.signout(workspace=getattr(args, "workspace", ""),
                                     everything=getattr(args, "all", False))
    if not answer.get("ok"):
        return _fail(answer.get("error", "Could not lock the vault."))
    where = answer.get("workspace") or ""
    if not answer.get("was_unlocked"):
        print("Already locked.")
    elif where:
        print(f"Locked {where}.")
    else:
        print("Locked every workspace.")
    return 0


def _link():
    try:
        import passbook_link
    except ImportError:
        return None
    return passbook_link


def _link_or_fail():
    module = _link()
    if module is None:
        print("Machine linking is not installed on this machine.", file=sys.stderr)
        print("Run:  passbook install", file=sys.stderr)
        return None
    if not module.available():
        # Do NOT send anyone to `pip install` here: on Homebrew, Debian and
        # Ubuntu that is refused outright (PEP 668), so the advice would fail
        # for most people and blame their OS while doing it. `passbook install`
        # provisions a private runtime instead, which always works.
        print("Machine linking needs a runtime that setup has not provided yet.", file=sys.stderr)
        print("Run:  passbook install", file=sys.stderr)
        return None
    return module


def _read_blob(source: str) -> str:
    """A token or envelope, given as a path, as `-` for stdin, or inline."""
    text = source.strip()
    if text == "-":
        return sys.stdin.read().strip()
    # An inline envelope is longer than a filename may be, and asking the
    # filesystem about it raises ENAMETOOLONG rather than answering "no".
    if text.startswith(("passbook-pair:", "passbook-env:")):
        return text
    try:
        candidate = Path(text).expanduser()
        if candidate.is_file():
            return candidate.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    return text


def cmd_link(args: argparse.Namespace) -> int:
    """This machine's link identity, and what it has lent or borrowed."""
    module = _link_or_fail()
    if module is None:
        return 1
    me = module.describe_identity()
    if args.json:
        # The human layout prints "fingerprint" on more than one line, which
        # makes it a trap to grep. Anything scripting this wants the object.
        print(json.dumps({**me, **module.grants()}, indent=2))
        return 0
    print(f"this machine: {me['did']}")
    print(f"fingerprint:  {me['fingerprint']}")
    state = module.grants()
    for role, label in (("lent", "lent to"), ("borrowed", "borrowed from")):
        for entry in state[role]:
            status = "active" if entry["active"] else ("revoked" if entry["revoked"] else "expired")
            print(f"\n{label} {entry['did']}  [{status}]")
            if entry["fingerprint"]:
                print(f"  fingerprint: {entry['fingerprint']}")
            print(f"  keys:        {', '.join(entry['keys']) or '—'}")
            print(f"  expires:     {entry['expires']}")
    if not state["lent"] and not state["borrowed"]:
        print("\nno links yet")
    return 0


def cmd_link_request(args: argparse.Namespace) -> int:
    """Run on the machine that WANTS keys. Hand the token to the one that has them."""
    module = _link_or_fail()
    if module is None:
        return 1
    pairing = module.pairing_token(ttl_seconds=args.ttl)
    print("Give this token to the machine that holds the keys:\n")
    print(pairing["token"])
    print(f"\nfingerprint: {pairing['fingerprint']}")
    print(f"expires:     {pairing['expires']}")
    print("\nThe other machine will show a fingerprint before it sends anything.")
    print("If it does not match the one above, stop — the token was swapped.")
    return 0


def cmd_link_approve(args: argparse.Namespace) -> int:
    """Run on the machine that HAS the keys. Approves a device for named keys."""
    module = _link_or_fail()
    if module is None:
        return 1
    try:
        peer = module.read_pairing_token(_read_blob(args.token))
    except module.LinkError as error:
        return _fail(str(error))

    confirm = args.confirm
    if not confirm:
        # The fingerprint is the second factor; a non-interactive run cannot
        # perform it, so it must be supplied rather than skipped.
        if not sys.stdin.isatty():
            return _fail(
                "This approval needs the fingerprint confirmed.",
                f"Re-run with --confirm {peer['fingerprint']} only if the joining machine shows that.",
            )
        print(f"That machine says its fingerprint is:\n\n    {peer['fingerprint']}\n")
        print("Check it against the other machine's screen, then type it back.")
        try:
            confirm = input("fingerprint: ").strip()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return _fail("Cancelled; nothing was granted.")

    keys = [key for item in args.keys for key in item.split(",") if key.strip()]
    try:
        result = module.grant(
            _read_blob(args.token), keys,
            confirm_fingerprint=confirm, workspace=args.workspace, days=args.days,
        )
    except module.LinkError as error:
        return _fail(str(error))

    print(f"\ngranted to {result['did']}")
    print(f"keys:    {', '.join(result['keys'])}")
    print(f"expires: {result['expires']}")
    print(f"\nTHIS machine's fingerprint is {result['issuer_fingerprint']}.")
    print("The other machine will ask for it before it accepts.")
    if args.out:
        target = Path(args.out).expanduser()
        target.write_text(result["envelope"] + "\n", encoding="utf-8")
        os.chmod(target, 0o600)
        print(f"\nenvelope written to {target}")
    else:
        print("\nSend this envelope to that machine:\n")
        print(result["envelope"])
    print("\nIt is sealed to that device — no one else can open it, on any transport.")
    return 0


def cmd_link_accept(args: argparse.Namespace) -> int:
    """Run on the machine that asked. Opens an envelope and stores the keys."""
    module = _link_or_fail()
    if module is None:
        return 1
    blob = _read_blob(args.envelope)
    confirm = args.confirm
    if not confirm:
        try:
            issuer = module.envelope_issuer(blob)
        except module.LinkError as error:
            return _fail(str(error))
        if not module.known_issuer(issuer["did"]):
            if not sys.stdin.isatty():
                return _fail(
                    "This envelope is from a machine this one has not accepted from before.",
                    f"Its fingerprint is {issuer['fingerprint']} — re-run with --confirm "
                    "and that value only if the sending machine shows it.",
                )
            print(f"That envelope says it is from:\n\n    {issuer['fingerprint']}\n")
            print(f"It offers: {', '.join(issuer['keys'])}")
            print("\nCheck the fingerprint against the sending machine, then type it back.")
            try:
                confirm = input("fingerprint: ").strip()
            except (EOFError, KeyboardInterrupt):
                print(file=sys.stderr)
                return _fail("Cancelled; nothing was stored.")
    class IncompleteWrite(Exception):
        pass

    def write_values(values):
        result = _write_values(values, overwrite=args.replace, exact=True,
                               app=caller("passbook-link", args))
        if result is None:
            # The writer already distinguishes refusal from a saved value
            # whose sync metadata failed. Preserve that diagnostic and leave
            # the envelope unconsumed in either case.
            raise IncompleteWrite
        return result

    try:
        result = module.accept(blob, confirm_fingerprint=confirm, overwrite=args.replace,
                               write_values=write_values)
    except IncompleteWrite:
        return 1
    except module.LinkError as error:
        return _fail(str(error))
    except passbook.ContainerisedHomeError as error:
        return _fail(str(error))
    print(f"accepted from {result['from']}")
    for name, label in (("added", "added"), ("updated", "replaced"), ("kept", "already set, unchanged")):
        if result[name]:
            print(f"{label}: {', '.join(result[name])}")
    print(f"grant expires: {result['expires']}")
    return 0


def _web_exchange(action: str, body: dict) -> dict:
    from passbook_managed_cli import exchange
    return exchange({"op": "managed", "action": action, "body": body})


def cmd_link_web(args: argparse.Namespace) -> int:
    """Approve HivemindOS on the web: link a browser to one of this machine's workspaces."""
    import passbook_web_link as web_link
    from passbook_managed_store import ManagedError
    try:
        request_id, relay = web_link.parse_link(args.link) if args.link.startswith("passbook://") else (args.link, web_link.relay_origin(args.relay))
    except ManagedError as error:
        return _fail(str(error))
    seen = _web_exchange("web-link-inspect", {"requestId": request_id, "relay": relay})
    if not seen.get("ok"):
        return _fail(seen.get("error") or "This link request could not be read.")
    request = seen["request"]
    print(f"{request['label']} ({request['site']}) wants to link to a workspace on this machine.")
    print(f"It will receive every key in the workspace you choose, and stay current while it is open here.\n")
    print(f"The browser shows this code:\n\n    {request['code']}\n")
    # Linking is confirmed with the workspace's password, so one without a password is not offered.
    workspaces = [row["id"] for row in seen.get("workspaces", []) if row.get("hasProfile", True)]
    if not workspaces:
        return _fail("No workspace here has a password yet, so none can be linked.",
                     "Set a password on a workspace in PassBook, then start the link again.")
    workspace = args.workspace or (workspaces[0] if len(workspaces) == 1 else "")
    confirm = args.confirm
    interactive = sys.stdin.isatty()
    if not workspace:
        if not interactive:
            return _fail("Choose a workspace.", f"Re-run with --workspace (one of: {', '.join(workspaces)}).")
        workspace = input(f"workspace ({', '.join(workspaces)}): ").strip()
    if not confirm:
        if not interactive:
            return _fail("This link needs the code confirmed.", f"Re-run with --confirm {request['code']} only if the browser shows that.")
        confirm = input("type the code back if it matches the browser: ").strip()
    password = sys.stdin.readline().rstrip("\n") if args.password_stdin else (hidden_input("PassBook password for this workspace: ") if interactive else "")
    answer = _web_exchange("web-link-decide", {"requestId": request_id, "relay": relay, "decision": "allow",
                                                "workspace": workspace, "code": confirm, "password": password})
    if not answer.get("ok"):
        return _fail(answer.get("error") or "The browser was not linked.")
    print(f"\nlinked {answer['linked']['label']} to {workspace} ({answer['linked']['keys']} keys)")
    print(f"this machine's fingerprint: {answer['issuerFingerprint']}")
    return 0


def cmd_link_web_sync(args: argparse.Namespace) -> int:
    answer = _web_exchange("web-link-sync", {})
    if not answer.get("ok"):
        return _fail(answer.get("error") or "Linked browsers could not be updated.")
    print(json.dumps(answer, indent=2) if args.json else
          f"updated: {', '.join(answer['synced']) or 'none'}; skipped (workspace locked or empty): {', '.join(answer['skipped']) or 'none'}")
    return 0


def cmd_link_web_list(args: argparse.Namespace) -> int:
    answer = _web_exchange("web-link-list", {})
    if not answer.get("ok"):
        return _fail(answer.get("error") or "Linked browsers could not be listed.")
    if args.json:
        print(json.dumps(answer["linked"], indent=2))
        return 0
    for row in answer["linked"]:
        state = "unlinked" if row["revokedAt"] else "linked"
        print(f"{row['label']} ({row['site']})  [{state}]  workspace {row['workspace']}, {row['keys']} keys, updated {row['syncedAt']}\n  {row['did']}")
    if not answer["linked"]:
        print("no browsers linked")
    return 0


def cmd_link_web_unlink(args: argparse.Namespace) -> int:
    answer = _web_exchange("web-link-revoke", {"did": args.did})
    if not answer.get("ok"):
        return _fail(answer.get("error") or "That browser could not be unlinked.")
    print(answer["detail"])
    return 0


def cmd_link_revoke(args: argparse.Namespace) -> int:
    module = _link_or_fail()
    if module is None:
        return 1
    # A machine that joined with `passbook join` is told through its mailbox,
    # so it drops the keys itself; any other grant is revoked here only.
    import passbook_join
    result = passbook_join.unlink(args.did)
    print(result["detail"])
    if result["rotate"]:
        print("\nRotate these at the provider — revoking cannot unsend them:")
        for key in result["rotate"]:
            print(f"  {key}")
    return 0 if result["ok"] else 1


def _join_writer(app: str):
    """The CLI's own writer for keys arriving from another machine: seals into a sealed store."""
    def write(values, overwrite):
        result = _write_values(values, overwrite=overwrite, exact=True, app=app)
        if result is None:
            import passbook_join
            raise passbook_join.JoinError("The keys could not be saved here. Open the vault with `passbook signin` and try again.")
        return result
    return write


def _selection_from(args: argparse.Namespace) -> dict:
    split = lambda items: [part for item in (items or []) for part in str(item).split(",") if part.strip()]
    return {"all": bool(args.all), "keys": split(args.keys), "groups": split(args.group),
            "projects": split(args.project), "umbrellas": split(args.umbrella)}


def cmd_link_invite(args: argparse.Namespace) -> int:
    """Run on the machine that HAS the keys: make an invite for `passbook join`."""
    if _link_or_fail() is None:
        return 1
    import passbook_join
    try:
        made = passbook_join.create_invite(
            _selection_from(args), caveats={"hosts": args.host, "commands": args.command, "apps": args.app},
            days=args.days, live=not args.fixed, workspace=args.workspace)
    except passbook_join.JoinError as error:
        return _fail(str(error))
    if args.json:
        print(json.dumps(made, indent=2))
        return 0 if args.no_wait else _wait_for_join(made["id"], quiet=True)
    print(f"It will get {made['describe']}: {len(made['keys'])} key{'s' if len(made['keys']) != 1 else ''} now"
          + (", and whatever joins that later." if not args.fixed else "."))
    if made["staying"]:
        print(f"Staying here (reach is not lendable): {', '.join(made['staying'])}")
    print("\nOn the machine you are adding, run:\n")
    print(f"    {made['command']}\n")
    print("Anyone with that line can join for the next 15 minutes, once. Paste it only where you mean to.")
    if args.no_wait:
        print("\nThen run `passbook link complete` here, or keep PassBook open, to send its keys.")
        return 0
    print("\nWaiting for it to join… (Ctrl-C to stop; the invite stays open)")
    return _wait_for_join(made["id"])


# ── `passbook agent`: give any agent your keys to use, never to see (passbook_agents.py) ──


def cmd_agent(args: argparse.Namespace) -> int:
    """One entry for both sides of an agent pairing. PassBook's side: invite, app, connect-info, connect, invite-status,
    approve, decline, cancel, list, end. The agent's side: pair, wait, use, status, keys, unpair, mcp."""
    import passbook_agents as pa
    import passbook_agent_client as client
    import passbook_broker as broker
    import passbook_link as link
    action = getattr(args, "agent_command", None) or "list"
    if action == "mcp":
        return client.serve_mcp()
    try:
        if action == "invite":
            wanted = "all" if args.keys.strip().lower() == "all" else [k for k in args.keys.split(",") if k.strip()]
            answer = pa.invite(keys=wanted, relay=args.relay or "")
        elif action == "app":
            answer = pa.app_page(args.app)
            if args.open and not _open_page(answer["url"]):
                raise pa.AgentError("Your browser could not be opened. Open this address yourself: " + answer["url"], "no-browser")
        elif action == "connect-info":
            answer = pa.connect_info(args.request_id, relay=args.relay or "")
        elif action == "connect":
            wanted = "all" if args.keys.strip().lower() == "all" else [k for k in args.keys.split(",") if k.strip()]
            answer = pa.connect(args.request_id, keys=wanted, relay=args.relay or "")
        elif action == "invite-status":
            answer = pa.invite_status(args.invite_id)
        elif action == "approve":
            password = sys.stdin.readline().rstrip("\n") if args.password_stdin else ""
            answer = broker._ask({"op": "agent_approve", "inviteId": args.invite_id, "number": args.number,
                                  "password": password}, root=passbook.root(), timeout=60) or {
                "ok": False, "code": "broker-unavailable",
                "error": "PassBook's background service is not running. Open PassBook and try again."}
        elif action in ("share", "share-status", "share-cancel"):
            password = sys.stdin.readline().rstrip("\n") if getattr(args, "password_stdin", False) else ""
            said = ({"op": "agent_share", "key": args.key, "for": args.duration, "password": password,
                     "workspace": passbook.workspace() or ""} if action == "share" else
                    {"op": "agent_" + action.replace("-", "_"), "inviteId": args.invite_id})
            answer = broker._ask(said, root=passbook.root(), timeout=60) or {
                "ok": False, "code": "broker-unavailable",
                "error": "PassBook's background service is not running. Open PassBook and try again."}
            if action == "share" and str(answer.get("error") or "").startswith("unknown op"):
                answer = {"ok": False, "code": "old-service",
                          "error": "PassBook's background service is older than this and cannot share a key yet. "
                                   "Restart PassBook and try again."}
        elif action == "check":
            answer = pa.check(args.invite_id, args.number)
        elif action in ("decline", "cancel"):
            answer = pa.decline(args.invite_id)
        elif action == "list":
            answer = {"ok": True, "agents": pa.agents()}
        elif action == "end":
            answer = pa.end(args.did)
        elif action == "pair":
            answer = client.pair(args.code, name=args.name or "")
        elif action == "wait":
            answer = client.wait(args.seconds)
        elif action == "use":
            raw = sys.stdin.read(200_001)
            request = json.loads(raw) if raw.strip() and len(raw) <= 200_000 else None
            if not isinstance(request, dict):
                return _fail('Give the request as JSON on stdin: {"method":"GET","url":"https://…",'
                             '"headers":{"Authorization":"Bearer {{KEY_NAME}}"},"reason":"…"}')
            answer = client.use(request, wait_seconds=args.wait_seconds)
        elif action == "status":
            answer = client.status(args.request_id, wait_seconds=args.wait_seconds)
        elif action == "keys":
            answer = client.keys(args.search)
        elif action == "unpair":
            answer = client.unpair()
        else:
            return _fail(f"unknown agent command: {action}")
    except pa.AgentError as error:
        answer = {"ok": False, "code": error.code, "error": str(error)}
    except link.LinkError as error:
        answer = {"ok": False, "error": str(error)}
    if action in ("use", "status", "keys") and isinstance(answer.get("pairing"), dict):
        answer = {"note": client.lead_of(answer), **answer}
    if getattr(args, "json", False) or action in ("use", "status", "keys", "invite-status", "approve", "check",
                                                        "share-status", "share-cancel"):
        print(json.dumps(answer, indent=2, ensure_ascii=False))
    elif not answer.get("ok") and answer.get("state") not in ("pending", *client.IN_PROGRESS):
        print(answer.get("error") or "That did not work.", file=sys.stderr)
    elif action in ("invite", "share"):
        print(answer["message"])
    elif action == "pair" and answer.get("state") != "waiting-for-owner":
        print(answer.get("say") or f"Connected to {answer.get('ownerLabel')}.")
        if answer.get("state") == "connecting":
            print("Run `passbook agent wait` in a few seconds.")
    elif action == "pair":
        print(f"Paired with {answer['ownerLabel']}, waiting for its owner.\n\nTell the user: {answer['say']}\n\n"
              "Then run `passbook agent wait` to see when they allow it.")
    elif action == "wait":
        since = f", paired {answer['pairedAt']}" if answer.get("pairedAt") else ""
        print({"connected": f"Connected to {answer.get('ownerLabel')}{since}. Use keys with `passbook agent use`.",
               }.get(answer.get("state"), answer.get("say") or answer.get("error") or answer.get("state")))
    elif action == "list":
        for row in answer["agents"]:
            print(f"{row['name']}  {row['did']}  paired {row['pairedAt']}  last used {row['lastUsed'] or 'never'}")
        if not answer["agents"]:
            print("No agents paired. Open PassBook and choose Give an agent access.")
    else:
        print(json.dumps(answer, indent=2, ensure_ascii=False))
    return 0 if answer.get("ok") or answer.get("state") in ("pending", *client.IN_PROGRESS) else 1


def _wait_for_join(invite_id: str, *, quiet: bool = False) -> int:
    import passbook_join
    deadline = time.monotonic() + 15 * 60
    try:
        while time.monotonic() < deadline:
            rows = passbook_join.complete_invites(invite_id=invite_id)
            row = next((item for item in rows if item["id"] == invite_id), {"status": "expired"})
            if row["status"] == "joined":
                if quiet:
                    print(json.dumps(row, indent=2))
                else:
                    print(f"\n{row['label']} joined. It has {len(row['keys'])} key(s) and stays current while this machine's vault is open.")
                    print(f"its code: {row['fingerprint']}")
                return 0
            if row["status"] in ("expired", "failed"):
                return _fail(row.get("detail") or "The invite ran out before a machine joined.")
            time.sleep(passbook_join.POLL_SECONDS)
    except KeyboardInterrupt:
        print("\nStopped waiting. Run `passbook link complete` once it has joined.", file=sys.stderr)
        return 1
    return _fail("The invite ran out before a machine joined.")


def cmd_link_invites(args: argparse.Namespace) -> int:
    import passbook_join
    rows = passbook_join.invites()
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for row in rows:
        print(f"{row['id']}  until {row['expires']}  {passbook_join.describe_selection(row['selection'])}")
    if not rows:
        print("no open invites")
    return 0


def cmd_link_complete(args: argparse.Namespace) -> int:
    if _link_or_fail() is None:
        return 1
    import passbook_join
    rows = passbook_join.complete_invites()
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for row in rows:
        detail = f"{row['label']}, {len(row['keys'])} keys" if row["status"] == "joined" else row.get("detail", "")
        print(f"{row['id']}  {row['status']}  {detail}".rstrip())
    if not rows:
        print("no open invites")
    return 0


def cmd_link_refresh(args: argparse.Namespace) -> int:
    if _link_or_fail() is None:
        return 1
    import passbook_join
    done = passbook_join.refresh(force=args.force)
    done["invites"] = passbook_join.complete_invites()
    if args.json:
        print(json.dumps(done, indent=2))
        return 0
    print(f"sent: {', '.join(done['sent']) or 'none'}; already current: {', '.join(done['current']) or 'none'}; "
          f"skipped (vault shut): {', '.join(done['skipped']) or 'none'}"
          + (f"; unlinked there: {', '.join(done['unlinked'])}" if done["unlinked"] else ""))
    return 0


def cmd_link_pull(args: argparse.Namespace) -> int:
    if _link_or_fail() is None:
        return 1
    import passbook_join
    if args.schedule or args.unschedule:
        result = passbook_join.schedule(install=bool(args.schedule))
        print(result.get("detail") or (f"Checking for new keys every ten minutes ({result.get('where')})."
                                       if result.get("installed") else "No longer checking on a schedule."))
        return 0 if result["ok"] else 1
    try:
        result = passbook_join.pull(write=_join_writer(caller("passbook-link", args)))
    except passbook_join.JoinError as error:
        return 0 if args.quiet else _fail(str(error))
    try:
        # If somebody shares keys with this machine, tell them how those were used (passbook_team.py).
        # Nothing to report is the usual case and costs one read of this machine's own grants.
        import passbook_team
        passbook_team.report()
    except Exception:  # noqa: BLE001 - a report is never worth failing a pull for
        pass
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    if args.quiet:
        return 0
    for row in result["links"]:
        extra = ""
        if row["status"] == "updated":
            extra = f"{len(row['keys'])} keys" + (f", removed {', '.join(row['removed'])}" if row.get("removed") else "")
        elif row.get("removed"):
            extra = f"removed {', '.join(row['removed'])}"
        elif row.get("detail"):
            extra = row["detail"]
        print(f"{row['from']}  {row['status']}  {extra}".rstrip())
    if not result["links"]:
        print("This machine has not joined another PassBook. Run `passbook join <invite>`.")
    return 0


def cmd_link_cancel(args: argparse.Namespace) -> int:
    import passbook_join
    if not passbook_join.cancel_invite(args.id):
        return _fail("No open invite has that id.")
    print("Closed. Nobody can join with it now.")
    return 0


def cmd_link_choices(args: argparse.Namespace) -> int:
    import passbook_join
    print(json.dumps(passbook_join.choices(), indent=2))
    return 0


def cmd_join(args: argparse.Namespace) -> int:
    """Run on the machine you are adding: join an invite made in PassBook on another machine."""
    if _link_or_fail() is None:
        return 1
    import passbook_join
    print("Joining… keep PassBook open on the other machine.", file=sys.stderr)
    try:
        result = passbook_join.join(args.invite, label=args.label, wait_seconds=args.wait,
                                    write=_join_writer(caller("passbook-link", args)))
    except passbook_join.link.LinkError as error:
        return _fail(str(error))
    except passbook.ContainerisedHomeError as error:
        return _fail(str(error))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Joined. {len(result['keys'])} key(s) from the machine whose code is {result['from']}:")
        for name in result["keys"]:
            print(f"  {name}")
        if result["kept"]:
            print(f"Already set here, left as they were: {', '.join(result['kept'])}")
    if not args.no_schedule:
        planned = passbook_join.schedule(install=True)
        if not args.json:
            print("\n" + (planned.get("detail") or
                          "This machine checks for changes every ten minutes. Stop with `passbook link pull --unschedule`."))
    return 0


def _broker():
    try:
        import passbook_broker
    except ImportError:
        return None
    return passbook_broker


LIMITS = """
  What this does and does not do:
    It records every read that goes through it, and holds each app to the keys
    its policy names. It does NOT stop a determined attacker. Three reasons, all
    of them by design:
      - anything running as you can connect and claim to be any app; nothing in
        a request proves otherwise
      - the store file is still there to be read directly
      - stopping the broker restores full access, and apps keep working
    That last one is deliberate: a broker that could take the machine down by
    stopping would not survive a real week. Read "denied" in the record as "an
    app asked for something it is not set up to need", not as "an intruder was
    turned away"."""


def _access():
    try:
        import passbook_access
    except ImportError:
        return None
    return passbook_access


def _workspace_factors(name: str) -> dict:
    """Which ways into one workspace exist. Never a secret, only their kinds."""
    blank = {"has_vault": False, "has_password": False, "has_passkey": False,
             "has_device": False, "device_holder": "", "profiles": 0}
    try:
        import passbook_vault
    except ImportError:
        return blank
    try:
        path = passbook_vault.workspace_vault_path(name)
        if not path.is_file():
            return blank
        held = passbook_vault.profiles(root=path.parent)
    except Exception:  # noqa: BLE001 — a picker must render on a broken vault
        return blank
    kinds = {str(f.get("kind")) for profile in held for f in profile.get("factors") or []}
    # Where a device factor's key is kept: by the PassBook app, or in the keystore where any program running as
    # the owner can fetch it. "app" only when none is left in the keystore.
    holders = {str(f.get("holder") or "keystore") for profile in held for f in profile.get("factors") or []
               if f.get("kind") == "device"}
    return {"has_vault": bool(held), "profiles": len(held),
            "has_password": "password" in kinds, "has_passkey": "passkey" in kinds,
            "has_device": "device" in kinds,
            "device_holder": "keystore" if "keystore" in holders else "app" if holders else ""}


def machine_state(*, verify: bool = False) -> dict:
    """Everything a management surface needs, in one call, with no values.

    A native app or a web panel should not have to know which optional modules
    are installed on a given machine, nor make six round trips to find out. Each
    section reports its own availability, so a surface renders what is there and
    says plainly what is not — rather than showing an empty panel that looks like
    a bug.

    Verifying the hash chain is not part of it. This runs every five seconds
    behind an open window, and re-hashing a six-megabyte ledger at that rate is
    not what makes the ledger trustworthy — it is just the most expensive thing
    left in the call. `verify=True` (`passbook state --verify`) does it, and the
    Record page asks for it when somebody is actually looking at the chain.
    """
    state: dict = {"store": passbook.status(), "spec_version": passbook.SPEC_VERSION}
    # When each key was last written here (the stamp sync already keeps), so the window can show what is
    # new and order by it. Times, by name; never a value.
    try:
        import passbook_sync

        state["store"]["updated"] = {name: when for name, when in passbook_sync.read_meta(passbook.env_path()).items()
                                     if when}
    except Exception:  # noqa: BLE001 — a missing stamp file is no stamps
        state["store"]["updated"] = {}
    # Rotations waiting to be confirmed or rolled back: a key whose previous value is still being kept.
    try:
        import passbook_services

        state["rotations"] = [{"key": str(name), "startedAt": (entry or {}).get("startedAt"),
                               "restored": bool((entry or {}).get("restored"))}
                              for name, entry in sorted(passbook_services.read_rotations().items())
                              if isinstance(entry, dict)]
    except Exception:  # noqa: BLE001
        state["rotations"] = []
    # The window offers to write an export somewhere, and has no other way to
    # propose a path a person would recognise.
    state["home"] = str(Path.home())

    # Ask the v2 vault, not the v1 module.
    #
    # `passbook_seal` predates `hive-sealed:v2:` and does not recognise it, so on
    # a v2-sealed store it reported every encrypted value as plaintext — this
    # machine had 261 sealed keys and this field said 0 sealed, 280 readable.
    # The window prefers `vault` where it has it and falls back to this, so the
    # fallback was the one that lied, on the screen whose whole job is saying
    # whether anything is encrypted.
    try:
        import passbook_vault

        target = passbook.target_path()
        state["sealing"] = passbook_vault.status(root=target.parent, path=target)
    except ImportError:
        try:
            import passbook_seal

            state["sealing"] = passbook_seal.status()
        except ImportError:
            state["sealing"] = {"supported": False,
                                "detail": "Encryption at rest is not installed."}

    try:
        import passbook_access

        policy = passbook_access.read_policy()
        state["access"] = {
            "available": True,
            "default_mode": policy["default"].get("mode", passbook_access.DEFAULT_MODE),
            "modes": list(passbook_access.GRANT_MODES),
            "presets": list(passbook_access.DURATION_PRESETS),
            "apps": policy["apps"],
            # The broker's own list where one answers: while it is signed in it counts only the approvals it
            # wrote itself, and a row somebody appended to the file must not be drawn as one.
            "sessions": _approvals_in_force(passbook_access),
            # Is a change to the rules waiting for the owner, and what would it change (passbook_rules.py).
            "rules": {key: value for key, value in _rules("status").items() if key != "ok"},
            # What an agent gets when nothing more specific says ("" is the default mode),
            # and what an answer given in an agent's own chat may grant.
            "agents_mode": passbook_access.agents_mode(policy),
            "chat": passbook_access.chat_answers(policy),
            "grant_choices": [dict(choice) for choice in passbook_access.GRANT_CHOICES],
            # Past this many keys a request is drawn in red and needs a tick and Touch ID (or the password).
            "wide_request": passbook_access.WIDE_REQUEST,
        }
        try:
            import passbook_broker
            import passbook_grant

            # Which keys are never printed, and whether this machine returns
            # values to callers it did not start. The window needs both to say
            # why an eye icon is missing — "no reason given" is what makes
            # somebody go looking for the store file instead.
            state["access"]["reads"] = passbook_broker.reads_mode(policy)
            # How long a request stays answerable after its agent stops waiting (passbook_broker.LATE_SECONDS).
            state["access"]["late_seconds"] = passbook_broker.LATE_SECONDS
            state["access"]["guarded"] = {
                name: {"commands": passbook_grant.commands_for(name, policy),
                       "destinations": passbook_grant.destinations_for(name, policy)}
                for name in passbook_grant.guarded(policy)
            }
            # Which apps may only run the code they were pinned to. Reported,
            # not editable here: a pin is taken from a command line, which is
            # not a thing a settings panel can offer honestly.
            state["access"]["pinned"] = {
                name: passbook_access.pin_for(name, policy)
                for name in passbook_access.pinned_apps(policy)
            }
        except ImportError:
            state["access"]["reads"] = "open"
            state["access"]["guarded"] = {}
            state["access"]["pinned"] = {}
    except ImportError:
        state["access"] = {"available": False, "detail": "Access modes are not installed."}

    try:
        import passbook_access
        import passbook_catalog

        policy = passbook_access.read_policy()
        names = passbook.key_names()
        # Only the restricted keys travel. Every key's audience would be 279
        # identical "all" entries, which is a payload the surface has to filter
        # before it can render anything.
        restricted = {}
        for name in names:
            rule = passbook_access.audience_for(name, policy)
            if rule["mode"] != "all":
                restricted[name] = rule
        here = passbook.workspace()
        scopes = {}
        for name in names:
            rule = passbook_access.scope_for(name, policy)
            scopes[name] = {
                **rule,
                "may_change": passbook_access.may_change_scope(here, name, policy)["allowed"],
            }
        state["catalog"] = {
            "available": True,
            "workspace": here,
            "workspaces": passbook.workspaces(),
            # The window offers to switch workspaces, so it needs the names a
            # person recognises and whether switching would do anything at all.
            "workspace_rows": [
                {"id": name, "label": passbook.workspace_label(name),
                 "active": name == here, "inherits": passbook.workspace_inherits(name),
                 # What the picker needs to know before it asks for anything:
                 # whether this workspace has a key of its own at all, and which
                 # ways in it offers. A tile that offered a passkey button for a
                 # workspace with no passkey could only ever refuse.
                 **_workspace_factors(name)}
                for name in passbook.workspaces()
            ],
            "workspace_pinned": passbook.workspace_pinned(),
            "scopes": scopes,
            "scope_options": list(passbook_access.SCOPES),
            "default_scope": passbook_access.DEFAULT_SCOPE,
            "ungrouped": passbook_catalog.UNGROUPED,
            "groups": passbook_catalog.groups(names, policy),
            "group_of": passbook_catalog.effective_groups(names, policy),
            "audiences": restricted,
            "projects": {name: rule for name in names
                         if (rule := passbook_access.project_for(name, policy))["mode"] != "all"},
            "project_modes": list(passbook_access.PROJECT_MODES),
            "confirm": passbook_access.confirmations(policy),
            "confirm_ops": list(passbook_access.CONFIRM_OPS),
            "projects_seen": passbook_access.projects_seen(policy),
            "project": passbook.project(),
            "agents": passbook_catalog.agents_seen(policy=policy),
            # How often each has asked, so a one-off from a test is
            # distinguishable from a daemon that asks every minute.
            "agent_activity": passbook_catalog.agent_activity(),
            "modes": list(passbook_access.AUDIENCE_MODES),
            # Whose provider account each key is in (passbook_accounts.py), for the key's page.
            "accounts": _catalog_accounts(names),
        }
    except ImportError:
        state["catalog"] = {"available": False, "groups": {}, "group_of": {},
                            "audiences": {}, "agents": [],
                            "detail": "Grouping is not installed."}

    try:
        import passbook_broker

        broker = passbook_broker.status()
        state["broker"] = {"available": True, **broker}
    except ImportError:
        state["broker"] = {"available": False, "running": False,
                           "detail": "The broker is not installed."}

    try:
        import passbook_link

        if passbook_link.available():
            state["links"] = {"available": True, **passbook_link.grants(),
                              "fingerprint": passbook_link.describe_identity()["fingerprint"]}
        else:
            state["links"] = {"available": False, "lent": [], "borrowed": [],
                              "detail": "Machine linking needs a runtime setup has not provided yet."}
    except ImportError:
        state["links"] = {"available": False, "lent": [], "borrowed": [],
                          "detail": "Machine linking is not installed."}

    # Machines that hold this store WITHOUT a PassBook grant.
    #
    # Reported separately from `links` and never merged into them: a linked
    # machine is trusted because both ends compared a fingerprint, a tailnet
    # peer is trusted because it is on the tailnet, and showing them as one
    # list would be the more comfortable lie. The Machines page said "no linked
    # machines" while six machines held the store.
    try:
        import passbook_fleet

        state["fleet"] = passbook_fleet.describe()
    except ImportError:
        state["fleet"] = {"available": False, "peers": [], "replicating": 0,
                          "detail": "Fleet discovery is not installed."}
    except Exception as error:  # noqa: BLE001 — never fail the whole window on it
        state["fleet"] = {"available": False, "peers": [], "replicating": 0,
                          "detail": f"Could not read the tailnet: {error}"}

    try:
        import passbook_stamp

        state["record"] = {"available": True, "intact": None,
                           "detail": "The chain has not been checked in this call.",
                           "rows": _record_rows(passbook_stamp)}
        if verify:
            verification = _verify_record()
            state["record"]["intact"] = verification["ok"]
            state["record"]["detail"] = verification["detail"]
        # Summarised here rather than fetched per key: a list of several hundred
        # keys should not mean several hundred round trips to render.
        state["usage"] = _usage_summary(passbook_stamp)
    except ImportError:
        state["record"] = {"available": False, "intact": None, "rows": [],
                           "detail": "No access record is kept."}
        state["usage"] = {}

    return state


# The window renders the last forty rows of the record and three fields of the
# usage summary. It used to be sent a hundred rows and everything else besides:
# 501KB of record and 81KB of usage in a 632KB payload, parsed on the window's
# main thread every five seconds to draw a page that was usually not even open.
RECORD_ROWS_SENT = 40
RECORD_KEYS_PER_ROW = 12


def _record_rows(stamps) -> list[dict]:
    """The tail of the record, with long key lists cut short.

    One bulk read stamps every key it touched, so a single row on this machine
    carried 281 names and the hundred rows carried 501KB between them. The row
    already says how many keys it was; the names past the first few are for a
    person who is going to open the key's own history anyway.
    """
    rows = []
    for row in stamps.read_stamps(limit=RECORD_ROWS_SENT):
        keys = row.get("keys") or []
        if len(keys) > RECORD_KEYS_PER_ROW:
            row = {**row, "keys": list(keys[:RECORD_KEYS_PER_ROW])}
        rows.append(row)
    return rows


def _usage_summary(stamps) -> dict[str, dict]:
    """Last used, by what, how often — the three things a key row shows.

    `usage_by_key` also collects every app that has ever asked for each key,
    which nothing renders and which grows with the ledger.
    """
    return {
        name: {"count": entry.get("count", 0), "last": entry.get("last", ""),
               "last_app": entry.get("last_app", "")}
        for name, entry in stamps.usage_by_key().items()
    }


def cmd_history(args: argparse.Namespace) -> int:
    """Everything the record holds about one key, with its proofs."""
    try:
        import passbook_stamp
    except ImportError:
        return _fail("No access record is kept on this machine.")
    rows = passbook_stamp.history_for_key(args.key, limit=args.limit)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    # Where the key has been sent belongs to its history as much as who read
    # it: a rotation that forgets one of these leaves a dead copy running.
    footprint = _footprint_lines(args.key)
    if footprint:
        print(f"Where {args.key} lives:")
        for line in footprint:
            print(line)
        print()
    if not rows:
        if footprint:
            print(f"No reads or writes of {args.key} are recorded yet.")
            return 0
        return _fail(f"Nothing recorded for {args.key} yet.")
    for row in rows:
        flag = "" if row["granted"] else "  DENIED"
        print(f"{row['at']}  {row['app']:<28} {row['op']:<8}{flag}")
        if row["reason"]:
            print(f"    {row['reason']}")
        print(f"    proof {row['proof']}")
    verification = _verify_record()
    print(f"\n{verification['detail']}")
    return 0 if verification["ok"] else 1


def cmd_reveal(args: argparse.Namespace) -> int:
    """Print one value. The only command in here that does.

    Kept separate from `list`, `status` and `state` on purpose: a surface that
    sometimes returns secrets is one nobody can reason about. Every use is
    stamped as a `reveal`, so looking at your own key is visible in the record
    rather than indistinguishable from an app consuming it.
    """
    # `reveal` is the one command whose entire job is printing a secret, so it
    # is the one an agent reaches for. What separates a person from an agent
    # here is not a name — that is a claim — but whether anybody is actually
    # sitting there: an agent captures stdout to read it, and a captured stream
    # is not a terminal. Refusing that case costs a person nothing and costs an
    # agent the whole command.
    # `reveal` checked the guard list and nothing else, so a machine that had
    # sealed reads still printed values from here — the one command an agent
    # would reach for, past the seal that says it cannot happen. `_sealed_refusal`
    # is the same check `get` makes, and covers both reasons.
    blocked = _sealed_refusal([args.key])
    if blocked:
        return _fail(blocked,
                     "Use it instead:  passbook run --only "
                     f"{args.key} -- <command>\n"
                     "Your own copy is still visible in the PassBook app, which "
                     "draws it rather than printing it.")
    # `--confirm` carries a proof collected somewhere else — the app asks in its
    # own window and passes what the person typed. It is a hurdle, not a
    # boundary, and pretending otherwise would be the exact overstatement this
    # project keeps refusing to make: a process that can run this command can
    # pass this flag. What actually stops a determined caller is the guard check
    # above, which no flag reaches.
    if str(getattr(args, "confirm", "") or "") != args.key:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return _fail(
                "reveal needs a terminal; this output is being captured.",
                "If a program needs the value, give it the value rather than "
                "the output:  passbook run -- <command>")
        print(f"This prints {args.key} in the clear, and records that it happened.")
        try:
            if input("Type the key's name to continue: ").strip() != args.key:
                return _fail("Not revealed.")
        except (EOFError, KeyboardInterrupt):
            print()
            return _fail("Not revealed.")

    value = passbook.reveal(args.key, app=caller("passbook-cli", args), reason=args.reason)
    if not value:
        # Three answers, not two — the same three `check` and `get` give. A key
        # that is present but encrypted is not a key that is missing, and
        # "is not set" over one of those sends a reader off to re-create a
        # credential that was never gone, usually pasting a new value over the
        # good one.
        if args.key in set(passbook.key_names()):
            # Said as the service said it: a refusal is not a shut vault, and "sign in" to somebody signed in
            # sent them round the lock screen for nothing (2026-12-14).
            try:
                import passbook_broker
                said = passbook_broker._OWNER_SAID.get(args.key, "")
            except Exception:  # noqa: BLE001 - no answer to report: the plain reading below stands
                said = ""
            if said == "managed-connection-required":
                return _fail(f"{args.key} is here and the vault is open, but this workspace uses verified "
                             "connections: PassBook does not hand its values to a program, this window's "
                             "eye included.",
                             "Use it through a connected app or a paired agent; the value never leaves PassBook.")
            if said in ("declined", "no answer in time"):
                return _fail(f"{args.key} was not shown: {said}.")
            return _fail(f"{args.key} is in this store, but encrypted and the vault is shut.",
                         "Sign in to read it:  passbook signin")
        return _fail(f"{args.key} is not set.", "See what is:  passbook-list")
    print(value)
    return 0


def cmd_guard(args: argparse.Namespace) -> int:
    """Bind a key to the commands that may hold it and the hosts it may reach.

    The difference between "this key is not printed" and "this key cannot leave"
    — the second needs somebody to say where it is allowed to go, because only
    its owner knows.
    """
    module = _access()
    if module is None:
        return _fail("Access policy is not installed on this machine.", "Run:  passbook install")
    import passbook_grant

    policy = module.read_policy()
    if not args.key:
        bound = passbook_grant.guarded(policy)
        if not bound:
            print("No keys are guarded.")
            print('Bind one with:  passbook guard KEY --to api.example.com')
            print("                passbook guard KEY --into 'wrangler *'")
            return 0
        for name in bound:
            commands = passbook_grant.commands_for(name, policy)
            hosts = passbook_grant.destinations_for(name, policy)
            print(name)
            print(f"   commands: {', '.join(commands) if commands else 'any'}")
            print(f"   hosts:    {', '.join(hosts) if hosts else 'none — cannot be proxied'}")
        return 0

    if args.key not in set(passbook.key_names()):
        return _fail(f"{args.key} is not in this store.", "See what is:  passbook list")

    if args.clear:
        if not module.clear_guard(args.key, policy):
            print(f"{args.key} was not guarded.")
            return 0
        module.write_policy(policy)
        print(f"{args.key} is no longer guarded.")
        return 0

    if not args.to and not args.into:
        return _fail("Guard it how?",
                     f"passbook guard {args.key} --to api.example.com   (may be sent there)\n"
                     f"passbook guard {args.key} --into 'wrangler *'    (may be injected into that)")

    try:
        rule = module.set_guard(args.key, policy, commands=args.into or None,
                                destinations=args.to or None, replace=args.replace)
    except ValueError as error:
        # passbook_grant.destination_entry: the one reader of what --to may say, and what is wrong with this one.
        return _fail(str(error),
                     f"A destination is a host, a domain, or a host and a path, with an optional method:\n"
                     f"   passbook guard {args.key} --to api.example.com\n"
                     f"   passbook guard {args.key} --to .example.com\n"
                     f"   passbook guard {args.key} --to api.example.com/v1/chat/completions\n"
                     f"   passbook guard {args.key} --to 'POST api.example.com/v1/files/*/content'")
    module.write_policy(policy)
    print(f"{args.key} is guarded.")
    if rule.get("commands"):
        print(f"   may be injected into: {', '.join(rule['commands'])}")
    if rule.get("destinations"):
        print(f"   may be sent to:       {', '.join(rule['destinations'])}")
    print("   it is never printed, by get, by reveal, or to an agent.")
    return 0


def cmd_pair(args: argparse.Namespace) -> int:
    """Pair this machine with another of yours, so guarded keys travel between them, sealed and still guarded.

    Run `passbook pair code` on each machine and `passbook pair add CODE --fingerprint …` on the other, both ways.
    Adding asks for this vault's password (or `--recovery` code): a process running as you can approve a broker
    request, but it does not know the password, so it cannot pair a device of its own (passbook_guardsync).
    """
    import passbook_broker

    def ask(payload: dict) -> dict:
        answer = passbook_broker._ask({"op": "guardsync", **payload}, timeout=60)
        if answer is None:
            return {"ok": False, "error": "PassBook is not running here. Open PassBook, or run `passbook signin`."}
        return answer

    action = args.action
    if action == "code":
        answer = ask({"step": "code", "name": args.name or socket.gethostname().split(".")[0]})
        if not answer.get("ok"):
            return _fail(str(answer.get("error") or "No code."))
        if args.json:
            print(json.dumps({"code": answer["code"], "fingerprint": answer["fingerprint"]}))
            return 0
        print("On the other machine, run:")
        print(f"   passbook pair add {answer['code']} --fingerprint {answer['fingerprint']}")
        print(f"\nThis machine's fingerprint: {answer['fingerprint']}")
        print("Check it there before you type it: a swapped code cannot show the same fingerprint.")
        return 0
    if action == "add":
        if not args.code or not args.fingerprint:
            return _fail("Pair with what?", "passbook pair add CODE --fingerprint XXXX-XXXX-XXXX-XXXX  (from `passbook pair code` there)")
        if args.passkey:
            # The window's Touch ID: the passkey's PRF output arrives on stdin, never on the command line.
            factor = {"credential_id": args.passkey, "prf_secret": sys.stdin.readline().strip()}
        elif args.recovery:
            secret = getpass.getpass("This vault's recovery code: ")
            factor = {"recovery": secret}
        elif args.password_stdin:
            factor = {"password": sys.stdin.readline().rstrip("\n")}
        else:
            factor = {"password": getpass.getpass("This vault's password: ")}
        answer = ask({"step": "pair", "code": args.code, "fingerprint": args.fingerprint, **factor})
        factor.clear()
        if not answer.get("ok"):
            # On stderr, --json or not: the window reads a failure's reason there (run_json_with_passphrase).
            return _fail(str(answer.get("error") or "Not paired."))
        sending = answer.get("sending") or []
        if args.json:
            print(json.dumps({"ok": True, "fingerprint": answer["fingerprint"], "name": answer.get("name") or "",
                              "sending": sending}))
            return 0
        print(f"Paired with {answer.get('name') or 'that machine'} ({answer['fingerprint']}).")
        print(f"   {len(sending)} guarded key(s) here go to it sealed, guarded there as here:")
        for name in sending:
            print(f"      {name}")
        print("   Pair it back the same way on that machine, so its guarded keys come here too.")
        return 0
    if action == "list":
        answer = ask({"step": "peers"})
        if not answer.get("ok"):
            return _fail(str(answer.get("error") or "Could not read the paired machines."))
        if args.json:
            print(json.dumps(answer))
            return 0
        print(f"This machine: {answer.get('fingerprint') or '(no guard-sync keys yet)'}")
        peers = answer.get("peers") or []
        if not peers:
            print("No machines paired. Run `passbook pair code` here and `passbook pair add` there.")
        for peer in peers:
            print(f"   {peer['fingerprint']}  {peer.get('name') or ''}")
        return 0
    if action == "remove":
        answer = ask({"step": "unpair", "fingerprint": args.code or args.fingerprint})
        if not answer.get("ok"):
            return _fail(str(answer.get("error") or "Not removed."))
        if args.json:
            print(json.dumps({"ok": True}))
            return 0
        print("Unpaired. Nothing more is sealed to it; what it already received stays there, so rotate a key that mattered.")
        return 0
    return _fail(f"Unknown: passbook pair {action}", "passbook pair code | add | list | remove")


def _pairing_rows(said: dict, payloads: list) -> dict:
    """For the Devices page: this machine's fingerprint, and on each device row whether the two are paired, which
    four words both screens show for the pair (passbook_guardsync.pair_words), and whether it asks this one to pair
    back. Public material only. A machine whose PassBook makes no card yet (older, or its vault shut) has no
    `pairing` on its row, and the page says it needs updating there."""
    import passbook_broker
    import passbook_guardsync as gs

    try:
        mine = passbook_broker._ask({"op": "guardsync", "step": "peers"}, timeout=10) or {}
        if mine.get("ok") and not mine.get("fingerprint"):
            # No card here yet: make one, so the other machine's window can offer to pair with this one.
            made = passbook_broker._ask({"op": "guardsync", "step": "code"}, timeout=10) or {}
            if made.get("ok"):
                mine = {**mine, "fingerprint": made.get("fingerprint")}
    except Exception:  # noqa: BLE001 — status never fails on this
        mine = {}
    fingerprint = str(mine.get("fingerprint") or "")
    paired_here = {str(peer.get("fingerprint")) for peer in mine.get("peers") or []}
    cards = {host: gs.read_card(got.get("guardSync")) for host, got in payloads if isinstance(got, dict)}
    for row in said.get("devices") or []:
        card = cards.get(row.get("host"))
        if not card:
            continue
        row["pairing"] = {
            "fingerprint": card["fingerprint"], "name": card["name"], "code": card["code"],
            "words": gs.pair_words(fingerprint, card["fingerprint"]) if fingerprint else [],
            "pairedHere": card["fingerprint"] in paired_here,
            "pairedThere": bool(fingerprint) and fingerprint in card["paired"],
            "asksMe": bool(fingerprint) and fingerprint in card["asks"],
            "self": card["fingerprint"] == fingerprint,
        }
    ready = bool(mine.get("ok") and fingerprint)
    return {"fingerprint": fingerprint, "ready": ready, "live": mine.get("live") or {},
            **({} if ready else {"note": str(mine.get("error") or mine.get("note") or "PassBook is not running here.")})}


def _guardsync_pass(payloads: list, *, apply: bool) -> dict:
    """Keys with paired machines, inside the broker (passbook_guardsync): seal this machine's for each paired
    machine (the collector serves them as `guardedFor`), and take what a peer sealed for this one. Never a value
    here: names and counts only. `note` says why nothing could be done (no broker, a shut vault)."""
    import passbook_broker

    try:
        peers = passbook_broker._ask({"op": "guardsync", "step": "peers"}, timeout=30)
    except Exception:  # noqa: BLE001 — sync never fails on this
        peers = None
    if not peers:
        return {"paired": 0, "note": "PassBook's background service is not running, so nothing was exchanged. "
                                     "Sign in:  passbook signin"}
    if not peers.get("ok") or not peers.get("fingerprint"):
        return {"paired": 0, **({"note": str(peers.get("note") or peers.get("error"))}
                                if peers.get("note") or peers.get("error") else {})}
    mine = str(peers["fingerprint"])
    if not peers.get("peers"):
        return {"paired": 0}
    envelopes = []
    for _host, got in payloads:
        sealed = got.get("guardedFor") if isinstance(got, dict) else None
        if isinstance(sealed, dict) and isinstance(sealed.get(mine), str):
            envelopes.append(sealed[mine])
    report: dict = {"paired": len(peers["peers"])}
    if envelopes:
        answer = passbook_broker._ask({"op": "guardsync", "step": "receive", "envelopes": envelopes,
                                       "dry_run": not apply}, timeout=60) or {}
        report.update({key: answer.get(key) for key in ("written", "guarded", "cleared", "refused") if answer.get(key)})
        if not answer.get("ok"):
            report["error"] = str(answer.get("error") or "could not take what was sealed for this machine")
    if apply:
        answer = passbook_broker._ask({"op": "guardsync", "step": "seal"}, timeout=60) or {}
        report["sealedFor"] = answer.get("sealedFor", 0)
        if not answer.get("ok") or answer.get("note"):
            report["error"] = str(answer.get("error") or answer.get("note") or "Could not seal this device's keys.")
    return report


def _identity_lines(record) -> list[str]:
    """The identity of one command, as a person reads it."""
    import passbook_identity

    lines = [f"   {passbook_identity.describe(record)}"]
    if record.get("status") == "identified":
        for part in record["identities"]:
            lines.append(f"      {part}")
        if record.get("script"):
            lines.append(f"      script: {record['script']}")
    return lines


def cmd_pin(args: argparse.Namespace) -> int:
    """Bind an app to the code it was approved to run.

    A guard says where a key may go. A pin says what may hold it — not by name,
    which anything can claim, and not by signature, which says who compiled a
    program and nothing about the script it was handed, but by what the code
    actually is. `passbook_identity` has the measurements behind that choice.
    """
    module = _access()
    if module is None:
        return _fail("Access policy is not installed on this machine.", "Run:  passbook install")
    try:
        import passbook_identity
    except ImportError:
        return _fail("Identification is not installed on this machine.",
                     "Run:  passbook install")
    import passbook_grant

    # argparse eats the first `--` itself, so `pin APP -- node x.js` arrives
    # correctly split. `pin --what -- node x.js` does not: with no APP given,
    # the optional positional takes `node` and the identity comes back as the
    # SCRIPT, silently answering a different question. Put it back.
    command = list(args.command or [])
    if command and command[0] == "--":
        command = command[1:]
    app = args.app
    if args.what and app:
        command = [app, *command]
        app = ""
    policy = module.read_policy()

    # `--what` is inspection: it answers what a command WOULD be pinned as,
    # changing nothing. Being able to look before committing is what stops the
    # first pin from being a guess.
    if args.what:
        if not command:
            return _fail("Identify what?", "passbook pin --what -- node server.js")
        record = passbook_identity.identify(command)
        print(" ".join(command)[:100])
        for line in _identity_lines(record):
            print(line)
        if record["status"] == "ambiguous":
            print("\n   This cannot be pinned. The code is in the argument list, not a")
            print("   file, so there is nothing to compare against later.")
        return 0 if record["status"] == "identified" else 1

    if not app:
        pinned = module.pinned_apps(policy)
        if not pinned:
            print("No app is pinned.")
            print("See what a command would be pinned as:")
            print("   passbook pin --what -- node server.js")
            print("Then pin it:")
            print("   passbook pin myapp -- node server.js")
            return 0
        for name in pinned:
            entry = module.pin_for(name, policy)
            state = "enforced" if entry["mode"] == "pinned" else "recorded, NOT enforced"
            print(f"{name}  ({state})")
            for part in entry["identities"]:
                print(f"   {part}")
        return 0

    if args.forget:
        if not module.clear_pin(app, policy):
            print(f"{app} was not pinned.")
            return 0
        module.write_policy(policy)
        print(f"{app} is no longer pinned; it may run anything again.")
        return 0

    if args.off or args.on:
        try:
            mode = module.set_pin_mode(app, "off" if args.off else "pinned", policy)
        except ValueError as error:
            return _fail(str(error), f"passbook pin {app} -- <command>")
        module.write_policy(policy)
        print(f"{app} pinning is {'off' if mode == 'off' else 'enforced'}.")
        return 0

    if args.remove:
        if not module.remove_pin(app, args.remove, policy):
            return _fail(f"{args.remove} was not pinned for {app}.",
                         f"See what is:  passbook pin {app}")
        module.write_policy(policy)
        print(f"Removed {args.remove} from {app}.")
        return 0

    if not command:
        entry = module.pin_for(app, policy)
        if not entry:
            print(f"{app} is not pinned.")
            print(f"Pin what it runs:  passbook pin {app} -- node server.js")
            return 0
        state = "enforced" if entry["mode"] == "pinned" else "recorded, NOT enforced"
        print(f"{app}  ({state})")
        for part in entry["identities"]:
            print(f"   {part}")
        if entry.get("updated"):
            print(f"   last changed {entry['updated']}")
        if entry["mode"] != "pinned":
            print(f"\n   Nothing is refused while this is off.")
            print(f"   Enforce it:  passbook pin {app} --on")
        return 0

    record = passbook_identity.identify(command)
    if record["status"] == "ambiguous":
        return _fail(f"That cannot be pinned: {record['reason']}.",
                     "The code is in the argument list rather than a file, so there is\n"
                     "nothing to compare against next time. Put it in a script and pin that.")
    if record["status"] != "identified":
        return _fail(f"That cannot be identified: {record['reason']}.")

    before = set(module.pin_for(app, policy).get("identities") or [])
    entry = module.add_pin(app, record["identities"], policy,
                           note=" ".join(command)[:200], enforce=not args.record_only)
    module.write_policy(policy)

    added = sorted(set(record["identities"]) - before)
    print(f"{app} is pinned to:")
    for line in _identity_lines(record):
        print(line)
    if added and before:
        print(f"   added {len(added)} of {len(record['identities'])}; "
              f"{len(entry['identities'])} trusted in total")
    if entry["mode"] == "pinned":
        print("\n   Anything else it tries to run is refused, and so is inline code.")
    else:
        print("\n   Recorded but NOT enforced.")
        print(f"   Enforce it:  passbook pin {app} --on")
    return 0


def cmd_grants(args: argparse.Namespace) -> int:
    """What is holding credentials right now, and how this machine answers reads."""
    try:
        import passbook_broker
    except ImportError:
        return _fail("The broker is not installed on this machine.")
    if not passbook_broker.running():
        return _fail("No broker is running, so nothing holds a grant.",
                     "Start one:  passbook broker start")
    answer = passbook_broker._ask({"op": "grants"}) or {}
    if args.json:
        print(json.dumps(answer, indent=2))
        return 0
    mode = answer.get("reads", "open")
    print(f"reads: {mode}" + ("  — values go only into processes the broker started"
                              if mode == "sealed" else
                              "  — callers may still read values directly"))
    grants = answer.get("grants") or []
    if not grants:
        print("Nothing is holding credentials right now.")
        return 0
    for row in grants:
        age = row.get("age_seconds", 0)
        print(f"{row.get('app', '?')}  pid {row.get('pid') or '—'}  {age:.0f}s ago")
        print(f"   {' '.join(row.get('command') or []) [:80]}")
        print(f"   holding: {', '.join(row.get('keys') or []) or 'nothing'}")
    return 0


def cmd_harden(args: argparse.Namespace) -> int:
    """What protects this machine's credentials at the OS level, and what does not."""
    try:
        import passbook_harden
    except ImportError:
        return _fail("Process hardening is not installed on this machine.")

    if args.undo:
        answer = passbook_harden.undo(owner=getattr(args, "owner", ""))
        if answer.get("needs_root"):
            return _fail("That removes root-owned files.",
                         "Run:  sudo passbook harden --undo")
        if not answer.get("ok"):
            return _fail(answer.get("why", "could not undo it"))
        for line in answer.get("undone", []):
            print(line)
        print("The broker is yours again. Start one:  passbook broker start")
        return 0

    if args.keychain_prompt:
        exposure = passbook_harden.keychain_exposure()
        if not exposure.get("exposed"):
            print(exposure.get("why", "nothing to tighten."))
            return 0
        print("This makes every read of the vault key ask a person.")
        print(f"Cost: {exposure['cost']}")
        try:
            if input("Type 'prompt' to continue: ").strip() != "prompt":
                return _fail("Left alone.")
        except (EOFError, KeyboardInterrupt):
            print()
            return _fail("Left alone.")
        answer = passbook_harden.require_keychain_prompt()
        if not answer.get("ok"):
            return _fail(answer.get("why", "could not tighten it"))
        print(f"\nDone. {answer['note']}")
        return 0

    if args.install:
        answer = passbook_harden.install(interpreter=getattr(args, "interpreter", False))
        if answer.get("needs_root"):
            # Deliberately not re-running under sudo. A tool that escalates on
            # its own behalf teaches people to let tools escalate, and this one
            # is asking to own a path everything else will trust.
            print("This needs root: it writes to /usr/local/libexec and /Library/LaunchAgents.")
            print("\nIt will:")
            for step in passbook_harden.plan(interpreter=getattr(args, "interpreter", False)):
                print(f"  · {step['what']}")
                print(f"      {step['why']}")
            print("\nRun:  sudo passbook harden --install")
            print("Undo: sudo passbook harden --undo")
            return 1
        if not answer.get("ok"):
            return _fail(answer.get("why", "could not install it"))
        print(f"{answer['locked']} is now owned by root.")
        print(f"Started by {answer['plist']}, also owned by root.")
        print("Updating it needs root from here:  sudo passbook update")
        print("\nCheck it:  passbook harden")
        return 0

    state = passbook_harden.posture()
    if args.json:
        print(json.dumps(state, indent=2))
        return 0
    if args.plan:
        for step in passbook_harden.plan(interpreter=getattr(args, "interpreter", False)):
            print(f"  · {step['what']}")
            print(f"      {step['why']}")
        return 0

    debugger = state["debugger"]
    print(f"debugger:    {'refused by ' + debugger['how'] if debugger['supported'] else 'CANNOT be refused on ' + state['code']['path']}")
    print(f"code:        {state['code']['path']}")
    print(f"             {'writable by you' if state['code']['writable_by_you'] else 'not writable by you'}")
    print(f"broker start:{' installed, root-owned' if state['daemon']['installed'] else ' by hand'}")
    if state["gaps"]:
        print("\nStill open:")
        for gap in state["gaps"]:
            print(f"  · {gap}")
        print("\nClose them:  sudo passbook harden --install")
        print("See exactly what that does, first:  passbook harden --plan")
    else:
        print("\nNothing further this machine can do in user space.")
    print(f"\n{state['always']}")
    return 0


def _discovered_agents() -> tuple[list, list, list]:
    """Who this machine can name: installed, observed, and across the fleet.

    Every source is optional and every one degrades to empty rather than
    failing. A machine with no Tailscale, no agent runtimes and an empty ledger
    gets an empty list and a command that still works — which is the difference
    between a feature and a dependency.
    """
    installed, seen, peers = [], [], []
    try:
        import passbook_brief

        installed = passbook_brief.status()
    except Exception:  # noqa: BLE001 — briefing is optional
        installed = []
    try:
        import passbook_stamp

        # Who has ACTUALLY asked, which is the only source that reflects what
        # happens rather than what is installed.
        seen = [str(row.get("app") or "") for row in passbook_stamp.read_stamps(limit=2000)]
    except Exception:  # noqa: BLE001 — no ledger yet is the common case
        seen = []
    try:
        import passbook_fleet

        there, _ = passbook_fleet.available()
        if there:
            # No probing: this is a name list for a policy screen, and paying a
            # network round trip per peer to render it would make an offline
            # laptop sit for seconds on a command that shows text.
            peers = [str(peer.get("name") or "") for peer in passbook_fleet.peers(probe=False)]
    except Exception:  # noqa: BLE001 — no fleet, or no Tailscale, is normal
        peers = []
    return installed, seen, peers


def _approvals_are_enforced() -> tuple[bool, str]:
    """Is the approved list actually in the path, or only written down?

    A policy is enforced BY the broker. On a plaintext store with reads open,
    `passbook run` resolves values from the file and never asks anyone — so an
    approved list can be perfectly correct and change nothing at all. That is
    the documented shape of this project, and it is also exactly how somebody
    ends up believing a machine is locked down when it is not.
    """
    try:
        import passbook_access as access
        import passbook_broker
    except ImportError:
        return False, "the broker is not installed on this machine"
    if passbook_broker.reads_mode(access.read_policy()) == "sealed":
        return True, ""
    try:
        import passbook_seal

        raw = passbook.parse_env_text(passbook.env_path().read_text(encoding="utf-8"))
        if raw and all(str(v).startswith("hive-sealed:") for v in raw.values()):
            return True, ""
    except Exception:  # noqa: BLE001 — an unreadable store is not an argument
        pass
    return False, ("values on this machine can be read straight from the store "
                   "file, so the broker — and this list — are not in the path")


def cmd_approved(args: argparse.Namespace) -> int:
    """Which agents get credentials without asking, and which have to check in."""
    module = _access()
    if module is None:
        return _fail("Access modes are not installed on this machine.")
    policy = module.read_policy()

    if args.only:
        module.set_default_mode("ask", policy)
        module.write_policy(policy)
        approved = module.approved_agents(policy)
        print("Unapproved agents now have to ask.")
        print(f"{len(approved)} approved and unaffected: {', '.join(approved) or 'none yet'}")
        enforced, why = _approvals_are_enforced()
        if not enforced:
            print(f"\nNOT ENFORCED YET — {why}.")
            print("Put the broker in the path:  passbook policy --reads sealed")
            print("                       or:  passbook secure")
        else:
            print("\nApprove one:  passbook approved --add <agent>")
        return 0

    if args.everyone or args.add:
        refused = _owners_to_loosen("Letting an agent through without asking")
        if refused:
            return _fail(refused, "They change it in PassBook's window or in a terminal of their own.")

    if args.everyone:
        module.set_default_mode("always", policy)
        module.write_policy(policy)
        print("Every agent gets credentials without asking.")
        print("This is the machine default, and what PassBook did before approvals existed.")
        return 0

    if args.add:
        for name in args.add:
            module.approve_agent(name, policy)
        module.write_policy(policy)
        for name in args.add:
            print(f"{name} no longer has to ask.")
        if module.default_mode(policy) == "always":
            # Approving one agent on a machine where everyone is already allowed
            # reads as a security step and is not one. Say so now rather than
            # let somebody believe the list is doing work it is not.
            print("\nNote: unapproved agents are also allowed on this machine.")
            print("Make the list mean something:  passbook approved only")
        return 0

    if args.remove:
        for name in args.remove:
            if not module.unapprove_agent(name, policy):
                print(f"{name} was not approved.")
        module.write_policy(policy)
        print(f"Back to the default ({module.default_mode(policy)}).")
        return 0

    installed, seen, peers = _discovered_agents()
    agents = module.known_agents(policy, seen=seen, installed=installed, peers=peers)
    if args.json:
        print(json.dumps({"default": module.default_mode(policy), "agents": agents}, indent=2))
        return 0

    default = module.default_mode(policy)
    print(f"unapproved agents: {default}")
    if not agents:
        print("\nNo agents found yet. They appear here once one asks for a "
              "credential, or once a runtime is installed.")
        return 0
    print()
    for agent in agents:
        mark = "✓" if agent["approved"] else " "
        print(f" {mark} {agent['name']:<28} {agent['mode']:<8} {', '.join(agent['where'])}")
    if default == "always":
        print("\nEvery agent is allowed, approved or not.")
        print("Make the list mean something:  passbook approved only")
    else:
        enforced, why = _approvals_are_enforced()
        if not enforced:
            # The list is set and doing nothing. Saying so is the entire value
            # of this branch: a correct policy that is not in the path is worse
            # than no policy, because somebody is relying on it.
            print(f"\nNOT ENFORCED — {why}.")
            print("Put the broker in the path:  passbook policy --reads sealed")
            print("                       or:  passbook secure")
    # The honest line, and it belongs on the screen rather than in the docs:
    # everything above is keyed on a name the caller chooses for itself.
    print("\nAn agent's name is a claim, not a password. This list contains an")
    print("accident and makes an unfamiliar caller visible; it does not stop")
    print("something that decides to call itself one of these.")
    return 0


def cmd_state(args: argparse.Namespace) -> int:
    """One JSON object describing this machine's PassBook. Never a value."""
    print(json.dumps(machine_state(verify=getattr(args, "verify", False)),
                     indent=2 if args.pretty else None))
    return 0


def cmd_unlock(args: argparse.Namespace) -> int:
    """Hold the door open for a stated period, then let it shut by itself.

    This is the answer to being asked forty times an hour, which is how a policy
    gets switched off for good. Approve once, say for how long, and everything
    the unlock covers stops asking until it expires.
    """
    module, broker = _access(), _broker()
    if module is None:
        return _fail("Access modes are not installed on this machine.")
    keys = [key for item in (args.keys or []) for key in item.split(",") if key.strip()]
    settled = None
    try:
        if broker is not None and broker.running():
            answer = _owner_answer(broker, {"op": "unlock", "duration": args.duration,
                                            "keys": keys, "app": args.app, "reason": args.reason})
            if not answer or not answer.get("ok"):
                return _fail((answer or {}).get("error") or "Could not open the unlock.")
            unlock = answer["session"]
            settled = answer.get("settled")
        else:
            unlock = module.open_session(duration=args.duration, keys=keys,
                                         app=args.app, reason=args.reason)
    except ValueError as error:
        return _fail(str(error), f"Presets: {', '.join(module.DURATION_PRESETS)}")

    scope = ", ".join(unlock["keys"]) if unlock["keys"] else "every key"
    where = f" for {unlock['app']}" if unlock["app"] else ""
    if unlock.get("forever"):
        print(f"Unlocked {scope}{where} until you end it.")
        print(f"End it with:  passbook lock {unlock['id']}")
    else:
        print(f"Unlocked {scope}{where} for {module.describe_duration(unlock['duration_seconds'])}.")
        print(f"It closes on its own at {unlock['expires']}. End it early with:  passbook lock")
    if not unlock["keys"] and not unlock["app"]:
        # Say the quiet part. This is the mode where anything running as this
        # user can use every key without being asked, and that is the point of
        # it — but it should never be something someone did without noticing.
        print("\nWhile it is open, anything running as you can use any key without asking.")
    _say_settled(settled)
    return 0


def cmd_lock(args: argparse.Namespace) -> int:
    module, broker = _access(), _broker()
    if module is None:
        return _fail("Access modes are not installed on this machine.")
    if broker is not None and broker.running():
        answer = broker._ask({"op": "lock", "id": args.id}) or {}
        result = {"closed": answer.get("closed", 0), "remaining": answer.get("remaining", 0)}
    else:
        result = module.close_session(args.id)
    if not result["closed"]:
        print("Nothing was unlocked.")
        return 0
    print(f"Closed {result['closed']} unlock(s)." + (f" {result['remaining']} still open." if result["remaining"] else ""))
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    """Answer the requests waiting on a person."""
    module = _broker()
    if module is None:
        return _fail("The broker is not installed on this machine.")
    if not module.running():
        return _fail("The broker is not running, so nothing is waiting.",
                     "Requests only wait when a policy says `ask`.")
    as_json = bool(getattr(args, "json", False))
    with_sync = getattr(args, "with_sync", False) and not args.id and as_json
    queue = module._ask({"op": "pending", **({"sync": True} if with_sync else {})})
    if not queue or queue.get("ok") is False or not isinstance(queue.get("pending"), list):
        return _fail("The background service did not answer. Try again.")
    waiting = queue.get("pending", [])
    if not args.id:
        if as_json:
            print(json.dumps({"pending": waiting, "sending": queue.get("sending") or [],
                              # Left out for a service too old to say: the window must not read that as quiet.
                              **({"activeCalls": queue["activeCalls"]} if "activeCalls" in queue else {}),
                              **({"sync": queue.get("sync")} if with_sync else {})}))
            return 0
        if not waiting:
            print("Nothing is waiting.")
            return 0
        for item in waiting:
            print(f"{item['id']}  {item['app']:<28} {', '.join(item['keys'])}")
            if item.get("kind") == "send":
                # A yes here keeps the host (or, for a key allowed one endpoint at a time, the endpoint) for
                # these keys, as `passbook guard KEY --to ...` would; a risky request's yes is for it alone.
                unnamed = [key for key, word in (item.get("matches") or {}).items() if not word]
                where = (f"{item.get('method')} {item.get('host')}{item.get('path') or '/'}, this once: it "
                         f"{item['risky']}" if item.get("risky")
                         else f"{item.get('keeps') or item.get('host')}, from now on")
                print(f"          to send to {where}"
                      + (f"; nothing in {', '.join(unnamed)} names this site" if unnamed else ""))
            if item.get("tx"):
                # What Base says it does, then the agent's own words, which are not the same thing.
                shown = item["tx"]
                print(f"          {shown['headline']}")
                for more in shown["lines"]:
                    print(f"          {more['text']}")
                for warning in shown["warn"] + ([shown["over"]] if shown["over"] else []):
                    print(f"          ! {warning}")
                print(f"          on {shown['network']}, from {shown['wallet']} to {shown['to']}. Fee: {shown['fee']}")
                print("          Limits it can be allowed for:  "
                      + ("  ".join(f"--for {each['for']} ({each['label']})" for each in item["choices"] if each["for"])
                         or "none, just once"))
            if item.get("command"):
                # Guarded keys asked for in a command their guard does not name: the span chosen covers this command.
                print(f"          in a command they are not set for: {str(item.get('command') or '')[:160]}")
            if item.get("reason"):
                print(f"          {item['reason']}")
        print("\nThese are answered by the store's owner, not by the program that asked.")
        print("Approve with:  passbook approve <id> [--for 1h | 7d | 30d | forever]")
        print("Decline with:  passbook approve <id> --deny")
        return 0

    payload = {"op": "resolve", "id": args.id, "approve": not args.deny,
               "remember": args.remember, "by": getattr(args, "by", "") or "owner"}
    if getattr(args, "password_stdin", False):
        # The window's proof for a request for many keys where it has no Touch ID: one line on
        # stdin, never an argument, and checked by the broker whoever sent it.
        password = sys.stdin.readline().rstrip("\n")
        if not password:
            return _fail("No password came on stdin.")
        payload["password"] = password
    answer = _owner_answer(module, payload, quiet=as_json)
    if as_json:
        print(json.dumps(answer))
        return 0 if answer.get("ok") else 1
    if not answer.get("ok"):
        return _fail(answer.get("detail") or answer.get("error") or "That request is no longer waiting.")
    if args.deny:
        print("Declined.")
        return 0
    if str(args.remember).startswith("usd"):
        print(f"Approved. PassBook signs and sends it now, and this call may spend up to ${args.remember[3:]} a day "
              "without asking. End it on the key's page.")
        return 0
    print("Approved." + (f" It stands {answer.get('remembered') or 'for ' + args.remember}. End it with:  passbook lock"
                         if args.remember else " This once."))
    _say_settled(answer.get("settled"))
    return 0


def _say_settled(settled: Any) -> None:
    """What else a standing answer settled on the request list (passbook_broker._settle_covered)."""
    if not isinstance(settled, dict):
        return
    plural = lambda n, one, many: f"{n} {one if n == 1 else many}"  # noqa: E731
    if settled.get("granted"):
        print(f"It also covers {plural(settled['granted'], 'other open request', 'other open requests')}, "
              "now allowed.")
    if settled.get("narrowed"):
        print(f"{plural(settled['narrowed'], 'open request', 'open requests')} now "
              f"{'asks' if settled['narrowed'] == 1 else 'ask'} only for the keys it does not cover.")
    if settled.get("cleared"):
        print(f"{plural(settled['cleared'], 'stopped request', 'stopped requests')} from another agent for "
              "these keys cleared, not allowed: it asks again if it still needs them.")


def _inside_agent() -> str:
    """The coding agent this command is running inside, or "" when a person typed it."""
    try:
        import passbook_access

        return passbook_access.agent_runtime()
    except Exception:  # noqa: BLE001
        return ""


def _person_at_terminal() -> bool:
    """Whether somebody could be typing into this command.

    `isatty()` alone is not that. On Windows it is true for the null device, which
    is what a program gets for stdin when nobody is there, so a check built on it
    let an agent through on exactly the platform with no other check (CI, Windows,
    2026-11-29). A console answers `GetConsoleMode`; the null device does not.
    """
    try:
        if not sys.stdin.isatty():
            return False
    except (AttributeError, ValueError):
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes
        import msvcrt

        mode = ctypes.c_uint32()
        handle = msvcrt.get_osfhandle(sys.stdin.fileno())
        return bool(ctypes.windll.kernel32.GetConsoleMode(ctypes.c_void_p(handle), ctypes.byref(mode)))
    except Exception:  # noqa: BLE001 - not being able to tell is "nobody is there"
        return False


def _owners_to_loosen(what: str) -> str:
    """Why this command will not loosen who is asked, or "" when it may.

    Making agents ask is undone by one command, and the program most likely to
    run it is an agent whose request has just gone unanswered. So a command that
    loosens the answer is refused when it runs inside a coding agent with no
    person at a terminal. Tightening is never refused.

    This is the command being honest about where it is running. The policy is a
    file its owner's programs can write, and nothing here changes that.
    """
    agent = _inside_agent()
    if not agent or _person_at_terminal():
        return ""
    return (f"{what} is the owner's to do, and this command is running inside {agent}. "
            "Nothing was changed.")


def _owner_answer(module, payload: dict, *, quiet: bool = False) -> dict:
    """Send an answer that only the store's owner may give, and prove it if asked to.

    The broker refuses an approval that comes from inside the session that asked
    (passbook_lineage.py). A person at a terminal of that same session can still
    answer, by typing the vault's password here: it is read from the terminal,
    never from an argument or a pipe, so a program cannot supply it for itself.
    """
    payload = {**payload, "agent": _inside_agent()}
    answer = module._ask(payload, timeout=30.0) or {}
    if answer.get("code") != "owner-required" or quiet or not _person_at_terminal():
        return answer
    print(answer.get("detail") or answer.get("error") or "")
    try:
        import passbook_prompt
        password = passbook_prompt.hidden_input("Or prove it is you. PassBook password: ")
    except (KeyboardInterrupt, EOFError):
        return answer
    if not password:
        return answer
    return module._ask({**payload, "password": password}, timeout=30.0) or {}


def cmd_policy(args: argparse.Namespace) -> int:
    """Show, set, or derive how each key is answered."""
    module = _access()
    if module is None:
        return _fail("Access modes are not installed on this machine.")
    if getattr(args, "accept", False) or getattr(args, "discard", False):
        return _cmd_rules(args)

    if getattr(args, "reads", "") and (args.app or args.key):
        # --reads is one switch for the whole store: may a caller this broker
        # did not start receive values at all. There is deliberately no per-app
        # or per-key variant of it — an app's name is a claim, and a scoped
        # exemption to sealed reads keyed on a claim is the hole the broker
        # already removed once. Before this check, the scope flags were dropped
        # on the floor and the store-wide switch flipped anyway — so a command
        # that read as touching one key changed the posture of every key on
        # the machine, and recorded nothing for the app it named.
        scope = " and ".join(flag for flag, value in
                             (("--app", args.app), ("--key", args.key)) if value)
        return _fail(
            f"--reads cannot be narrowed by {scope}. It is the whole store's switch —\n"
            "whether ANY caller this broker did not start may receive values — and a\n"
            "per-app exemption is unsupported on purpose: an app's name is a claim, and\n"
            "anything could call itself that name to read what the exemption opened.\n"
            "Nothing was changed.",
            "Govern who may have a key:      passbook policy --app <app> --key <KEY> --mode always|ask|never\n"
            "Use a key without printing it:  passbook run --only <KEY> -- <command>\n"
            "Flip the store-wide switch:     passbook policy --reads open|sealed  (alone)")

    if args.learn:
        broker = _broker()
        if broker is None:
            return _fail("The broker is not installed on this machine.")
        derived = broker.learn_policy(mode=args.mode or "always")
        module.write_policy(derived)
        print(f"policy written to {module.policy_path()}")
        print("\nDerived from what the record shows these apps have already asked for.")
        print("Check it before relying on it — anything an app has not needed yet is")
        print("not in here, and will fall to the default.\n")
        args = argparse.Namespace(**{**vars(args), "mode": "", "learn": False})

    policy = module.read_policy()

    if getattr(args, "reads", ""):
        if args.mode:
            # The same trap as the scope flags, one branch later: --mode was
            # silently discarded whenever --reads was present. (--learn is the
            # exception that works — it consumes --mode above, then falls
            # through to here to seal what it derived.)
            return _fail(
                "--reads and --mode are different switches, and this command was\n"
                "silently applying only --reads. Nothing was changed.",
                f"Run them one at a time:  passbook policy --reads {args.reads}\n"
                f"                         passbook policy --mode {args.mode}")
        # The machine-wide switch: whether a caller this broker did not start
        # may receive a value at all. Written here rather than as its own
        # command because it is a policy, and somebody looking for it will look
        # where the other answers live.
        policy["reads"] = args.reads
        module.write_policy(policy)
        if args.reads == "sealed":
            print("Reads are sealed. Values now go only into processes the broker starts.")
            print("Anything that needs a credential runs through:  passbook run -- <command>")
            print("\nCheck nothing broke:  passbook grants")
        else:
            print("Reads are open. Callers may read values directly again.")
        return 0

    loosening = ("Letting a chat answer" if getattr(args, "chat", "") and args.chat != "off"
                 and module.chat_answers(policy) == "off"
                 else "Opening reads" if getattr(args, "reads", "") == "open"
                 else "Answering without asking" if args.mode == "always" else "")
    if loosening:
        refused = _owners_to_loosen(loosening)
        if refused:
            return _fail(refused, "They change it in PassBook's window (Settings, Permissions) "
                                  "or in a terminal of their own.")

    if getattr(args, "chat", ""):
        if args.app or args.key or args.mode:
            return _fail("--chat is one setting for the whole store. Nothing was changed.",
                         f"Run it alone:  passbook policy --chat {args.chat}")
        mode = module.set_chat_answers(args.chat, policy)
        module.write_policy(policy)
        print({"off": "Requests are never answered in an agent's chat. PassBook, a phone or a host app answers.",
               "once": "An agent's chat may allow a key once, for an hour or for a day. "
                       "A week or longer is answered in PassBook, with Touch ID."}[mode])
        if mode != "off":
            print("A guarded key is never answered in chat.")
        return 0

    if args.mode and args.app == module.AGENTS_APP:
        if args.key:
            return _fail("The agents rule is for every key an agent asks for. Nothing was changed.",
                         "One key for everyone:  passbook policy --key <KEY> --mode ask")
        try:
            now = module.set_agents_mode(args.mode, policy)
        except ValueError as error:
            return _fail(str(error))
        module.write_policy(policy)
        if now == "ask":
            print("Agents now ask before they use a key. Your own programs and jobs do not.")
            print("You answer in PassBook, on your phone, or in the agent's chat.")
            enforced, why = _approvals_are_enforced()
            if not enforced:
                print(f"\nNOT ENFORCED YET: {why}.")
                print("Encrypt the store so every use goes through PassBook:  passbook secure")
        elif now == "never":
            print("Agents are refused every key that has no rule of its own.")
        else:
            print("Agents are answered like everything else again.")
        return 0

    if args.mode:
        entry = policy["apps"].setdefault(args.app or "*", {})
        rule: dict = {"mode": args.mode}
        if args.mode == "window":
            if not args.window_from or not args.window_to:
                return _fail("A window needs --from and --to, as HH:MM.")
            rule["window"] = {"from": args.window_from, "to": args.window_to}
            if args.days:
                rule["window"]["days"] = [day for item in args.days for day in item.split(",") if day.strip()]
        if args.key:
            entry.setdefault("keys", {})[args.key] = rule
        else:
            entry["default"] = rule
        module.write_policy(policy)
        target = f"{args.key or 'every key'} for {args.app or 'every app'}"
        print(f"{target}: {args.mode}")
        if args.mode == "ask":
            print("Requests will wait for you. Answer them with:  passbook approve")
        return 0

    print(f"default: {policy['default'].get('mode', module.DEFAULT_MODE)}")
    print(f"agents: {module.agents_mode(policy) or 'the same as the default'}")
    print(f"answering in an agent's chat: {module.chat_answers(policy)}")
    for app, entry in sorted(policy["apps"].items()):
        fallback = (entry.get("default") or {}).get("mode", "—")
        print(f"\n{app}: {fallback}")
        for key, rule in sorted((entry.get("keys") or {}).items()):
            detail = f"  ({module.describe_window(rule)})" if rule.get("mode") == "window" else ""
            print(f"  {key}: {rule.get('mode')}{detail}")
    live = module.sessions()
    if live:
        print("\nopen unlocks:")
        for item in live:
            scope = ", ".join(item["keys"]) if item["keys"] else "every key"
            who = (f"  {module.agent_label(item['agent'])}" if item.get("agent")
                   else f"  {item['app']}" if item.get("app") else "")
            left = "until you end it" if item.get("forever") else f"{module.describe_duration(item['remaining_seconds'])} left"
            print(f"  {item['id']}  {scope}{who}  {left}")
    return 0


def cmd_broker(args: argparse.Namespace) -> int:
    """Whether the broker is up, what it would decide, and what that is worth."""
    module = _broker()
    if module is None:
        return _fail("The broker is not installed on this machine.")
    state = module.status()
    if args.json:
        # Not part of `status()` itself: that is polled by the app, and this
        # walks the process table.
        # `version` is what the running service says it is, so the app can tell when it is behind its own
        # bundle and move it (app/src-tauri/src/main.rs bring_service_to).
        print(json.dumps({**state, "strays": module.strays(),
                          "version": _running_broker_version() if state["running"] else ""}, indent=2))
        return 0 if state["running"] else 1
    print(f"broker:  {'running' if state['running'] else 'not running'}")
    print(f"socket:  {state['path']}")
    print(f"default: {state['mode']}")
    for item in state.get("sessions") or []:
        scope = ", ".join(item["keys"]) if item["keys"] else "every key"
        print(f"unlock:  {scope} — {item['remaining_seconds']}s left")
    if state.get("pending"):
        print(f"waiting: {len(state['pending'])} request(s) — answer with `passbook approve`")
    # Named here rather than only under its own command, because nobody goes
    # looking for a daemon they do not know they left behind.
    loose = module.strays()
    if loose:
        print(f"strays:  {len(loose)} broker(s) for stores that are gone "
              "— passbook broker strays")
    print(f"policy:  {state['policy_path']}")
    if state["apps"]:
        print(f"apps:    {', '.join(state['apps'])}")
    if not state["running"]:
        print("\nStart it with:  passbook broker start")
    print(LIMITS)
    return 0


def _inspect_hint(pid: int) -> str:
    """The command that answers which store a broker is serving, when it never said."""
    if sys.platform.startswith("linux"):
        return f"ls -l /proc/{pid}/fd"
    return f"lsof -p {pid} | grep sock"


def cmd_broker_strays(args: argparse.Namespace) -> int:
    """Brokers nothing can reach, and the offer to stop them.

    Worth a command of its own because the usual way of finding a daemon is
    through its store, and a stray's store is precisely what went missing. Left
    alone one holds a socket in a deleted directory — unreachable, so useless —
    and, if anything ever signed in to that store, its data key in memory. Four
    were found on one machine, the oldest hours old.

    Listing is the default and clearing is a flag, because this stops processes
    and the only evidence they are stray is a directory that is not there.
    """
    module = _broker()
    if module is None:
        return _fail("The broker is not installed on this machine.")
    if args.clear:
        result = module.clear_strays()
    else:
        found = module.strays()
        result = {"ok": True, "stopped": [], "failed": [],
                  "unknown": [item for item in found if not item["root"]],
                  "listed": [item for item in found if item["root"]]}
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok", True) else 1

    said = False
    for item in result["stopped"]:
        print(f"stopped  pid {item['pid']} — was serving {item['root']}")
        said = True
    for item in result["failed"]:
        print(f"failed   pid {item['pid']} — {item['detail']}", file=sys.stderr)
        said = True
    for item in result.get("listed", []):
        print(f"stray    pid {item['pid']} — {item['detail']}")
        said = True
    if result.get("listed"):
        print("\nStop them with:  passbook broker strays --clear")
    if result["unknown"]:
        # Honest about the limit rather than sweeping up on a guess: these were
        # started before brokers recorded their store, so whether they are stray
        # is genuinely unknown, and killing one could take down a live store.
        if said:
            print()
        print(f"{len(result['unknown'])} broker(s) were started by an older PassBook, which did")
        print("not record its store — so PassBook cannot tell what they are serving.")
        for item in result["unknown"]:
            print(f"   pid {item['pid']}   see:  {_inspect_hint(item['pid'])}")
        print("Stop one by hand once you have looked:  kill <pid>")
        said = True
    if not said:
        print("No strays.")
    return 0 if not result["failed"] else 1


def cmd_broker_start(args: argparse.Namespace) -> int:
    module = _broker()
    if module is None:
        return _fail("The broker is not installed on this machine.")
    result = module.start()
    if not result.get("ok"):
        return _fail(result.get("detail") or "The broker did not start.")
    if result.get("already"):
        print("Already running.")
        return 0
    policy = module.read_policy()
    default = policy["default"].get("mode", "always")
    print(f"Broker running on {result['path']} (pid {result['pid']}), default {default}.")
    if default == "always":
        print("\nEvery read is now recorded. Once your apps have run a while:")
        print("  passbook policy --learn      then set the modes you want")
    print(LIMITS)
    return 0


def cmd_broker_stop(args: argparse.Namespace) -> int:
    module = _broker()
    if module is None:
        return _fail("The broker is not installed on this machine.")
    result = module.stop()
    print(result.get("detail", ""))
    # Stopping is not a failure state worth an exit code: apps fall back to the
    # files by design, so nothing breaks — the record simply goes back to being
    # only as complete as each app chooses to be.
    return 0


def _maintenance_status(module) -> dict:
    """A snapshot for the updater. Completed grants stay on record for 12h."""
    import passbook_collector

    live = module._ask({"op": "ping"}, timeout=1.0) or {}
    if not live.get("ok"):
        try:
            return {"running": False, "idle": module._listener_pid(None) is None}
        except OSError:
            return {"running": False, "idle": False}
    pid = live.get("pid")
    status = module._ask({"op": "status"}) or {}
    answer = module._ask({"op": "grants"}) or {}
    grants = answer.get("grants") if answer.get("ok") else None
    calls = status.get("activeCalls", 0)
    collector = passbook_collector.managed_child(pid) if calls == 1 and pid else None
    # A streaming command counts as an active call until its child exits.
    # Only then is its grant recorded with a null pid. Detached children
    # have a pid, and an older or ambiguous record still blocks migration.
    idle = bool(pid and status.get("ok") and status.get("pending") == []
                and (calls == 0 or collector) and isinstance(grants, list)
                and all(isinstance(row, dict) and "pid" in row and row["pid"] is None for row in grants))
    return {"running": True, "version": live.get("version"), "pid": pid, "idle": idle, "collector": collector}


def cmd_broker_maintenance(args: argparse.Namespace) -> int:
    import passbook_collector

    if args.refresh_since:
        module = _broker()
        live = module._ask({"op": "ping"}, timeout=1.0) or {}
        vault = module._ask({"op": "vault"}) or {}
        pid = live.get("pid") if live.get("ok") and vault.get("unlocked") else None
        print(json.dumps({"collector": passbook_collector.refresh(args.refresh_since, broker_pid=pid or 0)}))
    else:
        print(json.dumps(_maintenance_status(_broker())))
    return 0


def cmd_broker_restart(args: argparse.Namespace) -> int:
    """Stop it and start it again — after an upgrade, mostly.

    The broker is a long-running daemon, so a new PassBook on disk is not a new
    broker in memory: it goes on answering `unknown operation` to anything added
    since it started, which reads as a broken feature rather than a stale
    process.

    Restarting drops the data key, by design — it lives in memory and nowhere
    else. So this says plainly that a sign-in is needed next, rather than
    leaving someone to discover it when the next read comes back empty.
    """
    module = _broker()
    if module is None:
        return _fail("The broker is not installed on this machine.")
    was_open = False
    try:
        import passbook_vault  # noqa: F401

        was_open = bool(module.vault_status().get("unlocked"))
    except Exception:  # noqa: BLE001 — the restart matters more than the notice
        pass

    import contextlib
    import passbook_collector

    expected = getattr(args, "when_idle", None)
    if expected:
        snapshot = _maintenance_status(module)
        if snapshot.get("pid") != expected or not snapshot["idle"]:
            print("busy")
            return 0
        port = snapshot.get("collector")
    else:
        # An explicit recovery need not wait for a broken broker to answer.
        try:
            pid = module._listener_pid(None) if sys.platform == "darwin" else None
        except OSError as error:
            return _fail(f"Could not identify the background service. {error}")
        port = passbook_collector.managed_child(pid) if pid else None
    with passbook_collector.reserve(port) if port else contextlib.nullcontext(True) as ready:
        if not ready:
            if expected:
                print("busy")
                return 0
            return _fail("The collector is handling a chat. Try again when it finishes.")
        stopped = module.stop(expected_pid=expected) if expected else module.stop()
        if not stopped.get("ok"):
            return _fail(stopped.get("detail") or "Could not stop the background service.")
        try:
            result = module.start()
            if not result.get("ok"):
                # The previous process or its login agent may still be releasing resources.
                time.sleep(0.3)
                result = module.start()
        except OSError as error:
            return _fail(f"Could not start the replacement service. {error}")
    if not result.get("ok"):
        return _fail(result.get("detail") or "The broker did not come back up.",
                     "Start it by hand:  passbook broker start")
    live = module._ask({"op": "ping"}, timeout=2.0) or {}
    if (not live.get("ok") or not live.get("pid") or live["pid"] == stopped.get("pid")
            or live["pid"] != result.get("pid")):
        return _fail("The replacement service did not answer. Try restarting it again.")
    print(f"Broker restarted on {result['path']} (pid {live['pid']}).")
    if was_open:
        print("\nThe vault was open, and the key it held did not survive the restart —")
        print("it lives in memory and nowhere else. Nothing on this machine can read a")
        print("sealed value until you sign in again:")
        print("  passbook signin")
    return 0


def cmd_broker_run(args: argparse.Namespace) -> int:
    """Run in the foreground, for launchd, systemd, or watching it work."""
    module = _broker()
    if module is None:
        return _fail("The broker is not installed on this machine.")
    try:
        module.serve(root=Path(args.root).expanduser() if getattr(args, "root", None) else None,
                     open_with_device=getattr(args, "open_with_device", False))
    except RuntimeError as error:
        return _fail(str(error))
    except KeyboardInterrupt:
        pass
    return 0


# ── setup ──────────────────────────────────────────────────────────────────
#
# Sealing and linking need `cryptography`, which is not in the standard library
# and cannot be installed into a system Python on most machines: Homebrew,
# Debian and Ubuntu all mark theirs externally managed (PEP 668) and refuse.
# Telling a first-time user to "just pip install it" therefore fails for most
# of them, and fails with an error about their operating system rather than
# about PassBook.
#
# So setup provisions its own interpreter instead of asking. It never installs
# into, or modifies, any Python the machine already relies on.
#
# The library never does any of this. Only this command, only when run.

RUNTIME_DIRNAME = "passbook-runtime"


def runtime_root() -> Path:
    return passbook.root() / RUNTIME_DIRNAME


def _interpreter_in(venv: Path) -> Path:
    return venv / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")


def _has_crypto(interpreter: str | Path) -> bool:
    try:
        return subprocess.run(
            [str(interpreter), "-c", "import cryptography"],
            capture_output=True, timeout=60,
        ).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _provision_runtime(quiet: bool = False) -> tuple[Path | None, str]:
    """Build an isolated interpreter that has `cryptography`. Never touches the system one."""
    venv = runtime_root()
    interpreter = _interpreter_in(venv)
    if interpreter.exists() and _has_crypto(interpreter):
        return interpreter, "already provisioned"

    def say(message: str) -> None:
        if not quiet:
            print(message)

    uv = shutil.which("uv")
    steps: list[list[str]] = []
    if uv:
        steps = [[uv, "venv", str(venv)], [uv, "pip", "install", "--python", str(interpreter), "cryptography"]]
        say("provisioning a private runtime with uv…")
    else:
        steps = [
            [sys.executable, "-m", "venv", str(venv)],
            [str(interpreter), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "cryptography"],
        ]
        say("provisioning a private runtime…")

    for step in steps:
        try:
            done = subprocess.run(step, capture_output=True, text=True, timeout=600)
        except (OSError, subprocess.SubprocessError) as error:
            return None, f"could not run {Path(step[0]).name}: {error}"
        if done.returncode != 0:
            detail = (done.stderr or done.stdout or "").strip().splitlines()
            return None, (detail[-1] if detail else f"{Path(step[0]).name} failed")

    if not _has_crypto(interpreter):
        return None, "the runtime was created but `cryptography` is still not importable"
    return interpreter, "provisioned"


def resolve_interpreter(*, provision: bool, quiet: bool = False) -> tuple[str, str]:
    """Which interpreter the installed commands should run under, and why."""
    if _has_crypto(sys.executable):
        return sys.executable, "this Python already has everything"
    existing = _interpreter_in(runtime_root())
    if existing.exists() and _has_crypto(existing):
        return str(existing), "using the private runtime"
    if not provision:
        return sys.executable, "no runtime yet; sealing and linking are unavailable"
    interpreter, detail = _provision_runtime(quiet=quiet)
    if interpreter is None:
        return sys.executable, detail
    return str(interpreter), detail


SHIM = """#!/bin/sh
# PassBook — generated by `passbook install`. Safe to delete; re-run to restore.
PASSBOOK_INVOKED_AS="${0##*/}" \
PYTHONPATH="%(package)s${PYTHONPATH:+%(sep)s$PYTHONPATH}" \
exec "%(python)s" -m passbook_cli "$@"
"""

# The same shim for a shell that is not a shell. Kept ASCII, because a .cmd is
# read in whatever codepage the console is in.
#
# `setlocal` matters: without it a .cmd's `set` lands in the calling prompt, so
# running `passbook` once would leave PYTHONPATH pointing at the checkout for
# everything else typed afterwards. `exit /b` matters for the same reason
# `passbook run` had to stop using `os.execvpe` here — the exit code is the
# answer for anything scripting this.
SHIM_WINDOWS = """@echo off
REM PassBook - generated by `passbook install`. Safe to delete; re-run to restore.
setlocal
set "PASSBOOK_INVOKED_AS=%(name)s"
if defined PYTHONPATH (set "PYTHONPATH=%(package)s;%%PYTHONPATH%%") else (set "PYTHONPATH=%(package)s")
"%(python)s" -m passbook_cli %%*
exit /b %%ERRORLEVEL%%
"""


def default_prefix() -> str:
    """Where the commands go, by the convention of the platform.

    `~/.local/bin` is a POSIX habit and is on nobody's PATH on Windows, so
    installing there produced 44 files that could not be run and a closing
    message explaining how to add a directory to PATH with `export`.
    """
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return str(Path(base) / "PassBook" / "bin")
    return "~/.local/bin"


def cmd_install(args: argparse.Namespace) -> int:
    """Set PassBook up end to end: a runtime, the commands, and the store."""
    target = Path(args.prefix).expanduser()
    package = Path(__file__).resolve().parent

    interpreter, why = resolve_interpreter(provision=not args.no_runtime)
    sealing_ready = _has_crypto(interpreter)

    try:
        target.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        return _fail(f"Could not create {target}: {error}")

    windows = os.name == "nt"
    body = None if windows else SHIM % {
        "package": package, "python": interpreter, "sep": os.pathsep}
    written, refused = [], []
    for name in ["passbook", *sorted(aliases())]:
        # Windows resolves a bare `passbook` through PATHEXT, and an extensionless
        # file is not on it. The shim has to carry its own name, too: there is no
        # `$0` to read it back out of.
        shim = target / (f"{name}.cmd" if windows else name)
        if windows:
            body = SHIM_WINDOWS % {
                "name": name, "package": package, "python": interpreter}
        # Never clobber something that is not ours. A stray `passbook` binary
        # from elsewhere is the user's, and silently replacing it is the kind of
        # installer behaviour that makes people distrust installers.
        if shim.exists() and not shim.is_symlink():
            try:
                if "generated by `passbook install`" not in shim.read_text(encoding="utf-8"):
                    refused.append(name)
                    continue
            except (OSError, UnicodeDecodeError):
                refused.append(name)
                continue
        shim.unlink(missing_ok=True)
        if windows:
            shim.write_bytes(body.replace("\n", "\r\n").encode("ascii"))
        else:
            shim.write_text(body, encoding="utf-8")
            shim.chmod(0o755)
        written.append(name)

    # Decided before the store is created, so "no keys yet" still means "new
    # machine" rather than "we just made it".
    starts_fresh = _access() is not None and _access().is_new_store()
    joined = passbook.ensure(app="passbook-cli", name="PassBook")
    sealed_now = starts_fresh and _access().seal_a_new_store()

    print(f"\ncommands:  {len(written)} installed in {target}")
    # The shims point back at this directory, so it is load-bearing: moving or
    # deleting the checkout breaks them. Naming it here is cheaper than the
    # confusion later. `uv tool install` has no such coupling.
    print(f"           running from {package}")
    if refused:
        print(f"           skipped (not ours): {', '.join(refused)}")
    print(f"runtime:   {interpreter}")
    print(f"           {why}")
    print(f"store:     {passbook.describe()}")
    if joined.get("provisioned"):
        print("           created — a HivemindOS install later will adopt this same store")
    if sealed_now:
        print("reads:     sealed — values are never printed, to any caller")
        print("           agents use keys through `passbook run`; nothing else changes")
    print(f"sealing and linking: {'ready' if sealing_ready else 'UNAVAILABLE'}")
    if not sealing_ready:
        print("\n  `passbook seal` and `passbook link` need cryptography, and setup could not")
        print(f"  provide it: {why}.")
        print("  Everything else works. Re-run `passbook install` to try again.")

    on_path = any(
        Path(entry) == target
        for entry in os.environ.get("PATH", "").split(os.pathsep) if entry
    )
    if not on_path:
        print(f"\n{target} is not on your PATH yet.")
        if os.name == "nt":
            # `setx` writes the user's environment for good, which is what the
            # shell profile line does on the other platforms. It does not change
            # the session running now, so say that rather than let it look
            # broken in the very next command.
            print("Add it for good:\n")
            print(f'    setx PATH "%PATH%;{target}"')
            print("\nThen open a new terminal; `setx` does not touch this one.")
        else:
            print("Add this to your shell profile:\n")
            print(f'    export PATH="{target}:$PATH"')
    else:
        print("\nTry:  passbook-check OPENAI_API_KEY")

    # The commands are on PATH now, and nothing on the machine knows it. An
    # agent that has not been told about sealing reports a locked key as
    # missing and offers to add it again, which is how a working credential
    # gets a second copy written over the top of it.
    if not getattr(args, "no_agents", False):
        brief = _brief()
        if brief is not None:
            runtimes = brief.detected()
            if runtimes:
                written = brief.install(runtimes)
                if not getattr(args, "no_mcp", False):
                    brief.register(runtimes)
                    brief.register_hook(runtimes)
                changed = [w for w in written if w["state"] in ("briefed", "updated")]
                if changed:
                    print(f"\nagents:    briefed {len(changed)} runtime(s) — "
                          f"{', '.join(w['id'] for w in changed)}")
                    print("           they read it at the start of a session")
    return 0


# ── argument parsing ───────────────────────────────────────────────────────


# ── the relay's plan, a backup kept on it, a phone, and people ─────────────────


def _open_page(url: str) -> bool:
    """Open a web page in the person's browser. Only ever with an address a module here accepted."""
    try:
        import webbrowser
        return bool(webbrowser.open(url))
    except Exception:  # noqa: BLE001 - a machine with no browser still has the address printed
        return False


def _print_plan(plan: Mapping[str, Any]) -> None:
    import passbook_plan
    print(passbook_plan.describe(plan))
    limits, billing = plan["limits"], plan.get("billing")
    print(f"  backup on the relay: {'yes' if limits['backup'] else 'no'}    answers from a phone: {'yes' if limits['approvals'] else 'no'}")
    if billing is None:
        print(f"  relay: {plan['relay']} (no paid plans; everything it can do is on)")
        return
    source = billing.get("source")
    if source == "hivemindos":
        print("  Included with your HivemindOS plan. There is nothing to pay or cancel here.")
    elif source == "lender":
        print("  Covered by the PassBook that lends to this one. There is nothing to pay or cancel here.")
    elif source == "stripe":
        until = str(billing.get("paidUntil") or "")[:10]
        if billing.get("status") == "past_due":
            print(f"  The last payment did not go through. The plan stays on for now; fix the card with:  passbook plan billing")
        elif billing.get("renews"):
            print(f"  Renews {until}. Stop it with:  passbook plan cancel")
        else:
            print(f"  Ends {until} and will not renew. Keep it with:  passbook plan resume")
    elif not billing.get("onSale"):
        print("  Paid plans are not on sale yet.")
    else:
        prices = billing.get("prices") or {}
        sync, teams = prices.get("sync") or {}, prices.get("teams") or {}
        print(f"  PassBook Sync, ${sync.get('month')} a month or ${sync.get('year')} a year: 50 computers, a backup on the relay, answers from your phone.")
        print(f"  PassBook Teams, ${teams.get('seatMonth')} a person a month: everything in Sync, and sharing keys with other people.")
        print("  Get one with:  passbook plan subscribe sync    (add --yearly, or: teams --seats 3)")


def cmd_plan(args: argparse.Namespace) -> int:
    """What the relay carries for this PassBook, and buying more (passbook_plan.py)."""
    if _link_or_fail() is None:
        return 1
    import passbook_join
    import passbook_plan
    step = getattr(args, "plan_command", None) or "status"
    try:
        if step == "subscribe":
            made = passbook_plan.subscribe(args.plan, yearly=args.yearly, seats=args.seats)
            if made.get("changed"):
                if args.json:
                    print(json.dumps(made, indent=2))
                else:
                    print("Changed on the plan you already pay for; the difference is prorated.")
                    _print_plan(made)
                return 0
            opened = False if args.no_open else _open_page(made["url"])
            if args.json:
                print(json.dumps({"ok": True, "opened": opened, "url": made["url"]}, indent=2))
                return 0
            print("Pay in your browser. Nothing is charged until you finish there." if opened
                  else "Open this address to pay. Nothing is charged until you finish there.")
            print(f"\n    {made['url']}\n")
            print("When you are done, `passbook plan` shows the plan. It takes a few seconds.")
            return 0
        if step == "billing":
            url = passbook_plan.billing_page()
            opened = False if args.no_open else _open_page(url)
            if args.json:
                print(json.dumps({"ok": True, "opened": opened, "url": url}, indent=2))
            else:
                print("Opened your billing page." if opened else f"Open this address:\n\n    {url}\n")
            return 0
        if step == "cancel":
            plan = passbook_plan.cancel()
        elif step == "resume":
            plan = passbook_plan.resume()
        elif step == "seats":
            plan = passbook_plan.set_seats(args.count)
        else:
            plan = passbook_plan.status()
    except passbook_join.JoinError as error:
        return _fail(str(error))
    if args.json:
        print(json.dumps(plan, indent=2))
        return 0
    if step == "cancel":
        print("It will not renew. Everything stays on until the date below, and nothing already linked or backed up is removed after it.")
    _print_plan(plan)
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    """An encrypted export kept on the relay (passbook_cloud_backup.py)."""
    if _link_or_fail() is None:
        return 1
    try:
        import passbook_backup
        import passbook_cloud_backup as cloud
    except ImportError:
        return _fail("Backup is not installed on this machine.", "Run:  passbook install")
    import passbook_join
    step = getattr(args, "backup_command", None) or "list"
    try:
        if step == "list":
            rows = cloud.stored()
            allowed = True
            if args.json:
                import passbook_plan
                try:
                    allowed = bool(passbook_plan.status()["limits"]["backup"])
                except passbook_join.JoinError:
                    allowed = bool(rows)
                print(json.dumps({"ok": True, "allowed": allowed, "backups": rows}, indent=2))
                return 0
            for row in rows:
                print(f"{row['id']}  {row['at'][:16].replace('T', ' ')}  {row['bytes']:>8} bytes  {row['label']}")
            if not rows:
                print("No backups of this machine are on the relay. Make one with:  passbook backup store")
            return 0
        if step == "remove":
            cloud.remove(args.id)
            print(json.dumps({"ok": True}) if args.json else "Removed from the relay.")
            return 0
        if step == "passphrase":
            # For the window, which shows it once and hands it straight back on stdin. A terminal
            # gets one from `backup store`; anything else is refused, because a passphrase printed
            # into a pipe is a passphrase in somebody's log.
            if not args.json and not sys.stdout.isatty():
                return _fail("A passphrase is only shown in a terminal or in the app.", "Run:  passbook backup store")
            made_one = cloud.generate_passphrase()
            print(json.dumps({"ok": True, "passphrase": made_one, "minimum": cloud.MIN_PASSPHRASE}) if args.json else made_one)
            return 0
        if step == "store":
            values = _export_values("passbook-export", "back up to the relay")
            if values is None:
                return 1
            if not values:
                return _fail("There is nothing in this store to back up.")
            generated = False
            if args.password_stdin:
                passphrase = _ask_password(from_stdin=True)
            else:
                # The passphrase is the whole of the backup's protection, so by default PassBook
                # makes it. Typing one is allowed, and held to a floor (passbook_cloud_backup.py).
                first = "" if args.generate else hidden_input("Passphrase for the backup (press Return and PassBook makes one): ")
                if first:
                    cloud.check_passphrase(first)
                    if hidden_input("Again: ") != first:
                        raise ValueError("Those did not match")
                    passphrase = first
                else:
                    if not sys.stdout.isatty():
                        return _fail("A passphrase PassBook makes is only shown in a terminal or in the app.",
                                     "Run this in a terminal, or pass your own with --password-stdin.")
                    passphrase, generated = cloud.generate_passphrase(), True
                    print("\nPassBook made this passphrase. Save it in your password manager now. It is shown once:\n")
                    print(f"    {passphrase}\n")
                    print("It encrypts the backup before it leaves this machine. Nobody can reset it: if it is lost, so is the backup.")
                    input("Press Return once it is saved. ")
            cloud.check_passphrase(passphrase)
            text = passbook_backup.encrypt(values, passphrase, workspace=passbook.workspace(), machine=platform.node(),
                                           note=args.note or "")
            made = cloud.store(text, label=args.label or "")
            _record_export("export", sorted(values), "the relay")
            made["count"] = len(values)
            if args.json:
                print(json.dumps(made, indent=2))
                return 0
            print(f"\nBacked up {len(values)} key(s), encrypted with {'that' if generated else 'your'} passphrase. The relay cannot open it.")
            print("\nThis is the recovery code. It is shown once and is not saved on this machine:\n")
            print(f"    {made['code']}\n")
            print("Keep it somewhere other than the passphrase. The code fetches the backup; only the passphrase opens it.")
            print("A new machine needs both, and nobody can reset either one.")
            return 0
        # restore
        text = cloud.fetch(args.code)
        typed = _ask_password("Passphrase for the backup: ", from_stdin=args.password_stdin)
        document = None
        for attempt in cloud.candidates(typed):
            try:
                document = passbook_backup.read(text, passphrase=attempt)
                break
            except passbook_backup.BackupError as wrong:
                failure = wrong
        if document is None:
            raise failure
        incoming = passbook_backup.keys_of(document)
        if not incoming:
            return _fail("That backup has no keys in it.")
        held = set(passbook.key_names())
        fresh, clashes = sorted(set(incoming) - held), sorted(set(incoming) & held)
        if not args.dry_run:
            result = _write_values({name: incoming[name] for name in (incoming if args.overwrite else fresh)},
                                   overwrite=args.overwrite, exact=True, app="passbook-import") if (fresh or args.overwrite) else {}
            if result is None:
                return 1
            _record_export("import", sorted(incoming if args.overwrite else fresh), "the relay")
        kept = [] if args.overwrite else clashes
        if args.json:
            print(json.dumps({"ok": True, "dryRun": bool(args.dry_run), "added": fresh, "kept": kept,
                              "updated": clashes if args.overwrite else [], "count": len(incoming)}, indent=2))
            return 0
        verb = "Would add" if args.dry_run else "Added"
        print(f"{verb} {len(fresh)} key(s)." + (f" {len(clashes)} already here and {'would be ' if args.dry_run else ''}"
                                                f"{'replaced' if args.overwrite else 'kept'}." if clashes else ""))
        for name in fresh:
            print(f"  + {name}")
        return 0
    except (passbook_join.JoinError, passbook_backup.BackupError) as error:
        return _fail(str(error))
    except (EOFError, KeyboardInterrupt):
        print()
        return 1
    except (ValueError, OSError) as error:
        return _fail(str(error))


def cmd_phone(args: argparse.Namespace) -> int:
    """Answer requests from a phone (passbook_phone.py)."""
    step = getattr(args, "phone_command", None) or "list"
    if step == "ping":
        return _phone_ping()
    if _link_or_fail() is None:
        return 1
    import passbook_join
    import passbook_phone as phone
    try:
        if step == "add":
            made = phone.begin(label=args.label or "")
            if args.json:
                print(json.dumps(made, indent=2))
                return 0
            print("Open this address on your phone within 15 minutes. Until it is used, treat it as a secret:\n")
            print(f"    {made['url']}\n")
            if args.no_wait:
                print(f"Then run:  passbook phone confirm {made['id']}")
                return 0
            print("Waiting for the phone… (Ctrl-C to stop)")
            deadline = time.monotonic() + 15 * 60
            while time.monotonic() < deadline:
                seen = phone.check(made["id"])
                if seen["status"] == "joined":
                    answer = input(f"\n{seen['label']} opened it. Link this phone? [y/N] ").strip().lower()
                    if answer not in ("y", "yes"):
                        phone.remove(made["id"])
                        print("Not linked.")
                        return 1
                    done = phone.confirm(made["id"])
                    print(f"Linked {done['phone']['label']}. It can allow or deny a request to use a key, "
                          "never one to add, change or delete.")
                    return 0
                if seen["status"] in ("expired", "refused"):
                    return _fail(seen.get("detail") or "That link ran out before a phone opened it.")
                time.sleep(2.5)
            return _fail("That link ran out before a phone opened it.")
        if step == "check":
            print(json.dumps(phone.check(args.id), indent=2))
            return 0
        if step == "confirm":
            done = phone.confirm(args.id)
            print(json.dumps(done, indent=2) if args.json else f"Linked {done['phone']['label']}.")
            return 0
        if step == "remove":
            done = phone.remove(args.id)
            print(json.dumps({"ok": True}) if args.json else
                  ("Unlinked. It will be asked nothing more." if done["told"] else
                   "Unlinked here. The relay could not be told, but this machine no longer accepts that phone's answers."))
            return 0
        rows = phone.listed()
        if args.json:
            print(json.dumps({"ok": True, "phones": rows}, indent=2))
            return 0
        for row in rows:
            seen = f"last looked {row['seenAt'][:16].replace('T', ' ')}" if row["seenAt"] else "has not looked yet"
            print(f"{row['id']}  {row['label']}  linked {row['linkedAt'][:10]}  {seen}")
        if not rows:
            print("No phone is linked. Link one with:  passbook phone add")
        return 0
    except passbook_join.JoinError as error:
        return _fail(str(error))
    except (EOFError, KeyboardInterrupt):
        print()
        return 1


PING_REASON = "tell your phone a request is waiting"


def _phone_ping() -> int:
    """Tell the owner's Telegram bot a request is waiting. Run by the broker; silent, and never an error.

    Says only that something waits. Which app and which key are on the phone's page, encrypted to
    the phone; a chat service does not need them.
    """
    try:
        import passbook_alerts as alerts
        import passbook_phone
        record = alerts.settings(passbook.root())
        url = passbook_phone.page_url()
        if not record["on"] or not url or record["key"] not in set(passbook.key_names()):
            return 0
        reason = PING_REASON
        got = _balance_values("passbook-phone", [record["key"]], reason)
        if isinstance(got, int):
            return 0
        values, brokered = got
        _record_run_reads("passbook-phone", reason, [record["key"]], values, brokered)
        token = values.get(record["key"], "")
        if token and not token.startswith("hive-sealed:"):
            alerts.send(token, record["chat"], {
                "severity": "info", "title": "PassBook is waiting for you",
                "body": "An app asked to use a key. Open PassBook on your phone to allow or deny it.",
                "action": {"label": "Open PassBook", "url": url}})
    except Exception:  # noqa: BLE001 - a ping is a courtesy; the request is waiting either way
        pass
    return 0


def cmd_team(args: argparse.Namespace) -> int:
    """Share keys with other people (passbook_team.py)."""
    if _link_or_fail() is None:
        return 1
    import passbook_join
    import passbook_team as team
    step = getattr(args, "team_command", None) or "list"
    try:
        if step == "invite":
            made = team.invite(args.name, _selection_from(args), role=args.role,
                               caveats={"hosts": args.host, "commands": args.command, "apps": args.app},
                               days=args.days, live=not args.fixed, workspace=args.workspace)
            if args.json:
                print(json.dumps(made, indent=2))
                return 0 if args.no_wait else _wait_for_join(made["id"], quiet=True)
            how = "their apps can use them, and PassBook never shows them" if args.role == "use" else "they can use and see them"
            print(f"{made['name']} will get {made['describe']}: {len(made['keys'])} key(s) now ({how}).")
            if made["staying"]:
                print(f"Staying here (reach is not lendable): {', '.join(made['staying'])}")
            print(f"\nSend {made['name']} this line, to run on their own machine with PassBook installed:\n")
            print(f"    {made['command']}\n")
            print("Anyone with that line can join for the next 15 minutes, once. Send it the way you would send a password.")
            if args.no_wait:
                print("\nThen run `passbook link complete` here, or keep PassBook open, to send their keys.")
                return 0
            print("\nWaiting for them to join… (Ctrl-C to stop; the invite stays open)")
            return _wait_for_join(made["id"])
        if step == "remove":
            result = team.remove(args.did)
            if args.json:
                print(json.dumps(result, indent=2))
                return 0 if result["ok"] else 1
            print(result["detail"])
            if result["rotate"]:
                print("\nRotate these at the provider. Removing somebody cannot take back what they were sent:")
                for key in result["rotate"]:
                    print(f"  {key}")
            return 0 if result["ok"] else 1
        if step == "activity":
            rows = team.activity(limit=args.limit)
            if args.json:
                print(json.dumps({"ok": True, "events": rows}, indent=2))
                return 0
            for row in rows:
                mark = "" if row["granted"] else "  refused"
                print(f"{row['at'][:16].replace('T', ' ')}  {row['member']:<16} {row['op']:<8} {', '.join(row['keys'])}  {row['app']}{mark}")
            if not rows:
                print("Nobody you share with has reported using a key yet. Their PassBook reports every ten minutes.")
            return 0
        if step == "report":
            result = team.report()
            if args.json:
                print(json.dumps(result, indent=2))
            elif not getattr(args, "quiet", False):
                print(f"Reported {result['sent']} use(s) to {result['owners']} owner(s).")
            return 0
        rows = team.members()
        seats = {"limit": 0, "used": len(rows)}
        try:
            import passbook_plan
            plan = passbook_plan.status()
            seats = {"limit": plan["limits"]["seats"], "used": max(plan["used"]["members"], len(rows))}
        except passbook_join.JoinError:
            pass
        if args.json:
            print(json.dumps({"ok": True, "seats": seats, "members": rows}, indent=2))
            return 0
        for row in rows:
            print(f"{row['name']:<20} {row['role']:<5} {len(row['keys']):>3} key(s)  until {row['expires'][:10]}  {row['did']}")
        if not rows:
            print("This PassBook shares with nobody. Share with:  passbook team invite --name NAME --group GROUP")
        return 0
    except passbook_join.JoinError as error:
        return _fail(str(error))


def _add_invite_arguments(parser: argparse.ArgumentParser) -> None:
    """What an invite carries and for how long: the same for one of your machines and for another person."""
    parser.add_argument("--all", action="store_true", help="everything whose reach lets it leave this machine")
    parser.add_argument("--keys", nargs="+", default=[], metavar="KEY", help="these keys")
    parser.add_argument("--group", nargs="+", default=[], metavar="GROUP", help="every key in these groups")
    parser.add_argument("--project", nargs="+", default=[], metavar="PROJECT", help="every key limited to these projects")
    parser.add_argument("--umbrella", nargs="+", default=[], metavar="UMBRELLA", help="every key under these umbrellas")
    parser.add_argument("--days", type=int, default=30, help="how long each grant lasts; a live link renews")
    parser.add_argument("--fixed", action="store_true",
                        help="these keys as they are now, ending on that date; not kept current")
    parser.add_argument("--host", nargs="+", default=[], metavar="HOST", help="there, the keys may only reach these hosts")
    parser.add_argument("--command", nargs="+", default=[], metavar="CMD", help="there, only these commands receive them")
    parser.add_argument("--app", nargs="+", default=[], metavar="APP", help="there, only these apps may read them")
    parser.add_argument("--workspace", default="", help="lend from this workspace")
    parser.add_argument("--no-wait", dest="no_wait", action="store_true", help="print the invite and return")
    parser.add_argument("--json", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passbook",
        description="One credential store per machine, shared by every app that opts in.",
        epilog="Every subcommand is also available hyphenated: passbook-check, passbook-add, ...",
    )
    subs = parser.add_subparsers(dest="command", required=True)

    check = subs.add_parser(
        "check", help="report whether keys are set, locked or missing (never their values)",
        description="Set means readable here and now. Locked means it is in the store "
                    "but encrypted, and `passbook signin` will open it — it is not gone, "
                    "and adding it again would overwrite a working credential. Missing "
                    "means genuinely absent.")
    check.add_argument("keys", nargs="+")
    check.add_argument("--length", action="store_true", help="also show each value's length")
    check.add_argument("--quiet", "-q", action="store_true", help="exit code only")
    check.add_argument("--app", default="", help="who is asking; recorded")
    check.set_defaults(func=cmd_check)

    add = subs.add_parser("add", help="add keys; a bare KEY prompts without echo")
    add.add_argument("--update-services", choices=("ask", "all", "none"), default="ask",
                     help="after replacing a key, push it to the services recorded "
                          "against it. 'ask' (the default) only asks at a terminal.")
    add.add_argument("pairs", nargs="*", metavar="KEY[=value]")
    add.add_argument("--replace", action="store_true", help="overwrite a key that is already set")
    add.add_argument("--stdin", action="store_true", help="read KEY=value lines from stdin")
    add.add_argument("--from-env", dest="from_env", default="", metavar="FILE",
                     help="read KEY=value lines from a plain .env file")
    add.add_argument("--if-absent", dest="if_absent", action="store_true",
                     help="only add keys that are not already set; never prompts")
    add.add_argument("--sync", action="store_true",
                     help="also seal piped (--stdin/--from-env) keys for the paired machines "
                          "now; typed keys are sealed for them by default")
    add.add_argument("--no-sync", dest="no_sync", action="store_true",
                     help="do not seal this change for the paired machines now; the next sync pass does")
    add.add_argument("--app", default="", help="who is asking; recorded")
    add.set_defaults(func=cmd_add)

    remove = subs.add_parser("remove", aliases=["delete"], help="delete keys from the store")
    remove.add_argument("keys", nargs="+")
    remove.add_argument("--app", default="", help="who is asking; recorded")
    remove.set_defaults(func=cmd_remove)

    run = subs.add_parser("run", help="run a command with the store loaded as a base")
    run.add_argument("--app", default="", help="who is asking; recorded")
    run.add_argument("--reason", "--why", dest="reason", default="",
                     help="what the command does with the keys; recorded beside it "
                          "(else PASSBOOK_REASON; asked at a terminal)")
    run.add_argument("--only", action="append", metavar="KEY", default=[],
                     help="hand the child only these keys; repeatable")
    run.add_argument("--keep", action="append", metavar="NAME", default=[],
                     help="this name is MY configuration, not a credential: do not "
                          "let a stored value of the same name replace it; repeatable")
    run.add_argument("--used-in", dest="used_in", default="", metavar="WHERE",
                     help="record that the --only key(s) live here once the command "
                          "succeeds; for commands PassBook cannot read for itself")
    run.add_argument("--push-command", dest="push_command", default="", metavar="CMD",
                     help="with --used-in: how to push the key there again on rotation "
                          "(the value is in $KEY, never on the command line)")
    run.add_argument("--push-stdin", dest="push_stdin", action="store_true",
                     help="with --push-command: also give it the value on stdin")
    run.add_argument("--note", default="", help="with --used-in: a note kept beside it")
    run.add_argument("--capture", action="store_true",
                     help="with --only: give the command a stand-in for each key and put "
                          "the real value on the wire only to that key's own host")
    run.add_argument("--capture-host", dest="capture_host", action="append", default=[],
                     metavar="KEY=HOST",
                     help="with --capture: a host this key may be sent to, api.example.com "
                          "or .example.com; repeatable")
    run.add_argument("command", nargs=argparse.REMAINDER)
    run.set_defaults(func=cmd_run)

    get_cmd = subs.add_parser("get", help="print named values, for a script that needs them")
    get_cmd.add_argument("keys", nargs="+", metavar="KEY")
    get_cmd.add_argument("--json", action="store_true", help="as a JSON object")
    get_cmd.add_argument("--pretty", action="store_true")
    get_cmd.add_argument("--app", default="", help="who is asking; recorded")
    get_cmd.add_argument("--reason", default="", help="why; recorded")
    get_cmd.set_defaults(func=cmd_get)

    listing = subs.add_parser("list", help="list key names")
    listing.add_argument("--json", action="store_true")
    listing.add_argument("--accounts", action="store_true",
                         help="also whose provider account each key is in (an email: keep it to yourself)")
    listing.set_defaults(func=cmd_list)

    status = subs.add_parser("status", help="where the store is, how many keys, which apps")
    status.add_argument("--json", action="store_true")
    status.add_argument("--repair", action="store_true",
                        help="remove shadowed duplicate lines, keeping the last")
    status.set_defaults(func=cmd_status)

    bal = subs.add_parser("balances", help="what each service account has left, and where to top up")
    bal.add_argument("action", nargs="?", choices=["list", "enable", "disable", "status", "open", "icons", "full", "alerts", "known",
                                                  "monthly", "console-login", "console-save"],
                     default="list",
                     help="list (default); enable or disable the app's Balances page; open PROVIDER's billing page; "
                          "icons: each provider's logo from its own site; full PROVIDER AMOUNT: what a full account is; "
                          "known ACCOUNT AMOUNT|clear: the credit balance of a provider that reports only spend; "
                          "monthly ACCOUNT AMOUNT|max|ultra [DAY]|clear: credits a Claude plan adds each month (Max 100, Ultra 200), refilled on DAY, the billing day (1 if left out); "
                          "console-login/console-save PROVIDER: the window's sign-in to a provider's own console; "
                          "alerts [on|off|test|chats]: Telegram messages through your own bot when something runs low")
    bal.add_argument("provider", nargs="*", help="provider ids, as `--all` lists them (for `full`, then the amount)")
    bal.add_argument("--all", action="store_true", help="every provider PassBook knows, not only the ones you hold a key for")
    bal.add_argument("--fresh", action="store_true", help="ask the providers now, not the last two minutes' answers")
    bal.add_argument("--json", action="store_true")
    bal.add_argument("--app", default="", help="who is asking; recorded")
    bal.add_argument("--key", default="", help="alerts: the key that holds your Telegram bot's token")
    bal.add_argument("--chat", default="", help="alerts: the chat to message (a number, or a channel's @name)")
    bal.add_argument("--keys", action="store_true", help="open: the provider's page for making a key, not its billing page")
    bal.set_defaults(func=cmd_balances)

    access = subs.add_parser("access", help="the tamper-evident record of credential reads")
    access.add_argument("--limit", type=int, default=40)
    access.add_argument("--verify", action="store_true", help="check the chain and exit")
    access.set_defaults(func=cmd_access)

    seal = subs.add_parser("seal", help="encrypt every plaintext value in the store")
    seal.add_argument("--profile", default="", help="seal under this profile; omit for the active one")
    seal.add_argument("--json", action="store_true")
    seal.add_argument("--skip", nargs="+", default=[], metavar="KEY",
                      help="leave these readable — feature flags read before sign-in")
    seal.add_argument("--password-stdin", dest="password_stdin",
        action="store_true", help="read the password from stdin instead of prompting")

    unseal = subs.add_parser("unseal", help="put the store back to plaintext — the way out of sealing")
    unseal.add_argument("--profile", default="", help="which profile sealed it; omit for the active one")
    unseal.add_argument("--only", nargs="+", default=[], metavar="KEY",
                        help="release just these, and remember to leave them readable")
    unseal.add_argument("--password-stdin", dest="password_stdin",
        action="store_true", help="read the password from stdin instead of prompting")
    unseal.set_defaults(func=cmd_unseal)

    secure = subs.add_parser("secure",
                             help="encrypt the store and sign in — the whole thing, once")
    secure.add_argument("--profile-name", default="", help="name for a new profile")
    secure.add_argument("--profile", default="", help="use an existing profile")
    secure.add_argument("--skip", nargs="+", default=[], metavar="KEY",
                        help="extra keys to leave readable, on top of the public-prefix defaults")
    secure.add_argument("--for", dest="duration", default="", metavar="DURATION")
    secure.add_argument("--password-stdin", dest="password_stdin", action="store_true")
    secure.set_defaults(func=cmd_secure)

    profile_cmd = subs.add_parser("profile", help="who can open a workspace's vault")
    profile_cmd.add_argument("--json", action="store_true")
    profile_cmd.add_argument("--workspace", default="",
                             help="which workspace's profiles; omit for the active one")
    profile_cmd.set_defaults(func=cmd_profile)
    profile_subs = profile_cmd.add_subparsers(dest="profile_command")

    profile_create = profile_subs.add_parser("create", help="create a profile with a vault password")
    profile_create.add_argument("label", help="what to call it")
    profile_create.add_argument("--use", action="store_true",
                                help="also make it the profile you sign in to")
    profile_create.add_argument("--workspace", default="",
                                help="give this workspace a key of its own")
    profile_create.add_argument("--password-stdin", dest="password_stdin",
        action="store_true", help="read the password from stdin instead of prompting")
    profile_create.add_argument("--same-as", dest="same_as", default="", metavar="WORKSPACE",
                                help="use the password of this workspace (checked by opening it)")
    profile_create.set_defaults(json=False, func=cmd_profile_create)

    profile_use = profile_subs.add_parser("use", help="make a profile the active one")
    profile_use.add_argument("label")
    profile_use.set_defaults(json=False, func=cmd_profile_use)

    profile_remove = profile_subs.add_parser("remove", help="forget a profile and everything it sealed")
    profile_remove.add_argument("label")
    profile_remove.add_argument("--yes", action="store_true", help="confirm the loss")
    profile_remove.set_defaults(json=False, func=cmd_profile_remove)

    profile_device = profile_subs.add_parser(
        "trust-device", help="let this machine open the vault unattended (weaker)")
    profile_device.add_argument("--profile", default="")
    profile_device.add_argument("--yes", action="store_true", help="accept the trade-off")
    profile_device.add_argument("--password-stdin", dest="password_stdin",
        action="store_true", help="read the password from stdin instead of prompting")
    profile_device.add_argument("--workspace", default="", help="with --app-key: which workspace's vault")
    profile_device.add_argument("--app-key", dest="app_key", action="store_true",
                                help="for the PassBook app: wrap under a key the app keeps, read from stdin as "
                                     "`<factor id> <key>` after the password")
    profile_device.add_argument("--from-device", dest="from_device", action="store_true",
                                help="with --app-key: open with the keystore copy being replaced, not the password")
    profile_device.set_defaults(json=False, func=cmd_profile_device)

    profile_devices = profile_subs.add_parser(
        "device", help="this vault's device factors and who keeps each key")
    profile_devices.add_argument("--profile", default="")
    profile_devices.add_argument("--workspace", default="")
    profile_devices.add_argument("--json", action="store_true")
    profile_devices.set_defaults(func=cmd_profile_device_factors)

    profile_undevice = profile_subs.add_parser(
        "untrust-device", help="take back unattended opening; a person is needed again")
    profile_undevice.add_argument("--profile", default="")
    profile_undevice.add_argument("--yes", action="store_true", help="accept the trade-off")
    profile_undevice.add_argument("--factor", default="", help="remove this one device factor only")
    profile_undevice.add_argument("--workspace", default="", help="with --factor: which workspace's vault")
    profile_undevice.set_defaults(json=False, func=cmd_profile_untrust_device)


    signin = subs.add_parser("signin", help="set up or open the vault so apps can use credentials")
    signin.add_argument("--profile", default="", help="which profile; omit for the active one")
    signin.add_argument("--workspace", default="",
                        help="which workspace to open; omit for the active one")
    signin.add_argument("--for", dest="duration", default="", metavar="DURATION",
                        help="how long to stay open: 8h, 2d, or `always`. Omit it and "
                             "the workspace keeps whatever it is already on, or `always` "
                             "if it is not open yet")
    signin.add_argument("--device", action="store_true",
                        help="use this machine's device factor instead of a password")
    signin.add_argument("--device-key-stdin", dest="device_key_stdin", action="store_true",
                        help="for the PassBook app: open with the device key the app keeps, read from stdin "
                             "as `<factor id> <key>`")
    signin.add_argument("--passkey", default="", metavar="CREDENTIAL_ID",
                        help="sign in with a passkey; its PRF secret is read from stdin")
    signin.add_argument("--recovery", action="store_true",
                        help="sign in with a recovery code instead of the password")
    signin.add_argument("--password-stdin", dest="password_stdin",
        action="store_true", help="read the password from stdin instead of prompting")
    signin.add_argument("--ask", default=None, metavar="WHY",
                        help="for agents: ask the owner to approve in PassBook's window, "
                             "saying why, and wait until the vault is open")
    signin.add_argument("--by", default="", metavar="NAME",
                        help="with --ask: who is asking, as the window names it "
                             "(default: the agent this runs under)")
    signin.add_argument("--wait", type=float, default=300.0, metavar="SECONDS",
                        help="with --ask: how long to wait for the approval (default 300)")
    signin.set_defaults(func=cmd_signin)

    password_cmd = subs.add_parser("password", help="change this machine's vault password")
    password_cmd.add_argument("--workspace", default="", help="which workspace's vault; omit for the active one")
    password_cmd.add_argument("--password-stdin", dest="password_stdin", action="store_true",
                              help="read the current password, then the new one, from stdin: one a line")
    password_cmd.set_defaults(func=cmd_password)

    focus_cmd = subs.add_parser("focus", help="whether a Focus mode hides PassBook's requests from you")
    focus_cmd.add_argument("--json", action="store_true")
    focus_cmd.add_argument("--open", choices=["focus", "notifications"], default="",
                           help="open that page of the system's settings")
    focus_cmd.set_defaults(func=cmd_focus)

    vault_cmd = subs.add_parser("vault", help="is the vault open, and who can open it")
    vault_cmd.add_argument("--json", action="store_true")
    vault_cmd.add_argument("--stay-open", dest="stay_open", nargs="?", const="",
                           choices=["on", "off", ""],
                           help="whether a reboot opens the vault by itself; "
                                "omit a value to see the current setting")
    vault_cmd.add_argument("--yes", action="store_true", help="accept the trade-off")
    vault_cmd.add_argument("--password-stdin", dest="password_stdin",
                           action="store_true", help="read the password from stdin")
    vault_cmd.add_argument("--app-agent", dest="app_agent", default="", metavar="PROGRAM",
                           help="for the PassBook app, with --stay-open on: the app opens the vault at "
                                "login with the key it keeps; nothing goes into the keystore")
    vault_cmd.set_defaults(func=cmd_vault)

    passkey_cmd = subs.add_parser("passkey", help="passkeys that can open a profile")
    passkey_cmd.add_argument("--json", action="store_true")
    passkey_cmd.set_defaults(func=cmd_passkey)
    passkey_subs = passkey_cmd.add_subparsers(dest="passkey_command")

    passkey_enrol = passkey_subs.add_parser(
        "enrol", aliases=["enroll", "add"],
        help="add a passkey, reading its PRF secret from stdin")
    passkey_enrol.add_argument("--credential-id", required=True,
                               help="the WebAuthn credential id it belongs to")
    passkey_enrol.add_argument("--label", default="passkey")
    passkey_enrol.add_argument("--rp-id", default="", help="the relying party it was made for")
    passkey_enrol.add_argument("--profile", default="")
    passkey_enrol.add_argument("--workspace", default="",
                               help="which workspace's vault; omit for the active one")
    passkey_enrol.add_argument("--password-stdin", dest="password_stdin", action="store_true",
                               help="read the vault password from stdin, after the PRF secret")
    passkey_enrol.set_defaults(json=False, func=cmd_passkey_enrol)

    services_parser = subs.add_parser(
        "services", help="which services hold a key, and how it got there")
    services_parser.add_argument("--json", action="store_true")
    services_parser.set_defaults(func=cmd_services)
    services_subs = services_parser.add_subparsers(dest="services_command")

    services_list = services_subs.add_parser("list", help="show the recorded services")
    services_list.add_argument("key", nargs="?", default="")
    services_list.add_argument("--json", action="store_true")
    services_list.set_defaults(func=cmd_services)

    services_attach = services_subs.add_parser(
        "attach", help="record that a service holds this key, and how to put it there")
    services_attach.add_argument("key")
    services_attach.add_argument("service", help="a label, e.g. hivemindos-website")
    services_attach.add_argument("--command", required=True,
                                 help="the command that puts the key there. It runs with "
                                      "$KEY in its environment; never put the value in it.")
    services_attach.add_argument("--stdin", action="store_true",
                                 help="also feed the value on stdin, for `wrangler secret put` and friends")
    services_attach.add_argument("--cwd", default="", help="run the command in this directory")
    services_attach.set_defaults(json=False, func=cmd_services_attach)

    services_detach = services_subs.add_parser("detach", help="forget one service for a key")
    services_detach.add_argument("key")
    services_detach.add_argument("service")
    services_detach.set_defaults(json=False, func=cmd_services_detach)

    services_update = services_subs.add_parser(
        "update", help="push the key's current value to the services that hold it")
    services_update.add_argument("key")
    services_update.add_argument("--only", default="",
                                 help="a subset: numbers like 1,3 or service names. Default is all.")
    services_update.add_argument("--dry-run", action="store_true",
                                 help="say what would run, and run nothing")
    services_update.set_defaults(json=False, func=cmd_services_update)

    services_retry = services_subs.add_parser(
        "retry", help="push again to the services whose last push failed")
    services_retry.add_argument("key", nargs="?", default="")
    services_retry.set_defaults(json=False, func=cmd_services_retry)

    push_cmd = subs.add_parser(
        "push", help="put a key on a service (Worker, GitHub, Vercel, Fly…) and remember it",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="sinks for --to:\n" + _sink_help())
    push_cmd.add_argument("key")
    push_cmd.add_argument("--to", action="append", default=[], metavar="SINK",
                          help="where to put it; repeatable. Omit to push everywhere it "
                               "is already recorded")
    push_cmd.add_argument("--dry-run", action="store_true", help="show the commands; run nothing")
    push_cmd.add_argument("--env", default="", help="with gh:OWNER/REPO, that repository's "
                                                    "deployment environment")
    push_cmd.add_argument("--visibility", default="", choices=["", "private", "all"],
                          help="with gh-org:ORG, which repositories may use it")
    push_cmd.add_argument("--overwrite", action="store_true",
                          help="replace a GitHub secret that already exists")
    push_cmd.add_argument("--app", default="", help="who is asking; recorded")
    push_cmd.set_defaults(func=cmd_push)

    github_cmd = subs.add_parser(
        "github", help="connect GitHub and send keys to it as Actions secrets")
    github_cmd.set_defaults(func=cmd_github_status, json=False)
    github_subs = github_cmd.add_subparsers(dest="github_command")
    gh_status = github_subs.add_parser("status", help="whether GitHub is connected, and as whom")
    gh_status.add_argument("--json", action="store_true")
    gh_status.set_defaults(func=cmd_github_status)
    gh_connect = github_subs.add_parser("connect", help="connect a GitHub account")
    gh_connect.add_argument("--device", action="store_true",
                            help="sign in on github.com with a code (needs --client-id)")
    gh_connect.add_argument("--client-id", dest="client_id", default="",
                            help="your GitHub OAuth app's client id, with device flow on")
    gh_connect.add_argument("--from-gh", dest="from_gh", action="store_true",
                            help="copy the GitHub CLI's login, after a yes")
    gh_connect.add_argument("--token-stdin", dest="token_stdin", action="store_true",
                            help="read a token from stdin")
    gh_connect.add_argument("--org", action="store_true",
                            help="also ask for admin:org, for organisation secrets")
    gh_connect.add_argument("--yes", action="store_true")
    gh_connect.add_argument("--json", action="store_true")
    gh_connect.add_argument("--app", default="", help="who is asking; recorded")
    gh_connect.set_defaults(func=cmd_github_connect)
    gh_disconnect = github_subs.add_parser("disconnect", help="forget the GitHub connection")
    gh_disconnect.add_argument("--yes", action="store_true")
    gh_disconnect.add_argument("--json", action="store_true")
    gh_disconnect.add_argument("--app", default="", help="who is asking; recorded")
    gh_disconnect.set_defaults(func=cmd_github_disconnect)
    gh_targets = github_subs.add_parser("targets", help="repositories and organisations you can use")
    gh_targets.add_argument("--json", action="store_true")
    gh_targets.set_defaults(func=cmd_github_targets)
    gh_envs = github_subs.add_parser("environments", help="a repository's deployment environments")
    gh_envs.add_argument("repo")
    gh_envs.add_argument("--json", action="store_true")
    gh_envs.set_defaults(func=cmd_github_environments)
    gh_check = github_subs.add_parser("check", help="which secret names already exist there")
    gh_check.add_argument("names", nargs="+")
    gh_check.add_argument("--repo", default="")
    gh_check.add_argument("--env", default="")
    gh_check.add_argument("--org", default="")
    gh_check.add_argument("--visibility", default="private", choices=["private", "all"])
    gh_check.add_argument("--json", action="store_true")
    gh_check.set_defaults(func=cmd_github_check)
    gh_push = github_subs.add_parser(
        "push", help="send keys as GitHub secrets; asks for everything it is not told")
    gh_push.add_argument("keys", nargs="*", metavar="KEY")
    gh_push.add_argument("--repo", default="", help="OWNER/NAME")
    gh_push.add_argument("--env", default="", help="a deployment environment of --repo")
    gh_push.add_argument("--org", default="", help="an organisation secret instead")
    gh_push.add_argument("--visibility", default="private", choices=["private", "all"])
    gh_push.add_argument("--name", action="append", default=[], metavar="KEY=SECRET_NAME",
                         help="send KEY under another secret name; repeatable")
    gh_push.add_argument("--overwrite", action="store_true",
                         help="replace secrets that already exist")
    gh_push.add_argument("--yes", action="store_true", help="skip the review question")
    gh_push.add_argument("--plan-stdin", dest="plan_stdin", action="store_true",
                         help="read {target, items, overwrite} as JSON from stdin (the window)")
    gh_push.add_argument("--app", default="", help="who is asking; recorded")
    gh_push.set_defaults(func=cmd_github_push)

    used_in_cmd = subs.add_parser(
        "used-in", help="places a key lives that PassBook cannot push to, noted by hand",
        description="passbook used-in KEY add \"where\" [--note …] | "
                    "passbook used-in KEY remove \"where\" | passbook used-in [KEY] [list]")
    used_in_cmd.add_argument("words", nargs="*", metavar="KEY add|remove|list WHERE")
    used_in_cmd.add_argument("--note", default="", help="kept beside the place")
    used_in_cmd.add_argument("--json", action="store_true")
    used_in_cmd.set_defaults(func=cmd_used_in)

    stale_cmd = subs.add_parser(
        "stale", help="copies of replaced keys left in env files, found by value; --fix replaces them",
        description="passbook stale [--fix] [--full] [--json] | passbook stale --watch PATH | --unwatch PATH")
    stale_cmd.add_argument("--fix", action="store_true",
                           help="put the current value in each stale copy (backup kept; snapshots never changed)")
    stale_cmd.add_argument("--full", action="store_true", help="walk the home folder again now")
    stale_cmd.add_argument("--watch", action="append", metavar="PATH", help="also look at PATH from now on")
    stale_cmd.add_argument("--unwatch", action="append", metavar="PATH", help="stop looking at PATH")
    stale_cmd.add_argument("--quiet", action="store_true")
    stale_cmd.add_argument("--json", action="store_true")
    stale_cmd.add_argument("--app", default="", help="who is asking; recorded")
    stale_cmd.set_defaults(func=cmd_stale)

    account_cmd = subs.add_parser(
        "account", help="which provider account each key belongs to: sign-in email, method, name",
        description="passbook account [list] | passbook account KEY | "
                    "passbook account set KEY --email … --via google|github|password [--account …] [--note …] | "
                    "passbook account clear KEY | passbook account lookup [KEY …] [--fresh]")
    account_cmd.add_argument("words", nargs="*", metavar="set|clear|lookup|list KEY")
    account_cmd.add_argument("--email", default=None, help="set: the email the account signs in with")
    account_cmd.add_argument("--via", default=None,
                             help="set: how it signs in (google, github, microsoft, apple, gitlab, password, "
                                  "email-link, sso, other)")
    account_cmd.add_argument("--account", default=None, help="set: the account, organization or team name")
    account_cmd.add_argument("--note", default=None, help="set: one line agents are shown beside the key: what it is for, its limits, when not to use it")
    account_cmd.add_argument("--fresh", action="store_true", help="lookup: ask again even for a key already asked")
    account_cmd.add_argument("--json", action="store_true")
    account_cmd.add_argument("--app", default="", help="who is asking; recorded")
    account_cmd.set_defaults(func=cmd_account)

    rotate_cmd = subs.add_parser(
        "rotate", help="replace a key, push it everywhere it lives, keep the old one until "
                       "you confirm")
    rotate_cmd.add_argument("key")
    rotate_cmd.add_argument("--stdin", action="store_true", help="read the new value from stdin")
    rotate_cmd.add_argument("--confirm", action="store_true",
                            help="the new value works: stop keeping the previous one")
    rotate_cmd.add_argument("--status", action="store_true",
                            help="where this key lives and whether a rotation is open, as JSON; changes nothing")
    rotate_cmd.add_argument("--json", action="store_true", help="answer once, as JSON, with what was said and where things stand")
    rotate_cmd.add_argument("--rollback", action="store_true",
                            help="put the previous value back, and push it to the services "
                                 "that got the new one")
    rotate_cmd.add_argument("--no-push", dest="no_push", action="store_true",
                            help="change the store only; push later with services update")
    rotate_cmd.add_argument("--no-sync", dest="no_sync", action="store_true",
                            help="do not seal the new value for the paired machines now")
    rotate_cmd.add_argument("--only", default="",
                            help="push to these services only: numbers or names, e.g. 1,3")
    rotate_cmd.add_argument("--app", default="", help="who is asking; recorded")
    rotate_cmd.set_defaults(func=cmd_rotate)

    sink_cmd = subs.add_parser(
        "sink", help="a push no installed tool can do by name (used by recorded commands)")
    sink_cmd.add_argument("sink_kind", choices=["cf-secrets-store", "gh-secret", "env-file"])
    sink_cmd.add_argument("rest", nargs=argparse.REMAINDER,
                          help="cf-secrets-store STORE NAME [--scopes S] | "
                               "gh-secret NAME (--repo R [--env E] | --org O [--visibility V])")
    sink_cmd.set_defaults(func=cmd_sink)

    standing_parser = subs.add_parser(
        "standing", help="keys an app may use while the vault is locked")
    standing_parser.add_argument("--json", action="store_true")
    standing_parser.set_defaults(func=cmd_standing)
    standing_subs = standing_parser.add_subparsers(dest="standing_command")

    standing_list = standing_subs.add_parser("list", help="show every standing grant")
    standing_list.add_argument("--json", action="store_true")
    standing_list.set_defaults(func=cmd_standing)

    standing_add = standing_subs.add_parser(
        "add", help="let an app use a key while the vault is locked (asks for the password)")
    standing_add.add_argument("keys", nargs="+", metavar="KEY")
    standing_add.add_argument("--app", action="append", default=[], required=True,
                              help="the app that may use it; repeat for more than one")
    standing_add.add_argument("--yes", action="store_true", help="accept the stated cost")
    standing_add.add_argument("--password-stdin", dest="password_stdin", action="store_true",
                              help="read the vault password from stdin")
    standing_add.set_defaults(json=False, func=cmd_standing_add)

    standing_remove = standing_subs.add_parser(
        "remove", help="take standing access away, from one app or from every app")
    standing_remove.add_argument("keys", nargs="+", metavar="KEY")
    standing_remove.add_argument("--app", action="append", default=[],
                                 help="only this app; omit for every app")
    standing_remove.set_defaults(json=False, func=cmd_standing_remove)

    oauth = subs.add_parser("oauth", help="sign-ins this machine holds, kept alive")
    oauth.add_argument("--json", action="store_true")
    oauth.set_defaults(func=cmd_oauth)
    oauth_subs = oauth.add_subparsers(dest="oauth_command")

    oauth_add = oauth_subs.add_parser("add", help="describe a sign-in (does not connect it)")
    oauth_add.add_argument("provider", help="google, github, microsoft, or custom")
    oauth_add.add_argument("label", nargs="?", default="", help="e.g. work — lets you hold several")
    oauth_add.add_argument("--client-id", required=True, help="the client you registered")
    oauth_add.add_argument("--client-secret-stdin", action="store_true",
                           help="read a confidential client's secret from stdin")
    oauth_add.add_argument("--authorize-url", default="", help="for a custom provider")
    oauth_add.add_argument("--token-url", default="", help="for a custom provider")
    oauth_add.add_argument("--scope", default="")
    oauth_add.add_argument("--key-prefix", default="", help="names the store keys; derived if omitted")
    oauth_add.add_argument("--redirect-port", type=int, default=0,
                           help="fixed port, when the provider registered one")
    oauth_add.set_defaults(json=False, func=cmd_oauth_add)

    oauth_connect = oauth_subs.add_parser("connect", help="sign in through the browser")
    oauth_connect.add_argument("id")
    oauth_connect.add_argument("--port", type=int, default=0)
    oauth_connect.add_argument("--timeout", type=float, default=180.0)
    oauth_connect.add_argument("--no-browser", action="store_true")
    oauth_connect.set_defaults(json=False, func=cmd_oauth_connect)

    oauth_refresh = oauth_subs.add_parser("refresh", help="renew now, without waiting for expiry")
    oauth_refresh.add_argument("id")
    oauth_refresh.set_defaults(json=False, func=cmd_oauth_refresh)

    oauth_remove = oauth_subs.add_parser("remove", aliases=["disconnect"], help="forget a sign-in")
    oauth_remove.add_argument("id")
    oauth_remove.add_argument("--yes", action="store_true")
    oauth_remove.add_argument("--keep-tokens", action="store_true",
                              help="forget the sign-in but leave its keys in the store")
    oauth_remove.set_defaults(json=False, func=cmd_oauth_remove)

    parser.add_argument("--version", action="store_true",
                        help="print the installed version and exit")

    brief_cmd = subs.add_parser(
        "brief", help="tell the coding agents on this machine that PassBook is here")
    brief_cmd.add_argument("--json", action="store_true")
    brief_cmd.set_defaults(func=cmd_brief)
    brief_subs = brief_cmd.add_subparsers(dest="brief_command")

    brief_install = brief_subs.add_parser(
        "install", help="write the brief into every runtime found here")
    brief_install.add_argument("--only", default="",
                               help="comma-separated runtime ids instead of every one found")
    brief_install.add_argument("--no-mcp", action="store_true",
                               help="write the brief but do not register the MCP server")
    brief_install.add_argument("--no-prompt", action="store_true",
                               help="do not add the hook that asks in Claude Code's own permission prompt")
    brief_install.set_defaults(json=False, func=cmd_brief_install)

    brief_remove = brief_subs.add_parser("remove", help="take the brief back out")
    brief_remove.add_argument("--only", default="")
    brief_remove.set_defaults(json=False, func=cmd_brief_remove)

    hook_cmd = subs.add_parser(
        "hook", help="Claude Code's PreToolUse hook: asks for a key in its own permission prompt")
    hook_cmd.add_argument("runtime", choices=["claude-code"])
    hook_cmd.set_defaults(func=lambda _args: __import__("passbook_hook").main())

    update_cmd = subs.add_parser("update", help="move this copy to the newest release")
    update_cmd.add_argument("--check", action="store_true",
                            help="say whether one is available and stop")
    update_cmd.add_argument("--json", action="store_true")
    update_cmd.set_defaults(func=cmd_update)

    mcp = subs.add_parser("mcp", help="speak MCP on stdio so any agent can find these credentials")
    mcp.set_defaults(func=cmd_mcp)

    umbrella_cmd = subs.add_parser(
        "umbrella", help="cover several projects with one set of keys")
    umbrella_cmd.add_argument("--json", action="store_true")
    umbrella_cmd.set_defaults(func=cmd_umbrella)
    u_subs = umbrella_cmd.add_subparsers(dest="umbrella_command")

    u_new = u_subs.add_parser("new", help="create one; closed and unlisted by default")
    u_new.add_argument("name")
    u_new.add_argument("--tag", action="append", metavar="TAG",
                       help="what it is for; agents read these when it is shown to them")
    u_new.add_argument("--note", default="", help="one line an agent can read")
    u_new.add_argument("--everyone", action="store_true", help="usable from every project")
    u_new.add_argument("--listed", action="store_true", help="agents are told it exists")
    u_new.set_defaults(json=False, func=cmd_umbrella_new)

    u_cover = u_subs.add_parser("cover", help="put a project under it")
    u_cover.add_argument("umbrella")
    u_cover.add_argument("projects", nargs="+", metavar="PROJECT")
    u_cover.set_defaults(json=False, func=cmd_umbrella_cover)

    u_uncover = u_subs.add_parser("uncover", help="take a project out")
    u_uncover.add_argument("umbrella")
    u_uncover.add_argument("projects", nargs="+", metavar="PROJECT")
    u_uncover.set_defaults(json=False, func=cmd_umbrella_uncover)

    u_add = u_subs.add_parser("add", help="put keys under it")
    u_add.add_argument("umbrella")
    u_add.add_argument("keys", nargs="+", metavar="KEY")
    u_add.set_defaults(json=False, func=cmd_umbrella_add)

    u_rm = u_subs.add_parser("remove", help="take keys out from under it")
    u_rm.add_argument("keys", nargs="+", metavar="KEY")
    u_rm.set_defaults(json=False, func=cmd_umbrella_remove)

    u_reach = u_subs.add_parser("reach", help="who may USE it")
    u_reach.add_argument("umbrella")
    u_reach.add_argument("reach", choices=("members", "everyone"))
    u_reach.set_defaults(json=False, func=cmd_umbrella_reach)

    u_show = u_subs.add_parser("show-agents", help="whether agents are told it exists")
    u_show.add_argument("umbrella")
    u_show.add_argument("--hide", action="store_true", help="stop telling them")
    u_show.set_defaults(json=False, func=cmd_umbrella_show_agents)

    u_open = u_subs.add_parser("open", help="every project, and agents can see it")
    u_open.add_argument("umbrella")
    u_open.set_defaults(json=False, func=cmd_umbrella_open)

    u_close = u_subs.add_parser("close", help="its own projects, and not advertised")
    u_close.add_argument("umbrella")
    u_close.set_defaults(json=False, func=cmd_umbrella_close)

    u_tag = u_subs.add_parser("tag", help="what it is for")
    u_tag.add_argument("umbrella")
    u_tag.add_argument("--tag", action="append", metavar="TAG")
    u_tag.add_argument("--note", default=None)
    u_tag.set_defaults(json=False, func=cmd_umbrella_tag)

    u_del = u_subs.add_parser("delete", help="remove it; its keys stop being limited")
    u_del.add_argument("umbrella")
    u_del.set_defaults(json=False, func=cmd_umbrella_delete)

    group_cmd = subs.add_parser("group", help="how the store is arranged")
    group_cmd.add_argument("--json", action="store_true")
    group_cmd.add_argument("-v", "--verbose", action="store_true", help="list the keys in each group")
    group_cmd.set_defaults(func=cmd_group)
    group_subs = group_cmd.add_subparsers(dest="group_command")
    group_set = group_subs.add_parser("set", help="pin keys to a group; empty group returns to inference")
    group_set.add_argument("group")
    group_set.add_argument("keys", nargs="+", metavar="KEY")
    group_set.set_defaults(json=False, verbose=False, func=cmd_group_set)

    # No positional on the parent: an optional positional beside subparsers makes
    # `apps set KEY` ambiguous, and argparse resolves it by trying to parse the
    # key as a subcommand.
    #
    # `agents` is the name this had when the page was called Agents, and the
    # things it lists turned out to be daemons, command lines and builds. The
    # alias stays because someone's script says `agents`, and breaking that to
    # win a naming argument is not worth it.
    apps_cmd = subs.add_parser("apps", aliases=["agents"], help="who each key is for")
    apps_cmd.add_argument("--json", action="store_true")
    apps_cmd.set_defaults(key="", func=cmd_agents)
    agents_subs = apps_cmd.add_subparsers(dest="apps_command")

    agents_show = agents_subs.add_parser("show", help="the audience for one key")
    agents_show.add_argument("key")
    agents_show.set_defaults(json=False, func=cmd_agents)
    agents_set = agents_subs.add_parser("set", help="limit or open up one key")
    agents_set.add_argument("key")
    agents_set.add_argument("--everyone", action="store_true", help="the default: every app")
    agents_set.add_argument("--only", nargs="+", metavar="APP", help="only these apps")
    agents_set.add_argument("--block", nargs="+", metavar="APP", help="every app except these")
    agents_set.set_defaults(json=False, func=cmd_agents_set)

    # No positional on the parent — an optional one beside subparsers makes
    # `scope set KEY` parse the key as a subcommand. Same trap as `apps`.
    scope_cmd = subs.add_parser("scope", help="how far each key reaches across workspaces")
    scope_cmd.add_argument("--json", action="store_true")
    scope_cmd.set_defaults(key="", func=cmd_scope)
    scope_subs = scope_cmd.add_subparsers(dest="scope_command")
    scope_show = scope_subs.add_parser("show", help="one key's reach")
    scope_show.add_argument("key")
    scope_show.set_defaults(json=False, func=cmd_scope)
    scope_set = scope_subs.add_parser("set", help="set the reach of one key or many")
    scope_set.add_argument("keys", nargs="+", metavar="KEY")
    scope_set.add_argument("--workspace", action="store_true", help="this workspace only")
    scope_set.add_argument("--machine", action="store_true", help="every workspace on this machine")
    scope_set.add_argument("--tailnet", action="store_true",
                           help="as machine, and lendable to linked machines")
    scope_set.set_defaults(json=False, key="", func=cmd_scope_set)

    confirm_cmd = subs.add_parser("confirm", help="which changes stop and ask first")
    confirm_cmd.add_argument("op", nargs="?", default="", choices=["", "add", "modify", "delete"],
                             help="the change to turn on (or off, with --off)")
    confirm_cmd.add_argument("--off", action="store_true", help="turn it off instead")
    confirm_cmd.add_argument("--json", action="store_true")
    confirm_cmd.set_defaults(func=cmd_confirm)

    projects_cmd = subs.add_parser("projects", help="which projects each key is for")
    projects_cmd.add_argument("--json", action="store_true")
    projects_cmd.set_defaults(func=cmd_projects)
    projects_subs = projects_cmd.add_subparsers(dest="projects_command")
    projects_show = projects_subs.add_parser("show", help="every key's projects")
    projects_show.add_argument("--json", action="store_true")
    projects_show.set_defaults(func=cmd_projects)
    projects_set = projects_subs.add_parser("set", help="limit one key or many to projects")
    projects_set.add_argument("keys", nargs="+", metavar="KEY")
    projects_set.add_argument("--every", action="store_true", help="readable from every project")
    projects_set.add_argument("--only", nargs="+", default=[], metavar="PROJECT",
                              help="readable ONLY from these projects")
    projects_set.add_argument("--without", nargs="+", default=[], metavar="PROJECT",
                              help="readable from every project EXCEPT these")
    projects_set.set_defaults(json=False, func=cmd_projects_set)

    export_cmd = subs.add_parser("export", help="write this store to a file")
    export_cmd.add_argument("file")
    export_cmd.add_argument("--plain", action="store_true",
                            help="readable KEY=value lines (needs --i-understand)")
    export_cmd.add_argument("--i-understand", dest="i_understand", action="store_true",
                            help="acknowledge that a plaintext export is every value in the clear")
    export_cmd.add_argument("--gpg", action="store_true", help="armoured GPG instead")
    export_cmd.add_argument("--recipient", default="",
                            help="GPG recipient key id; without one, GPG is symmetric")
    export_cmd.add_argument("--note", default="", help="a line to carry with the export")
    export_cmd.add_argument("--password-stdin", dest="password_stdin", action="store_true",
                            help="read the passphrase from stdin instead of prompting")
    export_cmd.set_defaults(func=cmd_export)

    import_cmd = subs.add_parser("import", help="read an export into this store")
    import_cmd.add_argument("file")
    import_cmd.add_argument("--overwrite", action="store_true",
                            help="replace keys this store already holds")
    import_cmd.add_argument("--dry-run", dest="dry_run", action="store_true",
                            help="say what would change, and change nothing")
    import_cmd.add_argument("--recipient-key", dest="recipient_key", action="store_true",
                            help="a GPG export encrypted to your key, so gpg-agent has the passphrase")
    import_cmd.add_argument("--password-stdin", dest="password_stdin", action="store_true")
    import_cmd.add_argument("--json", action="store_true",
                            help="with --dry-run, describe the file as JSON")
    import_cmd.add_argument("--only", nargs="+", metavar="KEY", default=None,
                            help="import just these keys, not everything in the file")
    import_cmd.add_argument("--as", dest="rename", nargs="+", metavar="OLD=NEW", default=None,
                            help="import OLD under the name NEW, to keep both")
    import_cmd.set_defaults(func=cmd_import)

    recovery_cmd = subs.add_parser("recovery", help="mint a code that opens the vault without the password")
    recovery_cmd.add_argument("--profile", default="")
    recovery_cmd.add_argument("--label", default="recovery code")
    recovery_cmd.add_argument("--password-stdin", dest="password_stdin", action="store_true")
    recovery_cmd.set_defaults(func=cmd_recovery)

    forget_cmd = subs.add_parser("forget", help="stop counting a tailnet machine as holding this store")
    forget_cmd.add_argument("host")
    forget_cmd.set_defaults(func=cmd_forget)

    sync_cmd = subs.add_parser("sync", help="exchange keys with the machines paired with this one, sealed to each")
    sync_cmd.add_argument("--apply", action="store_true",
                          help="take what paired machines sealed for this one, and seal this machine's keys "
                               "for them (default is a dry run)")
    sync_cmd.add_argument("--from", dest="from_peer", default="", metavar="HOST",
                          help="only this machine, rather than every one on the network")
    sync_cmd.add_argument("--backfill-meta", dest="backfill_meta", action="store_true",
                          help="date keys carrying no timestamp: a paired machine's value never replaces "
                               "one this machine cannot date")
    sync_cmd.add_argument("--live", action="store_true", help="exchange directly with online paired devices (with --apply)")
    sync_cmd.add_argument("--status", action="store_true",
                          help="which machines have which keys, and when keys last moved; "
                               "names and counts only, nothing is opened or changed")
    sync_cmd.add_argument("--progress", action="store_true",
                          help="with --status: say on stderr, one JSON line each, which machines are "
                               "being asked and when each answers")
    sync_cmd.add_argument("--maintenance", action="store_true",
                          help="date undated keys and exchange in one pass; for a periodic job")
    # How the plaintext sync was steered, before keys travelled only sealed to paired machines (2026-11-29).
    # Accepted and ignored: a collector installed before then still passes them.
    sync_cmd.add_argument("--repair", action="store_true", help=argparse.SUPPRESS)
    sync_cmd.add_argument("--no-adopt", dest="no_adopt", action="store_true", help=argparse.SUPPRESS)
    sync_cmd.add_argument("--conflict", default="newest", help=argparse.SUPPRESS)
    sync_cmd.add_argument("--push-missing", dest="push_missing", action="store_true", help=argparse.SUPPRESS)
    sync_cmd.add_argument("--retry-pending", dest="retry_pending", action="store_true", help=argparse.SUPPRESS)
    sync_cmd.add_argument("--json", action="store_true")
    sync_cmd.set_defaults(func=cmd_sync)

    workspace_cmd = subs.add_parser("workspace", help="which workspace this machine acts for")
    workspace_cmd.add_argument("--json", action="store_true")
    workspace_cmd.set_defaults(func=cmd_workspace)
    workspace_subs = workspace_cmd.add_subparsers(dest="workspace_command")
    workspace_list = workspace_subs.add_parser("list", help="every workspace on this machine")
    workspace_list.add_argument("--json", action="store_true")
    workspace_list.set_defaults(func=cmd_workspace)
    workspace_show = workspace_subs.add_parser("show", help="the active workspace")
    workspace_show.add_argument("--json", action="store_true")
    workspace_show.set_defaults(func=cmd_workspace)
    workspace_use = workspace_subs.add_parser("use", help="switch the active workspace")
    workspace_use.add_argument("name")
    workspace_use.set_defaults(json=False, func=cmd_workspace_use)

    matrix = subs.add_parser("matrix", help="which apps can read which keys")
    matrix.add_argument("--app", "--agent", nargs="+", default=[], dest="agent",
                        metavar="APP", help="only these apps")
    matrix.add_argument("--group", default="", help="only this group")
    matrix.add_argument("--restricted", action="store_true", help="hide rows where everything is granted")
    matrix.add_argument("--json", action="store_true")
    matrix.set_defaults(func=cmd_matrix)

    signout = subs.add_parser("signout", help="lock the vault; credentials go dark again")
    signout.add_argument("--workspace", default="",
                         help="which workspace to lock; omit for the active one")
    signout.add_argument("--all", action="store_true",
                         help="lock every workspace this machine has open")
    signout.set_defaults(func=cmd_signout)
    seal.add_argument("--status", action="store_true", help="report without changing anything")
    seal.add_argument("--repair", nargs="+", metavar="NAME",
                      help="encrypt named unexpected plaintext in the open vault without changing sync versions")
    seal.set_defaults(func=cmd_seal)

    agent = subs.add_parser("agent", help="give any agent your keys to use, never to see")
    agent.set_defaults(json=False, func=cmd_agent)
    agent_subs = agent.add_subparsers(dest="agent_command")
    def _agent(name, help_text, *arguments):
        sub = agent_subs.add_parser(name, help=help_text)
        sub.add_argument("--json", action="store_true")
        for flags, options in arguments:
            sub.add_argument(*flags, **options)
        sub.set_defaults(func=cmd_agent)
        return sub
    invite_id = (("invite_id",), {"help": "the pairing's id"})
    _agent("invite", "start a pairing: prints the message to give your agent",
           (("--keys",), {"default": "all", "help": "all, or KEY1,KEY2"}), (("--relay",), {"default": ""}))
    _agent("app", "where Claude or ChatGPT adds PassBook once for every chat, and the address to give it",
           (("app",), {"choices": ["claude", "chatgpt"]}), (("--open",), {"action": "store_true", "help": "open it in the browser"}))
    connect_id = (("request_id",), {"help": "the request in the passbook://agent link the app's Connect page opened"})
    _agent("connect-info", "which app is asking to connect with the PassBook plugin", connect_id,
           (("--relay",), {"default": ""}))
    _agent("connect", "answer the PassBook plugin's request; then approve it by its number, as any pairing", connect_id,
           (("--keys",), {"default": "all", "help": "all, or KEY1,KEY2"}), (("--relay",), {"default": ""}))
    _agent("invite-status", "where a pairing is (moves it on)", invite_id)
    _agent("approve", "accept a paired agent; PassBook's window runs this after Touch ID", invite_id,
           (("--number",), {"type": int, "required": True}), (("--password-stdin",), {"action": "store_true"}))
    _agent("check", "is this the number the agent shows? a wrong one ends the pairing", invite_id,
           (("--number",), {"type": int, "required": True}))
    _agent("decline", "refuse a pairing", invite_id)
    _agent("cancel", "stop a pairing before it connects", invite_id)
    _agent("share", "share one key: prints a message that lets the agent you give it to use that key",
           (("key",), {}), (("--for",), {"dest": "duration", "default": "1h",
                                          "help": "once, 1h, 24h, 7d, 30d or forever (until you end it)"}),
           (("--password-stdin",), {"action": "store_true"}))
    _agent("share-status", "has an agent used a share's message yet?", invite_id)
    _agent("share-cancel", "take a share back before an agent uses it", invite_id)
    _agent("list", "the agents paired with this PassBook")
    _agent("end", "end an agent's access", (("did",), {"help": "the agent's did:key"}))
    _agent("pair", "agent side: pair with a PassBook using the code from its message",
           (("code",), {}), (("--name",), {"default": ""}))
    _agent("wait", "agent side: wait until the owner allows the pairing",
           (("--seconds",), {"type": float, "default": 120}))
    _agent("use", "agent side: one HTTPS request, JSON on stdin, the key filled in by PassBook",
           (("--wait-seconds",), {"type": float, "default": 170}))
    _agent("status", "agent side: the answer to a request that was waiting", (("request_id",), {}),
           (("--wait-seconds",), {"type": float, "default": 30}))
    _agent("keys", "agent side: names of the keys this agent may use",
           (("search",), {"nargs": "?", "default": "", "help": "only keys whose name contains this"}))
    _agent("unpair", "agent side: end this agent's access")
    _agent("mcp", "agent side: the same as MCP tools over stdio")

    link = subs.add_parser("link", help="lend named keys to another machine")
    link.add_argument("--json", action="store_true", help="machine-readable identity and grants")
    link.set_defaults(func=cmd_link)
    link_subs = link.add_subparsers(dest="link_command")

    request = link_subs.add_parser("request", help="on the machine that wants keys: print a pairing token")
    request.add_argument("--ttl", type=int, default=600, help="seconds the token stays valid")
    request.set_defaults(json=False, func=cmd_link_request)

    approve = link_subs.add_parser("approve", help="on the machine that has the keys: approve a device")
    approve.add_argument("token", help="the pairing token, a file holding it, or - for stdin")
    approve.add_argument("--keys", nargs="+", required=True, metavar="KEY", help="which keys to lend")
    approve.add_argument("--confirm", default="", metavar="FINGERPRINT",
                         help="the fingerprint shown on the joining machine")
    approve.add_argument("--days", type=int, default=30, help="how long the grant lasts")
    approve.add_argument("--workspace", default="", help="scope the grant to one workspace")
    approve.add_argument("--out", default="", metavar="FILE", help="write the envelope to a file")
    approve.set_defaults(json=False, func=cmd_link_approve)

    accept = link_subs.add_parser("accept", help="open an envelope and store the keys it carries")
    accept.add_argument("envelope", help="the envelope, a file holding it, or - for stdin")
    accept.add_argument("--confirm", default="", metavar="FINGERPRINT",
                        help="the sending machine's fingerprint, required the first time")
    accept.add_argument("--replace", action="store_true", help="overwrite keys already set here")
    accept.set_defaults(json=False, func=cmd_link_accept)

    web = link_subs.add_parser("web", help="approve HivemindOS on the web: link a browser to a workspace")
    web.add_argument("link", help="the passbook://link?… address the browser opened, or its request id with --relay")
    web.add_argument("--relay", default="", help="with a bare request id: the HivemindOS relay it came from")
    web.add_argument("--workspace", default="", help="which workspace the browser receives")
    web.add_argument("--confirm", default="", metavar="CODE", help="the code the browser shows")
    web.add_argument("--password-stdin", action="store_true", help="read the workspace password from stdin")
    web.set_defaults(json=False, func=cmd_link_web)
    web_sync = link_subs.add_parser("web-sync", help="send linked browsers their workspaces' current keys")
    web_sync.add_argument("--json", action="store_true")
    web_sync.set_defaults(func=cmd_link_web_sync)
    web_list = link_subs.add_parser("web-list", help="browsers linked to this machine's workspaces")
    web_list.add_argument("--json", action="store_true")
    web_list.set_defaults(func=cmd_link_web_list)
    web_unlink = link_subs.add_parser("web-unlink", help="stop sending keys to a linked browser")
    web_unlink.add_argument("did")
    web_unlink.set_defaults(json=False, func=cmd_link_web_unlink)

    revoke = link_subs.add_parser("revoke", help="stop lending to a machine")
    revoke.add_argument("did")
    revoke.set_defaults(json=False, func=cmd_link_revoke)

    invite = link_subs.add_parser("invite", help="make an invite another machine joins with `passbook join`")
    _add_invite_arguments(invite)
    invite.set_defaults(func=cmd_link_invite)

    invites_cmd = link_subs.add_parser("invites", help="invites that have not been used yet")
    invites_cmd.add_argument("--json", action="store_true")
    invites_cmd.set_defaults(func=cmd_link_invites)
    complete = link_subs.add_parser("complete", help="send keys to any machine that has joined an invite")
    complete.add_argument("--json", action="store_true")
    complete.set_defaults(func=cmd_link_complete)
    refresh_cmd = link_subs.add_parser("refresh", help="send joined machines their keys again if they changed")
    refresh_cmd.add_argument("--force", action="store_true", help="send even if nothing changed")
    refresh_cmd.add_argument("--json", action="store_true")
    refresh_cmd.set_defaults(func=cmd_link_refresh)
    pull_cmd = link_subs.add_parser("pull", help="on a joined machine: collect new keys, drop expired ones")
    pull_cmd.add_argument("--quiet", action="store_true", help="say nothing; for the schedule")
    pull_cmd.add_argument("--json", action="store_true")
    pull_cmd.add_argument("--schedule", action="store_true", help="check every ten minutes from now on")
    pull_cmd.add_argument("--unschedule", action="store_true", help="stop checking on a schedule")
    pull_cmd.set_defaults(func=cmd_link_pull)
    cancel_cmd = link_subs.add_parser("cancel", help="close an invite nobody has used")
    cancel_cmd.add_argument("id")
    cancel_cmd.set_defaults(json=False, func=cmd_link_cancel)
    choices_cmd = link_subs.add_parser("choices", help="what an invite can offer: keys, groups, projects, umbrellas")
    choices_cmd.set_defaults(json=True, func=cmd_link_choices)

    join_cmd = subs.add_parser("join", help="add this machine to PassBook on another machine, with its invite")
    join_cmd.add_argument("invite", help="the pbj1.… invite PassBook showed on the other machine")
    join_cmd.add_argument("--label", default="", help="how the other machine will name this one (default: host name)")
    join_cmd.add_argument("--wait", type=float, default=900, help="seconds to wait for the other machine")
    join_cmd.add_argument("--no-schedule", dest="no_schedule", action="store_true",
                          help="do not check for changes every ten minutes")
    join_cmd.add_argument("--json", action="store_true")
    join_cmd.set_defaults(func=cmd_join)

    plan_cmd = subs.add_parser("plan", help="what the relay carries for this PassBook, and buying more")
    plan_cmd.add_argument("--json", action="store_true")
    plan_cmd.set_defaults(func=cmd_plan)
    plan_subs = plan_cmd.add_subparsers(dest="plan_command")
    subscribe = plan_subs.add_parser("subscribe", help="buy PassBook Sync or PassBook Teams; you pay in your browser")
    subscribe.add_argument("plan", choices=("sync", "teams"))
    subscribe.add_argument("--yearly", action="store_true", help="Sync by the year instead of the month")
    subscribe.add_argument("--seats", type=int, default=0, metavar="N", help="Teams: how many people, you included")
    subscribe.add_argument("--no-open", dest="no_open", action="store_true", help="print the address instead of opening it")
    subscribe.add_argument("--json", action="store_true")
    for name, text in (("cancel", "stop the plan renewing; what was paid for runs to its end"),
                       ("resume", "undo a cancel that has not taken effect yet")):
        step = plan_subs.add_parser(name, help=text)
        step.add_argument("--json", action="store_true")
    seats_cmd = plan_subs.add_parser("seats", help="Teams: change how many people there are seats for")
    seats_cmd.add_argument("count", type=int)
    seats_cmd.add_argument("--json", action="store_true")
    billing_cmd = plan_subs.add_parser("billing", help="open the page for your card and invoices")
    billing_cmd.add_argument("--no-open", dest="no_open", action="store_true", help="print the address instead of opening it")
    billing_cmd.add_argument("--json", action="store_true")

    backup_cmd = subs.add_parser("backup", help="an encrypted export kept on the relay")
    backup_cmd.add_argument("--json", action="store_true")
    backup_cmd.set_defaults(func=cmd_backup)
    backup_subs = backup_cmd.add_subparsers(dest="backup_command")
    backup_list = backup_subs.add_parser("list", help="this machine's backups on the relay")
    backup_list.add_argument("--json", action="store_true")
    backup_store = backup_subs.add_parser("store", help="encrypt the store with a passphrase and keep it on the relay")
    backup_store.add_argument("--label", default="", help="how the backup is named (default: this machine's name)")
    backup_store.add_argument("--note", default="", help="a note kept inside the encrypted backup")
    backup_store.add_argument("--password-stdin", action="store_true", help="read your own passphrase from stdin (16 characters or more)")
    backup_store.add_argument("--generate", action="store_true", help="have PassBook make the passphrase without asking (the default if you press Return)")
    backup_store.add_argument("--json", action="store_true")
    backup_passphrase = backup_subs.add_parser("passphrase", help="make a passphrase strong enough for a backup kept on the relay")
    backup_passphrase.add_argument("--json", action="store_true")
    backup_restore = backup_subs.add_parser("restore", help="bring a backup into this store")
    backup_restore.add_argument("code", help="a recovery code (pbb1.…), or the id of one of this machine's backups")
    backup_restore.add_argument("--dry-run", dest="dry_run", action="store_true", help="say what would change and change nothing")
    backup_restore.add_argument("--overwrite", action="store_true", help="replace keys already here")
    backup_restore.add_argument("--password-stdin", action="store_true", help="read the passphrase from stdin")
    backup_restore.add_argument("--json", action="store_true")
    backup_remove = backup_subs.add_parser("remove", help="delete one of this machine's backups from the relay")
    backup_remove.add_argument("id")
    backup_remove.add_argument("--json", action="store_true")

    phone_cmd = subs.add_parser("phone", help="answer requests for a key from your phone")
    phone_cmd.add_argument("--json", action="store_true")
    phone_cmd.set_defaults(func=cmd_phone)
    phone_subs = phone_cmd.add_subparsers(dest="phone_command")
    phone_add = phone_subs.add_parser("add", help="link a phone: open the address it prints on the phone")
    phone_add.add_argument("--label", default="")
    phone_add.add_argument("--no-wait", dest="no_wait", action="store_true", help="print the address and return")
    phone_add.add_argument("--json", action="store_true")
    for name, text in (("check", "has a phone opened the link"), ("confirm", "link the phone that opened it"),
                       ("remove", "unlink a phone")):
        step = phone_subs.add_parser(name, help=text)
        step.add_argument("id")
        step.add_argument("--json", action="store_true")
    phone_list = phone_subs.add_parser("list", help="phones linked to this machine")
    phone_list.add_argument("--json", action="store_true")
    phone_ping = phone_subs.add_parser("ping", help=argparse.SUPPRESS)
    phone_ping.add_argument("--json", action="store_true")

    team_cmd = subs.add_parser("team", help="share keys with other people")
    team_cmd.add_argument("--json", action="store_true")
    team_cmd.set_defaults(func=cmd_team)
    team_subs = team_cmd.add_subparsers(dest="team_command")
    team_invite = team_subs.add_parser("invite", help="make an invite another person joins with `passbook join`")
    team_invite.add_argument("--name", required=True, help="who this is, so you can tell who has what")
    team_invite.add_argument("--role", choices=("use", "read"), default="use",
                             help="use: their apps can use the keys and PassBook never shows them; read: they can see them too")
    _add_invite_arguments(team_invite)
    team_list = team_subs.add_parser("list", help="everyone this PassBook shares with")
    team_list.add_argument("--json", action="store_true")
    team_remove = team_subs.add_parser("remove", help="stop sharing with somebody; prints the keys to rotate")
    team_remove.add_argument("did")
    team_remove.add_argument("--json", action="store_true")
    team_activity = team_subs.add_parser("activity", help="what the people you share with did with your keys")
    team_activity.add_argument("--limit", type=int, default=200)
    team_activity.add_argument("--json", action="store_true")
    team_report = team_subs.add_parser("report", help="on a member's machine: tell each owner how their keys were used")
    team_report.add_argument("--quiet", action="store_true")
    team_report.add_argument("--json", action="store_true")

    history_cmd = subs.add_parser("history", help="what the record holds about one key")
    history_cmd.add_argument("key")
    history_cmd.add_argument("--limit", type=int, default=50)
    history_cmd.add_argument("--json", action="store_true")
    history_cmd.set_defaults(func=cmd_history)

    reveal_cmd = subs.add_parser("reveal", help="print one value — the only command that does")
    reveal_cmd.add_argument("key")
    reveal_cmd.add_argument("--app", default="", help="who is asking; recorded")
    reveal_cmd.add_argument("--reason", default="", help="recorded alongside the reveal")
    reveal_cmd.add_argument("--confirm", default="",
                            help="the key's own name, typed by a person somewhere "
                                 "that is not a terminal (the app's own window)")
    reveal_cmd.set_defaults(func=cmd_reveal)

    guard_cmd = subs.add_parser("guard", help="bind a key to where it may go; it is never printed")
    guard_cmd.add_argument("key", nargs="?", default="", metavar="KEY")
    guard_cmd.add_argument("--to", action="append", default=[], metavar="DESTINATION",
                           help="where this key may be sent: api.example.com; .example.com for subdomains; "
                                "api.example.com/v1/chat for that path and under it (* is one segment); "
                                "'POST api.example.com/v1/chat' for that method only")
    guard_cmd.add_argument("--into", action="append", default=[], metavar="PATTERN",
                           help="a command this key may be injected into, e.g. 'wrangler *'")
    guard_cmd.add_argument("--replace", action="store_true",
                           help="replace what is bound rather than adding to it")
    guard_cmd.add_argument("--clear", action="store_true", help="unguard this key")
    guard_cmd.set_defaults(func=cmd_guard)

    pair_cmd = subs.add_parser("pair", help="pair with another of your machines: keys travel only between paired machines, sealed to each")
    pair_cmd.add_argument("action", choices=["code", "add", "list", "remove"])
    pair_cmd.add_argument("code", nargs="?", default="", metavar="CODE")
    pair_cmd.add_argument("--fingerprint", default="", help="the other machine's fingerprint, as it shows it")
    pair_cmd.add_argument("--name", default="", help="what this machine is called in the other's list")
    pair_cmd.add_argument("--recovery", action="store_true", help="use this vault's recovery code instead of its password")
    pair_cmd.add_argument("--password-stdin", action="store_true", help=argparse.SUPPRESS)
    pair_cmd.add_argument("--passkey", default="", help=argparse.SUPPRESS)  # credential id; its PRF output on stdin
    pair_cmd.add_argument("--json", action="store_true")
    pair_cmd.set_defaults(func=cmd_pair)

    pin_cmd = subs.add_parser(
        "pin", help="bind an app to the code it may run, so a changed program must be re-approved")
    pin_cmd.add_argument("app", nargs="?", default="", metavar="APP")
    pin_cmd.add_argument("--what", action="store_true",
                         help="show what a command would be pinned as, and change nothing")
    pin_cmd.add_argument("--on", action="store_true", help="enforce what is already pinned")
    pin_cmd.add_argument("--off", action="store_true",
                         help="stop enforcing, without discarding what was pinned")
    pin_cmd.add_argument("--forget", action="store_true", help="drop this app's pin entirely")
    pin_cmd.add_argument("--remove", default="", metavar="IDENTITY",
                         help="stop trusting one identity")
    pin_cmd.add_argument("--record-only", action="store_true", dest="record_only",
                         help="add it to the list but do not start refusing yet")
    # `*` and not REMAINDER: REMAINDER after a positional swallows the flags
    # too, so `pin studio --off` arrived as a command called `--off`. With `*`,
    # argparse parses the flags and everything after `--` still lands here.
    pin_cmd.add_argument("command", nargs="*")
    pin_cmd.set_defaults(func=cmd_pin)

    grants_cmd = subs.add_parser("grants", help="what is holding credentials right now")
    grants_cmd.add_argument("--json", action="store_true")
    grants_cmd.set_defaults(func=cmd_grants)

    harden_cmd = subs.add_parser("harden", help="what protects credentials at the OS level")
    harden_cmd.add_argument("--install", action="store_true",
                            help="install PassBook as root-owned code with a root-owned start")
    harden_cmd.add_argument("--undo", action="store_true", help="put the machine back")
    harden_cmd.add_argument("--interpreter", action="store_true",
                            help="lock the interpreter too; every uv tool then needs sudo to update")
    harden_cmd.add_argument("--owner", default="",
                            help="with --undo: who to give the tree back to")
    harden_cmd.add_argument("--keychain-prompt", action="store_true",
                            dest="keychain_prompt",
                            help="make every read of the vault key ask a person")
    harden_cmd.add_argument("--plan", action="store_true", help="show exactly what --install does")
    harden_cmd.add_argument("--json", action="store_true")
    harden_cmd.set_defaults(func=cmd_harden)

    approved_cmd = subs.add_parser(
        "approved", help="which agents get credentials without asking")
    approved_cmd.add_argument("--add", action="append", default=[], metavar="AGENT",
                              help="this agent no longer has to ask")
    approved_cmd.add_argument("--remove", action="append", default=[], metavar="AGENT",
                              help="back to the default for this agent")
    approved_cmd.add_argument("--only", action="store_true",
                              help="unapproved agents must ask from now on")
    approved_cmd.add_argument("--everyone", action="store_true",
                              help="every agent is allowed, approved or not")
    approved_cmd.add_argument("--json", action="store_true")
    approved_cmd.set_defaults(func=cmd_approved)

    state_cmd = subs.add_parser("state", help="everything a management surface needs, as JSON")
    state_cmd.add_argument("--pretty", action="store_true")
    state_cmd.add_argument("--verify", action="store_true",
                           help="also re-hash the whole access record to check the chain")
    state_cmd.set_defaults(func=cmd_state)

    unlock = subs.add_parser("unlock", help="hold access open for a stated period")
    unlock.add_argument("--for", dest="duration", default="1h", metavar="DURATION",
                        help="15m, 1h, 4h, 8h, 24h, or any duration up to 7d; with both --app and "
                             "--keys, up to a year, or `forever` for until you end it")
    unlock.add_argument("--keys", nargs="+", default=[], metavar="KEY",
                        help="only these keys; omit to cover every key")
    unlock.add_argument("--app", default="", help="only this app; omit to cover every app")
    unlock.add_argument("--reason", default="", help="recorded alongside the unlock")
    unlock.set_defaults(func=cmd_unlock)

    lock = subs.add_parser("lock", help="end an unlock early")
    lock.add_argument("id", nargs="?", default="", help="one unlock; omit to close all")
    lock.set_defaults(func=cmd_lock)

    approve = subs.add_parser("approve", help="answer requests that are waiting on you")
    approve.add_argument("--with-sync", action="store_true", help="include desktop sync progress when listing the queue")
    approve.add_argument("id", nargs="?", default="", help="omit to list what is waiting")
    approve.add_argument("--deny", action="store_true", help="decline instead")
    approve.add_argument("--for", dest="remember", default="", metavar="DURATION",
                         help="also let the same agent use the same keys for this long without "
                              "asking: 1h, 7d, 30d, or `forever` for until you end it")
    approve.add_argument("--by", default="", metavar="SURFACE",
                         help="where the answer was given (a window or host app names itself); recorded")
    approve.add_argument("--json", action="store_true", help="what is waiting, or the answer, as JSON")
    approve.add_argument("--password-stdin", dest="password_stdin", action="store_true",
                         help="prove the answer is the owner's with this vault's password, read from stdin")
    approve.set_defaults(func=cmd_approve)

    policy_cmd = subs.add_parser("policy", help="how each key is answered: always, ask, window or never")
    policy_cmd.add_argument("--app", default="",
                            help="which app; omit for every app. `@agents` is every coding agent "
                                 "(Claude Code, Codex, Cursor, Gemini CLI, anything over MCP)")
    policy_cmd.add_argument("--key", default="", help="which key; omit for the app's default")
    policy_cmd.add_argument("--mode", choices=["always", "ask", "window", "never"], default="")
    policy_cmd.add_argument("--from", dest="window_from", default="", metavar="HH:MM")
    policy_cmd.add_argument("--to", dest="window_to", default="", metavar="HH:MM")
    policy_cmd.add_argument("--days", nargs="+", default=[], metavar="DAY", help="mon tue wed …")
    policy_cmd.add_argument("--reads", choices=["open", "sealed"], default="",
                            help="the whole store's switch: whether callers the broker did not "
                                 "start may receive values (cannot be narrowed by --app or --key)")
    policy_cmd.add_argument("--chat", choices=["off", "once", "short", "full"], default="",
                            help="whether an agent's own chat may answer: off, or once (the default) for "
                                 "the command it shows; longer is answered in PassBook. "
                                 "short and full are older names for once")
    policy_cmd.add_argument("--learn", action="store_true",
                            help="derive a starting policy from what the record shows apps have asked for")
    policy_cmd.add_argument("--accept", action="store_true",
                            help="put a waiting change to the rules in force; asks for the vault's password")
    policy_cmd.add_argument("--passkey", default="", metavar="CREDENTIAL_ID",
                            help="with --accept: approve with a passkey; its PRF secret is read from stdin")
    policy_cmd.add_argument("--discard", action="store_true",
                            help="throw a waiting change away; the rules in force stay as they are")
    # How the window puts in force a change it made itself: proof on stdin, never in an argument.
    policy_cmd.add_argument("--password-stdin", dest="password_stdin", action="store_true", help=argparse.SUPPRESS)
    policy_cmd.add_argument("--ticket-stdin", dest="ticket_stdin", action="store_true", help=argparse.SUPPRESS)
    policy_cmd.add_argument("--touch-id", dest="touch_id", action="store_true", help=argparse.SUPPRESS)
    policy_cmd.add_argument("--want-ticket", dest="want_ticket", action="store_true", help=argparse.SUPPRESS)
    policy_cmd.add_argument("--expect", default="", help=argparse.SUPPRESS)
    policy_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    policy_cmd.set_defaults(func=cmd_policy)

    broker = subs.add_parser("broker", help="one door for credential reads, and a record of them")
    broker.add_argument("--json", action="store_true")
    broker.set_defaults(func=cmd_broker)
    broker_subs = broker.add_subparsers(dest="broker_command")

    broker_start = broker_subs.add_parser("start", help="start the broker in the background")
    broker_start.set_defaults(json=False, func=cmd_broker_start)

    broker_stop = broker_subs.add_parser("stop", help="stop the broker; apps fall back to the files")
    broker_stop.set_defaults(json=False, func=cmd_broker_stop)

    broker_restart = broker_subs.add_parser(
        "restart", help="stop and start it again, e.g. after upgrading PassBook")
    broker_restart.add_argument("--when-idle", type=int, metavar="PID", help=argparse.SUPPRESS)
    broker_restart.set_defaults(json=False, func=cmd_broker_restart)

    maintenance = broker_subs.add_parser("maintenance", help="check readiness for a desktop update")
    maintenance.add_argument("--refresh-since", type=int, help=argparse.SUPPRESS)
    maintenance.set_defaults(func=cmd_broker_maintenance)

    broker_run = broker_subs.add_parser("run", help="run in the foreground, for launchd or systemd")
    broker_run.add_argument("--root", help="credential store used by this background service")
    broker_run.add_argument("--open-with-device", action="store_true",
                            dest="open_with_device",
                            help="open the vault at start using this machine's "
                                 "device factor, so a reboot needs no person")
    broker_run.set_defaults(json=False, func=cmd_broker_run)

    broker_strays = broker_subs.add_parser(
        "strays", help="brokers still running for stores that no longer exist")
    broker_strays.add_argument("--clear", action="store_true",
                               help="stop the ones PassBook can place")
    broker_strays.add_argument("--json", action="store_true")
    broker_strays.set_defaults(func=cmd_broker_strays)


    install = subs.add_parser("install", help="set up PassBook: runtime, commands, and store")
    install.add_argument("--prefix", default=default_prefix())
    install.add_argument("--no-agents", action="store_true",
                         help="do not write the brief into agent context files")
    install.add_argument("--no-mcp", action="store_true",
                         help="do not register the MCP server with the agents found here")
    install.add_argument("--no-runtime", action="store_true",
                         help="do not provision a private interpreter for sealing and linking")
    install.set_defaults(func=cmd_install)

    from passbook_connect import add_commands as add_connection_commands
    add_connection_commands(subs)
    integration = subs.add_parser("integration", help="serve a verified application connection")
    integration.add_argument("--json", action="store_true", help="exchange JSON on stdin and stdout")
    integration.add_argument("--identity-env", default="", help="protected installation identity variable used by this host")
    def integration_command(args):
        from passbook_managed_cli import integration as serve_integration
        return serve_integration(args)
    integration.set_defaults(func=integration_command)

    use = subs.add_parser("use", help="ask PassBook to approve and perform an HTTPS operation from Codex")
    use.add_argument("--wait-seconds", type=int, default=180, help="time to wait for approval")
    def use_command(args):
        from passbook_managed_cli import use as authorize_key_use
        return authorize_key_use(args)
    use.set_defaults(func=use_command)

    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--verify-copy-channel"] and sys.platform == "darwin":
        # The signed app opened this exact socket. Verify its other end
        # before the app sends its request. No I/O on the channel here.
        import socket
        import passbook_lineage
        import passbook_service
        runtime = passbook_service.own_runtime()
        if runtime is None:
            return 1
        with socket.socket(fileno=0) as channel:
            pid = passbook_lineage.peer_pid(channel)
            return int(bool(passbook_service.check(pid, store=passbook.root(), runtime=runtime)))
    # A generated shim cannot change what Python sees as argv[0], so it names
    # itself here instead. Console scripts and symlinks fall through to the
    # basename, which is already their own name.
    invoked = os.environ.get("PASSBOOK_INVOKED_AS") or Path(sys.argv[0]).name
    known = aliases()
    if invoked in known:
        argv.insert(0, known[invoked])
    # Claude Code runs this before every Bash command that names PassBook, and waits
    # on it: answered before anything else here runs (passbook_hook.py).
    if argv[:2] == ["hook", "claude-code"]:
        import passbook_hook
        return passbook_hook.main()
    # `uv tool install` runs nothing, so the first command anybody types is the
    # first time PassBook executes on this machine. Doing it here rather than
    # only in `install` is what makes "the agents know" true however PassBook
    # arrived.
    #
    # On stderr, never stdout: `passbook get` prints KEY=value and people pipe
    # that into `eval` and into `--json` parsers. A helpful line on the wrong
    # stream is a corrupted credential.
    # Only for a command somebody typed. `broker` and `mcp` are the two that
    # run as background processes — the broker is detached and outlives the
    # shell, the MCP server is spawned BY an agent — and neither is a sensible
    # thing to have writing into agent config files. A daemon quietly editing
    # ~/.claude/CLAUDE.md minutes after the terminal closed is exactly the
    # behaviour that makes people uninstall something.
    _SILENT = {"brief", "broker", "mcp", "integration", "connect", "disconnect", "hook", "agent"}
    if not os.environ.get("PASSBOOK_NO_BRIEF") and not (argv and argv[0] in _SILENT):
        brief = _brief()
        if brief is not None:
            try:
                changed = brief.brief_once()
            except Exception:  # noqa: BLE001 — never fail a command over this
                changed = []
            if changed:
                names = ", ".join(entry["id"] for entry in changed)
                print(f"passbook: briefed {len(changed)} coding agent(s) about this "
                      f"machine's credentials ({names})", file=sys.stderr)
                print("passbook: they read it at the start of a session; "
                      "`passbook brief remove` undoes it", file=sys.stderr)

    # A feature of PassBook's own, where nothing can tell the window from any other program: the service does it.
    if sys.platform != "darwin" and argv and argv[0] in ("balances", "account", "oauth", "github"):
        try:
            import passbook_broker

            done = passbook_broker.own_step(argv)
        except Exception:  # noqa: BLE001 - then it is done here, by the ordinary door
            done = None
        if done is not None:
            sys.stdout.write(done["out"])
            sys.stderr.write(done["err"])
            return int(done["exit_code"])

    # Handled before dispatch, because `--version` has no subcommand and every
    # other path here requires one.
    if argv and argv[0] in ("--version", "-V"):
        print(installed_version() or "unknown (running from a checkout)")
        return 0
    # `passbook connect github` reads the way people say it; `connect` itself
    # is the managed-app enrollment and keeps its own flags.
    if argv[:2] in (["connect", "github"], ["disconnect", "github"]):
        argv = ["github", argv[0], *argv[2:]]
    args = build_parser().parse_args(argv)
    if getattr(args, "version", False):
        print(installed_version() or "unknown (running from a checkout)")
        return 0
    code = int(args.func(args) or 0)
    _settle_rules(args)
    return code


if __name__ == "__main__":
    sys.exit(main())
