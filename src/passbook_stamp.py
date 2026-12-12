# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""PassBook access stamps — a tamper-evident record of who read what.

Optional companion to `passbook.py`. The standard works without it; this adds
the audit half, and it is deliberately a separate file so a project can adopt
the store without adopting the ledger.

## What a stamp is, and is not

A stamp records that a credential was **read**, by **whom**, **when**, and
**which key names** — never a value. Rows are hash-chained, so a row cannot be
edited, removed, or backdated without breaking every row after it.

That makes this **tamper-evident, not tamper-proof**. A stamp does not stop an
access; it makes one impossible to hide. Prevention needs a broker that can
refuse — the stamp is what tells you it refused, or that it should have.

## Why this shape

HivemindOS already keeps hash-chained GitLawb proof ledgers for agent memory and
company governance (`src/lib/services/gitlawb/proof-chain.ts`). This is the same
chain, byte for byte: the same canonical JSON, the same `sha256:` digests, the
same `previousProofHash` / `proofHash` fields. So GitLawb's own verifier reads
these rows, and a credential access sits in the same evidence model as every
other proof — one ledger format, one story about provenance.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import platform
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

try:  # POSIX advisory locking; absent on Windows, where we fall back below.
    import fcntl
except ImportError:  # pragma: no cover — exercised on Windows only
    fcntl = None  # type: ignore[assignment]

__all__ = [
    "ARCHIVE_AT_BYTES",
    "PROOF_FILENAME",
    "ChainBreak",
    "canonical_json",
    "history_for_key",
    "proof_sha256",
    "usage_by_key",
    "read_stamps",
    "stamp",
    "verify_chain",
]

PROOF_FILENAME = "credential-access-proofs.jsonl"
PROOF_KIND = "credential-access"
SPEC_VERSION = 1

# Reading is the interesting one; the rest are here so a linked machine, a
# rotated key, or a decision about access leaves a row too.
#
# An op missing from this set raises, and `recorder()` swallows the raise — so
# forgetting to add one here does not fail loudly, it just quietly drops the
# event. That is exactly what happened to `ask`, `unlock` and `lock` when the
# access modes landed: the decisions the record exists to show were the ones
# not being written down. Add the op here in the same change that starts
# emitting it.
OPERATIONS = frozenset({
    "read", "write", "link", "unlink", "provision", "denied",
    "ask", "approve", "unlock", "lock", "reveal",
    # A key that was USED without being handed over — injected into a command
    # the broker spawned, or filled into a request the broker made. Deliberately
    # not folded into `read`: the whole point of a grant is that the caller
    # never received the value, and a row claiming otherwise would misreport the
    # one fact anybody auditing this is trying to establish.
    "use",
    # Opening and closing the vault. A refused sign-in is the row an intrusion
    # would show up in first, so it matters more than most of the ones above.
    "signin", "signout",
    # An OAuth grant renewed on the caller's behalf. Worth its own row: a
    # refresh that starts failing is the earliest sign a sign-in has died.
    "refresh",
    # A key deleted. `remove` is the one operation that can break another app on
    # this box, and it was the only mutation leaving no trace at all: `add`
    # wrote a `write` row and `remove` wrote nothing, so the record could show a
    # credential appearing and never show it going. It has also been the buggy
    # one — a sealed key that reported `removed` and stayed on disk — which is
    # precisely the case a receipt is for.
    "remove",
    # A whole store leaving or entering the machine. The single most
    # consequential thing anyone can do here, and the row an audit looks for
    # first, so it is never folded into "read".
    "export", "import",
    # Standing access. `standing` is a key used while the vault was locked —
    # the one read that happens with nobody signed in, so an audit of a locked
    # machine should find every one. `keep` and `release` are an app being
    # given that access and losing it, recorded against the app, not the tool.
    "standing", "keep", "release",
    # A recovery code minted. The code itself is never written down here — only
    # that one now exists, and when, because a second one appearing is
    # something the owner should be able to notice.
    "recovery",
    # Encrypting or decrypting the whole store.
    #
    # `unseal` is the most consequential operation in this file and it was the
    # one operation the record could not hold. A background sync decrypted 192
    # keys over about ninety minutes and left no row anywhere; the only reason
    # anyone noticed was a person wondering why Reveal still worked after they
    # pressed Lock. Every smaller act was recorded and the largest was not.
    "seal", "unseal",
})


def proof_path(root: Path | None = None) -> Path:
    if root is not None:
        return Path(root) / PROOF_FILENAME
    import passbook

    return passbook.root() / PROOF_FILENAME


# ── the chain, wire-compatible with proof-chain.ts ─────────────────────────


def canonical_json(value: Any) -> str:
    """Deterministic JSON, matching GitLawb's `proofCanonicalJson` exactly.

    Sorted keys, `None`-valued keys dropped, no whitespace, and non-ASCII left
    unescaped — that last one is what JavaScript's `JSON.stringify` does, and a
    Python default of `ensure_ascii=True` would silently produce a different
    digest for the same row.
    """
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if not isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    entries = sorted((key, item) for key, item in value.items() if item is not None)
    body = ",".join(
        f"{json.dumps(key, ensure_ascii=False)}:{canonical_json(item)}" for key, item in entries
    )
    return "{" + body + "}"


def proof_sha256(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _tail_line(path: Path) -> str | None:
    """The last non-empty line, without reading the whole file to get it.

    This used to be `read_text().split("\n")[-1]`, which is O(the ledger) on a
    file that only ever grows — and it runs on *every* credential read, because
    every row is chained onto the one before it. On this machine it was 216ms of
    the 392ms a `reveal` cost, and the number was going up on its own.

    Reading backwards from the end costs the same on the first row as on the
    millionth. The window grows rather than being one fixed guess, because a row
    carrying a long key list can be longer than any size picked in advance.
    """
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            if size == 0:
                return None
            window = 4096
            while True:
                start = max(0, size - window)
                handle.seek(start)
                # The same translation `read_text` would have applied, because
                # the fallback for a torn tail hashes this string: a stray `\r`
                # surviving here would chain onto a different hash than the old
                # whole-file read produced, on Windows only, silently.
                raw = handle.read(size - start).replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                lines = [line for line in raw.split(b"\n") if line.strip()]
                # Two or more lines in the window means the last one is whole —
                # a newline was seen before it inside what was read. Reaching
                # the start of the file settles it either way.
                if len(lines) > 1 or start == 0 or window >= size:
                    return lines[-1].decode("utf-8") if lines else None
                window *= 4
    except (OSError, UnicodeDecodeError):
        return None


def _previous_hash(path: Path) -> str | None:
    """The tail row's `proofHash` — what the next row must chain onto."""
    last = _tail_line(path)
    if last is None:
        return None
    try:
        parsed = json.loads(last)
    except json.JSONDecodeError:
        # A torn tail still has to be chained onto, or the next row would claim
        # the row *before* it as its predecessor and the damage would vanish.
        return proof_sha256(last)
    found = parsed.get("proofHash")
    if isinstance(found, str):
        return found
    metadata = parsed.get("metadata")
    if isinstance(metadata, dict) and isinstance(metadata.get("proofHash"), str):
        return metadata["proofHash"]
    return proof_sha256(last)


class _FileLock:
    """A cross-process lock so concurrent writers chain in a line, not a fork."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._handle = None

    def __enter__(self) -> "_FileLock":
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self._path, "a+")  # noqa: SIM115 — released in __exit__
        if fcntl is not None:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._handle is None:
            return
        if fcntl is not None:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
        self._handle.close()
        self._handle = None


# ── keeping the ledger to a size ───────────────────────────────────────────
#
# Every credential read is a row, and the desktop app reads about ten times a
# minute: one Mac's ledger reached 1.3GB in a month (2026-10-14). Past
# ARCHIVE_AT_BYTES the ledger moves into the archive folder beside it and a new
# one starts. The chain does not break there: `stamp` reads the last row's hash
# before it moves the file, so the new file's first row chains onto the archived
# one, and `verify_chain` walks the segments in order as one chain. The newest
# archive stays plain so a tail read stays cheap; older ones are gzipped, and
# only the newest ARCHIVES_KEPT are kept. Removing the oldest segment is the
# same as removing the oldest rows, which the chain never could detect: it
# proves what is written was not altered, not that nothing came before it.
# Usage counts survive it: what the archived rows contributed is saved as the
# base that `usage_by_key` folds the current file onto.

ARCHIVE_AT_BYTES = 64 * 1024 * 1024
ARCHIVES_KEPT = 16
ARCHIVE_DIRNAME = "credential-access-proofs"
USAGE_BASE_FILENAME = "credential-access-usage-base.json"


def _archive_dir(path: Path) -> Path:
    return path.with_name(ARCHIVE_DIRNAME)


def _archives(path: Path) -> list[Path]:
    """The archived segments, oldest first. Names are UTC times, so they sort."""
    folder = _archive_dir(path)
    try:
        found = [item for item in folder.iterdir() if item.name.endswith((".jsonl", ".jsonl.gz"))]
    except OSError:
        return []
    return sorted(found, key=_segment_order)


def _segment_order(segment: Path) -> tuple[str, int]:
    """By time, then by the suffix two segments archived in one second get.

    A plain name sort puts "…Z-1.jsonl" before "…Z.jsonl.gz" ("-" sorts before
    "."), which would read the second segment of that second first.
    """
    stem = segment.name.split(".", 1)[0]
    when, _, number = stem.partition("-")
    return when, int(number) if number.isdigit() else 0


def _segment_text(segment: Path) -> str:
    if segment.name.endswith(".gz"):
        with gzip.open(segment, "rt", encoding="utf-8", newline="") as stream:
            return stream.read()
    return segment.read_text(encoding="utf-8")


def _write_json_atomically(target: Path, value: Any) -> None:
    temporary = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, separators=(",", ":"))
    os.replace(temporary, target)


def _archive_if_large(path: Path, *, at_bytes: int) -> Path | None:
    """Move a ledger past `at_bytes` into the archive. Called with the lock held."""
    try:
        if path.stat().st_size < at_bytes:
            return None
    except OSError:
        return None
    # Counts first, while every row they come from is still in the ledger.
    _write_json_atomically(path.with_name(USAGE_BASE_FILENAME), {
        "version": _USAGE_VERSION, "seen": usage_by_key(root=path.parent),
    })
    folder = _archive_dir(path)
    folder.mkdir(mode=0o700, exist_ok=True)
    name = _now().replace("-", "").replace(":", "")
    # Always after every segment of the same second, even one already pruned
    # away: reusing a freed name would sort a new segment before older ones.
    taken = [number for when, number in map(_segment_order, _archives(path)) if when == name]
    target = folder / (f"{name}-{max(taken) + 1}.jsonl" if taken else f"{name}.jsonl")
    os.replace(path, target)
    return target


def _pack_and_prune(path: Path, *, kept: int) -> None:
    """Gzip every archived segment but the newest, then drop all but `kept`.

    Runs after the lock is released: packing a large segment takes seconds, and
    every credential read waits on that lock. It touches only segments already
    archived, and two processes doing it at once each finish or find it done.
    """
    segments = _archives(path)
    for older in segments[:-1]:
        if not older.name.endswith(".jsonl"):
            continue
        packed = older.with_name(older.name + ".gz")
        temporary = packed.with_name(f"{packed.name}.{os.getpid()}.tmp")
        try:
            with older.open("rb") as source, gzip.open(temporary, "wb") as sink:
                while chunk := source.read(1 << 20):
                    sink.write(chunk)
            os.replace(temporary, packed)
            older.unlink()
        except FileNotFoundError:
            temporary.unlink(missing_ok=True)  # another process packed it first
    for gone in _archives(path)[:-kept] if kept > 0 else []:
        gone.unlink(missing_ok=True)


# ── writing ────────────────────────────────────────────────────────────────


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _machine() -> str:
    """A stable, non-identifying name for this machine.

    The hostname itself can carry a person's name, so the row holds a digest of
    it. Two rows from the same machine match; nobody learns whose it is.
    """
    raw = f"{platform.system()}/{socket.gethostname()}"
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def stamp(
    *,
    op: str,
    keys: Iterable[str],
    app: str,
    workspace: str = "",
    actor_did: str = "",
    reason: str = "",
    granted: bool = True,
    root: Path | None = None,
) -> dict[str, Any]:
    """Append one access receipt and return it.

    Only key NAMES are recorded. There is no parameter that takes a value, which
    is the point: a ledger that could hold a secret would eventually hold one.
    """
    operation = str(op).strip().lower()
    if operation not in OPERATIONS:
        raise ValueError(f"op must be one of {', '.join(sorted(OPERATIONS))}")
    names = sorted({str(key).strip() for key in keys if str(key).strip()})

    path = proof_path(root)
    archived = None
    with _FileLock(path.with_suffix(path.suffix + ".lock")):
        # Before this process vouches for a new head: is the row it last vouched for still where it left it,
        # with everything since chained onto it? Asked first, of the file as it is now.
        changed = _changed_since_vouched(path, root)
        previous = _previous_hash(path)
        try:
            archived = _archive_if_large(path, at_bytes=ARCHIVE_AT_BYTES)
        except OSError:
            pass  # a ledger that cannot be archived is still written to

        def make(op_: str, app_: str, names_: list[str], granted_: bool, reason_: str, before: str | None) -> dict[str, Any]:
            made: dict[str, Any] = {
                "kind": PROOF_KIND,
                "specVersion": SPEC_VERSION,
                "at": _now(),
                "op": op_,
                "granted": bool(granted_),
                "app": str(app_).strip() or "unknown",
                "keys": names_,
                "keyCount": len(names_),
                "machine": _machine(),
                **({"workspace": workspace} if workspace else {}),
                **({"actorDid": actor_did} if actor_did else {}),
                **({"reason": str(reason_)[:200]} if reason_ else {}),
                **({"previousProofHash": before} if before else {}),
            }
            made["proofHash"] = proof_sha256(canonical_json(made))
            return made

        rows = []
        if changed:
            # Written into the record itself, ahead of the row that was asked for, so that the head about to be
            # signed says what was found. It used to sign whatever the file had become, and a record rewritten
            # while the vault was open then checked as intact (found in a review, 2026-12-02).
            rows.append(make("denied", "passbook-record", ["*"], False,
                             f"the access record was changed outside PassBook: {changed}", previous))
            previous = rows[-1]["proofHash"]
        row = make(operation, app, names, granted, reason, previous)
        rows.append(row)
        try:
            at = path.stat().st_size
        except OSError:
            at = 0
        lines = [json.dumps(each, ensure_ascii=False, separators=(",", ":")) + "\n" for each in rows]
        # Where the asked-for row begins, in bytes: past whatever was there and the note written ahead of it.
        at += sum(len(line.encode("utf-8")) for line in lines[:-1])
        with open(path, "a", encoding="utf-8") as stream:
            stream.write("".join(lines))
        _tighten(path)
        _vouch(path, row["proofHash"])
        if _HEAD_WRITTEN.get(str(path)) == row["proofHash"]:
            _HEAD_AT[str(path)] = at
    if archived is not None:
        try:
            _pack_and_prune(path, kept=ARCHIVES_KEPT)
        except OSError:
            pass  # unpacked segments are still read and verified
    return row


def _tighten(path: Path) -> None:
    try:
        current = path.stat().st_mode & 0o777
        if current & ~0o600:
            path.chmod(current & 0o600)
    except OSError:
        pass


# ── reading and verifying ──────────────────────────────────────────────────


def _tail_lines(path: Path, limit: int) -> list[str]:
    """The last `limit` non-empty lines, reading backwards from the end.

    `read_stamps` used to be `read_text().split("\n")[-limit:]`, which reads
    the whole ledger to return its tail. On one machine the ledger reached
    1.2GB in four weeks, `passbook state` read it four times, and a call took
    83 seconds; the app polls it every five seconds, so the calls piled up.
    This costs the size of the rows asked for, whatever the file's size.
    """
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        end = handle.tell()
        chunks: list[bytes] = []
        found = 0
        position = end
        window = 1 << 16
        # One newline more than rows wanted: the first line in the window may
        # be cut, and the line before it bounds it.
        while position > 0 and found <= limit:
            start = max(0, position - window)
            handle.seek(start)
            chunk = handle.read(position - start)
            chunks.append(chunk)
            found += chunk.count(b"\n")
            position = start
            window = min(window * 2, 1 << 24)
    raw = b"".join(reversed(chunks))
    if position > 0:
        # Started mid-line: drop the partial first line.
        raw = raw[raw.index(b"\n") + 1:] if b"\n" in raw else b""
    # The same newline translation `read_text` applied, so a row reads the same.
    text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    lines = [line for line in text.split("\n") if line.strip()]
    return lines[-max(1, limit):]


def read_stamps(*, limit: int = 200, root: Path | None = None) -> list[dict[str, Any]]:
    """The most recent receipts, newest last. Safe to show anyone."""
    path = proof_path(root)
    wanted = max(1, limit)
    try:
        lines = _tail_lines(path, wanted) if path.exists() else []
    except (OSError, UnicodeDecodeError):
        lines = []
    # Just after an archive the ledger is short: the rest come from the segments.
    for segment in reversed(_archives(path)):
        if len(lines) >= wanted:
            break
        try:
            older = (_tail_lines(segment, wanted - len(lines)) if segment.name.endswith(".jsonl")
                     else [line for line in _segment_text(segment).split("\n") if line.strip()])
        except (OSError, UnicodeDecodeError, EOFError):
            continue
        lines = older[-(wanted - len(lines)):] + lines
    rows = []
    for line in lines:
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            rows.append({"kind": PROOF_KIND, "unreadable": True})
    return rows


USAGE_FILENAME = "credential-access-usage.json"
_USAGE_VERSION = 1
_USAGE_PROBE = 4096


def _fold_usage(seen: dict[str, dict[str, Any]], row: Mapping[str, Any]) -> None:
    at = row.get("at")
    app = str(row.get("app") or "")
    op = str(row.get("op") or "")
    for key in row.get("keys") or []:
        entry = seen.setdefault(str(key), {"count": 0, "last": "", "last_app": "", "last_op": "", "apps": []})
        entry["count"] += 1
        if app and app not in entry["apps"]:
            entry["apps"].append(app)
        # Rows are appended in order, so the last one wins without sorting.
        if at:
            entry["last"], entry["last_app"], entry["last_op"] = at, app, op


def _fold_bytes(seen: dict[str, dict[str, Any]], raw: bytes) -> None:
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            _fold_usage(seen, row)


def _usage_base(path: Path) -> dict[str, dict[str, Any]]:
    """What the archived rows contributed, saved when they were archived."""
    try:
        saved = json.loads(path.with_name(USAGE_BASE_FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    seen = saved.get("seen") if isinstance(saved, dict) and saved.get("version") == _USAGE_VERSION else None
    return seen if isinstance(seen, dict) else {}


def usage_by_key(*, root: Path | None = None, limit: int | None = None) -> dict[str, Any]:
    """When each key was last used, how often, and by what.

    Derived from the ledger rather than tracked separately, so it cannot drift
    from the record it summarises — and so a key that has never been read simply
    has no entry, rather than a zero that looks like data.

    The derivation is checkpointed next to the ledger: how far it has read, and
    the bytes at both ends of that span. The ledger only ever grows, so the next
    call folds in just the rows appended since. A ledger that no longer matches
    the checkpoint (replaced, truncated, rewritten at either end) is folded
    again from the first row. `limit` keeps the old meaning, the newest `limit`
    rows only, and skips the checkpoint.
    """
    if limit is not None:
        seen: dict[str, dict[str, Any]] = {}
        for row in read_stamps(limit=limit, root=root):
            _fold_usage(seen, row)
        return seen

    path = proof_path(root)
    cache_path = path.with_name(USAGE_FILENAME)
    try:
        handle = path.open("rb")
    except OSError:
        return {}
    with handle:
        stat = os.fstat(handle.fileno())
        # Only whole rows: a writer may be mid-append past the last newline.
        size = stat.st_size
        head = handle.read(min(size, _USAGE_PROBE))
        head_hash = proof_sha256(head.decode("utf-8", errors="replace"))

        cached: dict[str, Any] = {}
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cached = {}
        offset = cached.get("offset") if isinstance(cached, dict) else None
        seen = cached.get("seen") if isinstance(cached, dict) else None
        valid = (
            isinstance(offset, int) and isinstance(seen, dict)
            and cached.get("version") == _USAGE_VERSION
            and cached.get("inode") == stat.st_ino
            and cached.get("head") == head_hash
            and 0 <= offset <= size
        )
        if valid and offset:
            probe_start = max(0, offset - _USAGE_PROBE)
            handle.seek(probe_start)
            tail = handle.read(offset - probe_start)
            valid = cached.get("tail") == proof_sha256(tail.decode("utf-8", errors="replace"))
        if not valid:
            offset, seen = 0, _usage_base(path)

        # In chunks: the first fold of a large ledger is the whole file.
        handle.seek(offset)
        start, carry = offset, b""
        remaining = size - offset
        while remaining > 0:
            chunk = handle.read(min(remaining, 1 << 23))
            if not chunk:
                break
            remaining -= len(chunk)
            data = carry + chunk
            cut = data.rfind(b"\n") + 1
            _fold_bytes(seen, data[:cut])
            offset += cut
            carry = data[cut:]

        if offset != start or not valid:
            probe_start = max(0, offset - _USAGE_PROBE)
            handle.seek(probe_start)
            tail = handle.read(offset - probe_start)
            record = {
                "version": _USAGE_VERSION, "inode": stat.st_ino, "head": head_hash,
                "offset": offset, "tail": proof_sha256(tail.decode("utf-8", errors="replace")),
                "seen": seen,
            }
            try:
                temporary = cache_path.with_name(f"{cache_path.name}.{os.getpid()}.tmp")
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(record, stream, ensure_ascii=False, separators=(",", ":"))
                os.replace(temporary, cache_path)
            except OSError:
                pass  # a summary that cannot be saved is still a correct answer
    return seen


def history_for_key(key: str, *, root: Path | None = None, limit: int = 200) -> list[dict[str, Any]]:
    """Every recorded event touching one key, newest last, with its proof.

    The hashes travel with the rows on purpose: a history a person cannot check
    is just a list, and the whole point of the chain is that this one can be.
    """
    name = str(key).strip()
    out = []
    for row in read_stamps(limit=100000, root=root):
        if name in (row.get("keys") or []):
            out.append({
                "at": row.get("at", ""),
                "app": row.get("app", ""),
                "op": row.get("op", ""),
                "granted": row.get("granted", True),
                "reason": row.get("reason", ""),
                "machine": row.get("machine", ""),
                "actor_did": row.get("actorDid", ""),
                "proof": row.get("proofHash", ""),
                "previous": row.get("previousProofHash", ""),
            })
    return out[-max(1, limit):]


class ChainBreak(dict):
    """One place the ledger stops adding up."""


def recompute_proof_hash(row: Mapping[str, Any]) -> str:
    return proof_sha256(canonical_json({key: value for key, value in row.items() if key != "proofHash"}))


def verify_chain(*, root: Path | None = None) -> dict[str, Any]:
    """Walk the ledger and report every break.

    A break means a row was edited, removed, reordered, or inserted — the three
    ways an access gets hidden. Nothing here can prove the ledger is *complete*
    (a writer that never stamped leaves no trace), only that what is written has
    not been altered since.
    """
    return _verify_chain(root, set())


def _verify_chain(root: Path | None, missing: set[str]) -> dict[str, Any]:
    """Stream each segment once, crossing off signed hashes as we verify them."""
    path = proof_path(root)
    segments = _archives(path) + ([path] if path.exists() else [])
    if not segments:
        return {"ok": True, "rows": 0, "breaks": [], "detail": "No access ledger on this machine yet."}

    def lines() -> Iterable[str]:
        for segment in segments:
            try:
                opener = gzip.open if segment.name.endswith(".gz") else open
                with opener(segment, "rt", encoding="utf-8") as stream:
                    for line in stream:
                        if line.strip():
                            yield line.rstrip("\n")
            except (OSError, UnicodeDecodeError, EOFError):
                breaks.append(ChainBreak(row=count + 1, reason="unreadable segment"))

    breaks: list[ChainBreak] = []
    expected_previous: str | None = None
    count = 0
    for index, line in enumerate(lines(), start=1):
        count += 1
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            breaks.append(ChainBreak(row=index, reason="unreadable row"))
            expected_previous = proof_sha256(line)
            continue
        stated = row.get("previousProofHash")
        if expected_previous is not None and stated != expected_previous:
            breaks.append(ChainBreak(
                row=index,
                reason="row does not chain onto the one before it — a row was edited, removed or reordered",
            ))
        recomputed = recompute_proof_hash(row)
        if row.get("proofHash") != recomputed:
            breaks.append(ChainBreak(row=index, reason="row contents do not match its own hash"))
        elif missing:
            missing.discard(recomputed)
        expected_previous = row.get("proofHash") if isinstance(row.get("proofHash"), str) else recomputed
    return {
        "ok": not breaks,
        "rows": count,
        "breaks": breaks,
        "path": str(path),
        "segments": len(segments),
        "detail": "Every access row chains onto the one before it."
        if not breaks
        else f"{len(breaks)} break(s) — the ledger has been altered since it was written.",
    }


# ── a head only the signed-in service can write ────────────────────────────
#
# The chain above proves that the rows on disk agree with each other. It cannot prove they are the rows that
# were written: the hashes are plain SHA-256, so anything that can write the file can drop the newest rows, or
# remove one from the middle and recompute every hash after it, and `verify_chain` passes (measured, 2026-11-29:
# both, on a three-row ledger). SECURITY.md has always listed exactly that as something this project answers for.
#
# What a program running as the owner does not have is the vault's data key, which lives only in the signed-in
# broker. So each time the broker writes a row it also writes the HEAD: the hash of that row, and a MAC over it
# under a key derived from the data key. Every row's hash covers the row before it, so vouching for one hash
# vouches for every row up to it. A ledger that no longer contains the vouched-for row, with the hashes leading
# to it intact, has been cut or rewritten, and nothing without the key can make a head that says otherwise.
#
# What this does not catch, said plainly: putting back an OLDER ledger together with the head that went with it.
# Both were genuine once. The running broker remembers the newest head it wrote and notices that swap, so it
# takes restarting the broker, which locks the vault. Rows written by other processes after the broker's last
# row are not covered until the broker writes again.

HEAD_FILENAME = "access-head.json"

# Set by a signed-in broker (passbook_broker): proofHash -> MAC, hex. None in every other process.
_HEAD_SIGNER: Callable[[str], str] | None = None
# The newest head this process wrote, by ledger path: what a swapped-in older head is compared against.
_HEAD_WRITTEN: dict[str, str] = {}
# Where in the file that row begins, so the next write can look at it without reading the whole record.
_HEAD_AT: dict[str, int] = {}


def set_head_signer(signer: Callable[[str], str] | None) -> None:
    """Give this process the key that vouches for the ledger, or take it away. The broker's, at sign-in and lock."""
    global _HEAD_SIGNER
    _HEAD_SIGNER = signer
    if signer is None:
        _HEAD_WRITTEN.clear()
        _HEAD_AT.clear()


def _changed_since_vouched(path: Path, root: Path | None) -> str:
    """What is wrong with the record since this process last vouched for it, in words. Empty when nothing is.

    Other programs append rows of their own, so the tail moving on is ordinary. What is not: the row this
    process last vouched for gone from where it was written, or a row after it that does not chain. The usual
    case costs one seek and the rows added since. When the file has moved (an archive, or a rewrite) the whole
    record is checked instead, which is what `verify_head` does.
    """
    remembered = _HEAD_WRITTEN.get(str(path))
    if _HEAD_SIGNER is None or not remembered:
        return ""
    at = _HEAD_AT.get(str(path))
    try:
        if at is not None and path.stat().st_size > at:
            with path.open("rb") as handle:
                handle.seek(at)
                lines = [line for line in handle.read().decode("utf-8", "replace").split("\n") if line.strip()]
            first = json.loads(lines[0]) if lines else {}
            if first.get("proofHash") == remembered and recompute_proof_hash(first) == remembered:
                expected = remembered
                for line in lines[1:]:
                    row = json.loads(line)
                    if row.get("previousProofHash") != expected or recompute_proof_hash(row) != row.get("proofHash"):
                        return "a row added since PassBook's last one does not chain onto it"
                    expected = row["proofHash"]
                return ""
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    found = verify_head(root=root)
    return str(found.get("detail") or "it failed its check") if found.get("state") == "altered" else ""


def head_path(root: Path | None = None) -> Path:
    path = proof_path(root)
    return path.with_name(HEAD_FILENAME)


def _vouch(path: Path, proof_hash: str) -> None:
    """Write the head for the row just appended. Called under the ledger's lock; never fails the row."""
    signer = _HEAD_SIGNER
    if signer is None:
        return
    try:
        target = path.with_name(HEAD_FILENAME)
        text = json.dumps({"v": 1, "last": proof_hash, "at": _now(), "mac": signer(proof_hash)},
                          separators=(",", ":")) + "\n"
        handle = os.open(str(target) + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(str(target) + ".tmp", target)
        _HEAD_WRITTEN[str(path)] = proof_hash
    except Exception:  # noqa: BLE001 — a head that will not write is a gap `verify_head` reports, not a lost row
        pass


def verify_head(*, root: Path | None = None) -> dict[str, Any]:
    """Is the row the broker last vouched for still in the ledger, with the chain to it intact?

    Only meaningful in the process that holds the key (`set_head_signer`); elsewhere it says it cannot check.
    `state` is one of: `unchecked` (no key here), `none` (nothing vouched for yet), `ok`, or `altered`.
    """
    head = _authenticated_head(proof_path(root), _HEAD_SIGNER)
    if isinstance(head, dict):
        return head
    return verify_recorded_heads({head}, root=root)


def start_head_signing(signer: Callable[[str], str], *, root: Path | None) -> str | dict[str, Any]:
    """Authenticate the previous head before any new receipt can replace it.

    Only the public hash goes to the archive reader. It needs neither the key nor
    an open session and cannot accidentally check a newer sign-in's receipt.
    """
    path = proof_path(root)
    with _FileLock(path.with_suffix(path.suffix + ".lock")):
        head = _authenticated_head(path, signer)
        set_head_signer(signer)
        return head


def _authenticated_head(path: Path, signer: Callable[[str], str] | None) -> str | dict[str, Any]:
    if signer is None:
        return {"ok": True, "state": "unchecked",
                "detail": "Not checked against the signed-in service's record: the vault is locked."}
    try:
        head = json.loads(path.with_name(HEAD_FILENAME).read_text(encoding="utf-8"))
        last, mac = str(head["last"]), str(head["mac"])
    except FileNotFoundError:
        if str(path) in _HEAD_WRITTEN:
            return {"ok": False, "state": "altered",
                    "detail": "The record's head, written by PassBook's service, has been removed."}
        return {"ok": True, "state": "none", "detail": "PassBook's service has not written to the record since sign-in."}
    except (OSError, ValueError, KeyError, TypeError):
        return {"ok": False, "state": "altered", "detail": "The record's head is unreadable: it was changed outside PassBook."}
    if not hmac.compare_digest(mac, signer(last)):
        return {"ok": False, "state": "altered", "detail": "The record's head was not written by PassBook's service."}
    remembered = _HEAD_WRITTEN.get(str(path))
    if remembered and remembered != last:
        return {"ok": False, "state": "altered",
                "detail": "The record's head is older than the last one PassBook's service wrote: an earlier copy "
                          "of the record was put back."}
    return last


def verify_recorded_heads(heads: set[str], *, root: Path | None) -> dict[str, Any]:
    """Check the chain and the presence of each previously authenticated row."""
    missing = set(heads)
    chain = _verify_chain(root, missing)
    if missing:
        return {"ok": False, "state": "altered",
                "detail": "Rows PassBook's service wrote are no longer in the record: it was cut or rewritten."}
    if not chain["ok"]:
        return {"ok": False, "state": "altered", "detail": chain["detail"]}
    return {"ok": True, "state": "ok",
            "detail": "The record still holds every row up to the last one PassBook's service wrote."}


# ── the hook passbook calls ────────────────────────────────────────────────


def recorder(app: str, *, workspace: str = "", actor_did: str = "") -> Callable[..., None]:
    """A stamping callback bound to one app, for `passbook.request(...)`.

    Stamping must never be able to fail a credential read — a ledger that can
    take the studio down is worse than no ledger. Failures are swallowed here on
    purpose; `verify_chain()` is what surfaces a ledger that stopped working.
    """

    def record(*, op: str, keys: Iterable[str], granted: bool = True, reason: str = "") -> None:
        try:
            stamp(
                op=op, keys=keys, app=app, workspace=workspace,
                actor_did=actor_did, reason=reason, granted=granted,
            )
        except Exception:  # noqa: BLE001 — never break a read to write a receipt
            pass

    return record
