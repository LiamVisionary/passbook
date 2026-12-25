# SPDX-License-Identifier: Apache-2.0
"""Transactional metadata for managed applications. Never store credential values.

SQLite supplies cross-process serialization and crash recovery for grants,
approval challenges, and request idempotency. Vault material stays in the
existing encrypted store; this database contains public keys and safe metadata.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
import sqlite3
import stat
import time
from pathlib import Path
from threading import Lock
from typing import Any, Iterator, Mapping

FILENAME = "passbook-integrations.sqlite3"
MAX_CLOCK_SKEW_MS = 120_000
_CREATE_LOCK = Lock()

# Only the HTTP body may grow. Allow room around an operation for the
# installation proof and workspace hint without subtracting from its budget.
CONTROL_BYTES = 48_000
OPERATION_BYTES = 16 * 1024 * 1024
SIGNED_BYTES = OPERATION_BYTES + 4096
UPLOAD_ACTIONS = ("authorize-begin", "authorize-use", "request", "use")


def too_large(limit: int = OPERATION_BYTES) -> dict[str, Any]:
    return {"ok": False, "code": "request-too-large", "limitBytes": limit,
            "error": f"PassBook accepts up to {limit:,} UTF-8 bytes for this request. "
                     "Reduce its size. Nothing was sent to the provider."}


def check_operation(operation: Mapping[str, Any]) -> None:
    params = operation.get("parameters")
    if isinstance(params, dict) and "body" in params and not ({"connector", "signing"} & params.keys()):
        metadata = {**operation, "parameters": {k: v for k, v in params.items() if k != "body"}}
        if len(canonical(metadata).encode()) > CONTROL_BYTES:
            raise ManagedError(too_large(CONTROL_BYTES)["error"], "request-too-large")
        limit = OPERATION_BYTES
    else:
        limit = CONTROL_BYTES
    if len(canonical(operation).encode()) > limit:
        raise ManagedError(too_large(limit)["error"], "request-too-large")


class ManagedError(ValueError):
    def __init__(self, message: str, code: str = "invalid-request"):
        super().__init__(message)
        self.code = code


def is_busy(error: sqlite3.OperationalError) -> bool:
    # Python 3.9 and 3.10 do not expose SQLite's error name on exceptions.
    return (getattr(error, "sqlite_errorname", "").startswith(("SQLITE_BUSY", "SQLITE_LOCKED"))
            or str(error) in {"database is locked", "database table is locked"})


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


# ── a row's authority is approved by its owner ─────────────────────────────
#
# This file is the owner's to write, so any program running as them can add a row. Three kinds of row are
# authority: an `allowance` says which transactions an agent may have signed without asking, a `binding` says whose signature the service obeys and for which workspace, and a `weblink`
# says whose key the whole workspace is sealed to, and where it is posted. Both used to be believed as
# found: a row inserted by hand had the service hand out values, or seal a workspace to a stranger's key
# every fifteen minutes (found in a review, 2026-12-02).
#
# So each carries a seal: a MAC, under a key derived from the workspace's data key, over the fields that
# carry the authority. It is made where the owner's password has just produced that key, and checked where
# the service holds it. A row without a good one is nobody's approval. Bookkeeping fields (paused, last
# synced, revoked) are outside it: changing them only narrows what the row allows.
AUTHORITY = {
    "app-operation": ("id", "installationId", "publicKey", "workspace", "operation", "expiresMs", "status"),
    "binding": ("installationId", "publicKey", "workspace", "profile", "app", "background", "deviceFactor"),
    "weblink": ("did", "seal", "fingerprint", "relay", "workspace"),
    # What an agent may sign without asking (passbook_tx).
    "allowance": ("id", "agent", "key", "workspace", "network", "wallet", "contract", "selector", "limit", "createdMs",
                  "expiresMs", "events"),
}


def authority_seal(kind: str, row: Mapping[str, Any], dek: bytes) -> str:
    import hmac

    key = hmac.new(bytes(dek), b"passbook/v2/connections", hashlib.sha256).digest()
    said = canonical({field: row.get(field) for field in AUTHORITY[kind]})
    return hmac.new(key, f"{kind}\n{said}".encode("utf-8"), hashlib.sha256).hexdigest()


def approved(kind: str, row: Mapping[str, Any], dek: bytes) -> bool:
    """Was this row's authority approved with the key that opens its workspace?"""
    return secrets.compare_digest(str(row.get("approval") or ""), authority_seal(kind, row, dek))


def now_ms() -> int:
    return int(time.time() * 1000)


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def unb64(value: str) -> bytes:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, TypeError) as exc:
        raise ManagedError("The connection proof is invalid.", "invalid-proof") from exc


def identifier() -> str:
    return secrets.token_hex(16)


def installation_id(public_key: str) -> str:
    raw = unb64(public_key)
    if len(raw) != 32:
        raise ManagedError("The connection proof is invalid.", "invalid-proof")
    return hashlib.sha256(raw).hexdigest()


def signed_bytes(action: str, installation: str, issued_at: int, nonce: str, body_json: str) -> bytes:
    # Sign the original JSON text, not a reserialization: JS and Python differ
    # in number formatting. Only the parsed authenticated text may be executed.
    return canonical([1, action, installation, issued_at, nonce, body_json]).encode("utf-8")


def verified_body(envelope: Mapping[str, Any]) -> dict[str, Any]:
    raw = envelope.get("bodyJson")
    action = envelope.get("action")
    limit = SIGNED_BYTES if action in UPLOAD_ACTIONS else CONTROL_BYTES
    if isinstance(raw, str) and len(raw.encode()) > limit:
        raise ManagedError(too_large(limit)["error"], "request-too-large")
    if not isinstance(raw, str):
        raise ManagedError("The request is invalid.")
    try:
        body = json.loads(raw, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, TypeError) as exc:
        raise ManagedError("The request is invalid.") from exc
    if not isinstance(body, dict):
        raise ManagedError("The request is invalid.")
    if action in ("use", "request"):
        check_operation(body)
    elif action == "authorize-begin" and isinstance(body.get("operation"), dict):
        # The CLI adds these two display hints after checking the caller's
        # operation. Keep their allowance bounded by the signed envelope.
        op = body["operation"]
        check_operation({k: v for k, v in op.items() if k not in ("workspace", "agentName")})
        if len(canonical([op.get("workspace"), op.get("agentName")]).encode()) > 4096:
            raise ManagedError(too_large(4096)["error"], "request-too-large")
    return body


class Store:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.path = self.root / FILENAME

    @contextlib.contextmanager
    def transaction(self, *, timeout: float = 20) -> Iterator["Transaction"]:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Refuse symlinks before SQLite gets an opportunity to follow one.
        if not stat.S_ISREG(self._ensure_file().st_mode):
            raise ManagedError("The connection records cannot be opened safely.", "storage-unavailable")
        os.chmod(self.path, 0o600)
        conn = sqlite3.connect(str(self.path), timeout=timeout, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("CREATE TABLE IF NOT EXISTS records (kind TEXT NOT NULL, id TEXT NOT NULL, "
                         "body TEXT NOT NULL, PRIMARY KEY(kind,id))")
            yield Transaction(conn)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _ensure_file(self) -> os.stat_result:
        # Closing a separate descriptor on an existing SQLite file can drop
        # locks held by another thread on POSIX. Only SQLite opens it after creation.
        with _CREATE_LOCK:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
            return self.path.lstat()


class Transaction:
    def __init__(self, connection: sqlite3.Connection):
        self.connection = connection

    def get(self, kind: str, ident: str) -> dict[str, Any] | None:
        row = self.connection.execute("SELECT body FROM records WHERE kind=? AND id=?", (kind, ident)).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, kind: str, ident: str, value: Mapping[str, Any]) -> None:
        self.connection.execute("INSERT INTO records(kind,id,body) VALUES(?,?,?) "
                                "ON CONFLICT(kind,id) DO UPDATE SET body=excluded.body", (kind, ident, canonical(value)))

    def delete(self, kind: str, ident: str) -> None:
        self.connection.execute("DELETE FROM records WHERE kind=? AND id=?", (kind, ident))

    def all(self, kind: str) -> list[dict[str, Any]]:
        return [json.loads(row[0]) for row in self.connection.execute("SELECT body FROM records WHERE kind=?", (kind,))]


# ── one app, several workspaces ─────────────────────────────────────────────
#
# An app installation (HivemindOS) may be connected to several workspaces at once (Liam, 2026-12-06: "what if i want
# to connect more than 1 passbook workspace to hivemindos?"). Its first connection keeps the record it always had,
# under the installation id alone, so a connection made before this change, its approval seal and its background
# access carry on untouched. Each further workspace gets its own record, `<installation id>@<workspace>`. A signed
# request names the workspace it means in its body's `connection`; one that names none means the first connection,
# which is what every request meant before.

CONNECTION_FIELD = "connection"


def _extra_binding_id(ident: str, workspace: str) -> str:
    return f"{ident}@{workspace}"


def find_binding(tx: Transaction, ident: str, workspace: str = "") -> tuple[str, dict[str, Any] | None]:
    """The record id and row of this installation's connection to `workspace` ("" means its first one).

    For a workspace with no connection yet, the id is where a new one would be kept: the first record when the
    installation has no live connection there (a disconnected first connection is reused, as it always was), or a
    record of its own beside it.
    """
    first = tx.get("binding", ident)
    if not workspace:
        # A request that names no workspace is for the first connection still live: once the first one is
        # disconnected, the next one answers for it, so a host that never names a workspace keeps working.
        if first and not first.get("revokedAt"):
            return ident, first
        live = bindings_of(tx, ident)
        return (binding_record_id(tx, live[0]), live[0]) if live else (ident, first)
    if first and first.get("workspace") == workspace:
        return ident, first
    extra_id = _extra_binding_id(ident, workspace)
    extra = tx.get("binding", extra_id)
    if extra:
        return extra_id, extra
    if not first or first.get("revokedAt"):
        return ident, None
    return extra_id, None


def binding_record_id(tx: Transaction, binding: Mapping[str, Any]) -> str:
    """Where this connection row is kept."""
    return find_binding(tx, str(binding["installationId"]), str(binding.get("workspace") or ""))[0]


def put_binding(tx: Transaction, binding: Mapping[str, Any]) -> None:
    tx.put("binding", binding_record_id(tx, binding), binding)


def bindings_of(tx: Transaction, ident: str, *, live: bool = True) -> list[dict[str, Any]]:
    """Every connection this installation holds, its first one first."""
    rows = [row for row in tx.all("binding") if row.get("installationId") == ident
            and (not live or not row.get("revokedAt"))]
    first = tx.get("binding", ident)
    head = first.get("workspace") if first else None
    return sorted(rows, key=lambda row: (row.get("workspace") != head, str(row.get("connectedAt") or "")))


def requested_workspace(envelope: Mapping[str, Any]) -> str:
    """The workspace a signed request names (its body's `connection`); "" for the first connection."""
    body_json = envelope.get("bodyJson")
    if not isinstance(body_json, str) or CONNECTION_FIELD not in body_json:
        return ""
    try:
        body = json.loads(body_json)
    except ValueError:
        return ""
    value = body.get(CONNECTION_FIELD) if isinstance(body, dict) else None
    return value.strip()[:64] if isinstance(value, str) else ""


def verify(envelope: Mapping[str, Any], tx: Transaction) -> dict[str, Any]:
    ident = str(envelope.get("installationId") or "")
    _, binding = find_binding(tx, ident, requested_workspace(envelope))
    if not binding or binding.get("revokedAt"):
        raise ManagedError("Connect PassBook to this app first.", "not-connected")
    return _verify_proof(envelope, tx, binding)


def _verify_proof(envelope: Mapping[str, Any], tx: Transaction, binding: Mapping[str, Any]) -> dict[str, Any]:
    """Verify a saved authority's exact proof without creating a live binding."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    ident = str(envelope.get("installationId") or "")
    if ident != binding.get("installationId"):
        raise ManagedError("The app could not verify this request.", "invalid-proof")
    issued = envelope.get("issuedAt")
    nonce = envelope.get("nonce")
    verified_body(envelope)
    if (not isinstance(issued, int) or isinstance(issued, bool)
            or abs(now_ms() - issued) > MAX_CLOCK_SKEW_MS
            or not isinstance(nonce, str) or not 16 <= len(nonce) <= 128):
        raise ManagedError("This connection proof has expired. Please try again.", "invalid-proof")
    try:
        Ed25519PublicKey.from_public_bytes(unb64(binding["publicKey"])).verify(
            unb64(str(envelope.get("signature") or "")),
            signed_bytes(str(envelope.get("action") or ""), ident, issued, nonce, envelope["bodyJson"]))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ManagedError("The app could not verify this request.", "invalid-proof") from exc
    replay_id = hashlib.sha256((ident + ":" + nonce).encode()).hexdigest()
    if tx.get("nonce", replay_id):
        raise ManagedError("This connection proof has already been used.", "replayed-proof")
    tx.put("nonce", replay_id, {"id": replay_id, "expires": issued + MAX_CLOCK_SKEW_MS})
    for item in tx.all("nonce"):
        if item["expires"] < now_ms():
            tx.delete("nonce", item["id"])
    return dict(binding)
