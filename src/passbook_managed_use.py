# SPDX-License-Identifier: Apache-2.0
"""Credential use under verified installations; no agent-facing plaintext path."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import urllib.parse
from pathlib import Path
from typing import Any, Mapping

import passbook
import passbook_access as access
import passbook_aws
import passbook_grant as grant_tools
import passbook_vault as vault
import passbook_sync
from passbook_managed_store import ManagedError, Store, Transaction, canonical, identifier, is_busy, now_ms
from passbook_integrations import (_password_key, _public_request, _ready, env_for, require_request,
                                   stamp, text, workspace_path, record, PENDING_MS)

KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")



# The Advent door tool's calls (HivemindOS tools/advent-door.mjs; the world's POST /advent/ops), each named on the
# approval card as what it will do. Every one still waits for the owner, goes only to ADVENT_DESTINATION and is signed
# over its own exact body. Liam, 2026-12-14, after `post` stopped working once this Mac took verified connections:
# "fix passbook ... while maintaining its security."
ADVENT_DOOR_CALLS = {
    "post": ("Replace Advent Door {day}'s post",
             "Deletes Door {day}'s post in the Hive community and sends the door as it now is, pinned."),
    "clear": ("Shut Advent Door {day}", "Unsets Door {day}: it shuts and nothing more goes out for it."),
    "takedown": ("Take down Advent Door {day}",
                 "Deletes Door {day}'s post in the Hive community and shuts the door."),
}
ADVENT_READS = {
    "show": ("Read Advent door status", "Check which Advent doors are open."),
    "votes": ("Read Advent votes", "Check each idea's votes and why its count changed."),
    "prizes": ("Read Advent prize deliveries", "Check whether Advent winners have their prizes."),
}
ADVENT_CALLS = {"set", *ADVENT_DOOR_CALLS, *ADVENT_READS}

def keys_of(value: Any) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= 64:
        raise ManagedError("Choose the keys needed for this operation.")
    if any(not isinstance(key, str) or not KEY.fullmatch(key) for key in value):
        raise ManagedError("A key name is invalid.")
    return sorted(set(value))


# This machine's pairing keys and its list of paired machines (passbook_guardsync). The service's own doors
# refuse them (passbook_broker, `_GUARD_SYNC_PREFIX`): reading them opens every envelope another machine seals
# for this one, and writing the list pairs a device nobody typed a password for. A connected app's door has
# to refuse them too.
MACHINES_OWN = "PASSBOOK_GUARD_SYNC_"


def _raw(root: Path, workspace: str) -> dict[str, str]:
    path = workspace_path(root, workspace)
    try:
        return passbook.parse_env_text(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def _values(root: Path, workspace: str, keys: list[str], broker: Any) -> dict[str, str]:
    # Managed bindings never inherit a daemon's ambient environment or another
    # workspace's keys. Existing standalone inheritance remains separate.
    raw = _raw(root, workspace)
    dek, profile = broker._held_dek(workspace)
    values: dict[str, str] = {}
    for key in keys:
        value = raw.get(key)
        if not value or key.startswith(MACHINES_OWN):
            continue
        if vault.is_sealed(value):
            if dek is not None:
                try:
                    values[key] = vault.unseal_value(key, value, dek, profile_id=profile)
                except vault.VaultError:
                    pass
        elif not value.startswith("hive-sealed:"):
            values[key] = value
    return values


def _policy_denials(root: Path, binding: Mapping[str, Any], body: Mapping[str, Any], keys: list[str], broker: Any,
                    *, host_answered: bool = False) -> list[str]:
    """The keys this operation may not use. `host_answered`: its owner let this one request through to its
    host on the request card (a risky `passbook use` request, whose yes is never saved to a guard)."""
    policy = broker.read_policy(root)
    parameters = body.get("parameters")
    method = str(parameters.get("method") or "GET") if isinstance(parameters, Mapping) else "GET"
    denied = []
    for key in keys:
        # An owner-created managed grant may answer ask, but cannot override an
        # explicit never, project, audience, workspace, or host restriction.
        verdict = access.decide_key(str(body.get("agentId") or binding["app"]), key, policy,
                                    root=root, workspace=binding["workspace"], project=str(body.get("project") or ""))
        if verdict["outcome"] == "refuse":
            denied.append(key)
        destination = str(body.get("destination") or "")
        if destination and not host_answered and grant_tools.destinations_for(key, policy):
            if not grant_tools.host_allowed(key, destination, policy, method=method)["allowed"]:
                denied.append(key)
    return sorted(set(denied))


def compact(operation: dict[str, Any]) -> dict[str, Any]:
    """Keep large HTTP bodies out of approval records, including settled ones."""
    from passbook_managed_store import CONTROL_BYTES
    params = operation["parameters"]
    if "body" not in params or "connector" in params or "signing" in params:
        return operation
    data = canonical(params["body"]).encode()
    if len(data) <= CONTROL_BYTES:
        return operation
    return {**operation, "parameters": {k: v for k, v in params.items() if k != "body"},
            "attachmentDigest": hashlib.sha256(data).hexdigest()}


def restore(operation: Mapping[str, Any], supplied: Mapping[str, Any]) -> dict[str, Any]:
    params = operation["parameters"]
    if "attachmentDigest" not in operation:
        return params
    if ("body" not in supplied or
            hashlib.sha256(canonical(supplied["body"]).encode()).hexdigest() != operation["attachmentDigest"]):
        raise ManagedError("The attachment differs from the approved request.", "attachment-mismatch")
    return {**params, "body": supplied["body"]}


def _normalize(body: Mapping[str, Any], binding: Mapping[str, Any], *, owner_window: bool = False) -> dict[str, Any]:
    agent = text(body.get("agentId"), limit=128, required=True)
    keys = keys_of(body.get("keys"))
    operation = text(body.get("operation"), limit=100, required=True)
    destination = text(body.get("destination"), limit=2048, required=True)
    parsed = urllib.parse.urlsplit(destination)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment or "{{" in destination or "\\" in destination):
        raise ManagedError("Choose a secure connection destination.", "invalid-destination")
    parameters = body.get("parameters", {})
    if not isinstance(parameters, dict):
        raise ManagedError("The operation parameters are invalid.")
    url = parameters.get("url", destination)
    if url != destination:
        raise ManagedError("The requested destination changed.", "destination-mismatch")
    method = text(parameters.get("method", "GET"), limit=10).upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}:
        raise ManagedError("This connection operation is not supported.")
    headers = parameters.get("headers", {})
    if not isinstance(headers, dict) or len(headers) > 32:
        raise ManagedError("The request headers are invalid.")
    for key, value in headers.items():
        if (not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,80}", key)
                or not isinstance(value, str) or any(ord(c) < 32 for c in value)
                or key.lower() in {"host", "connection", "content-length", "proxy-authorization", "cookie"}):
            raise ManagedError("The request headers are invalid.")
    params = {"url": destination, "method": method, "headers": headers}
    if "body" in parameters:
        params["body"] = parameters["body"]
    from passbook_managed_http import LAB_SIGNING, lab_payload
    signing = parameters.get("signing")
    # Operations requiring a one-time review carry the reason on the card.
    operation_risk = ""
    import passbook_base_rpc
    if parameters.get("connector") == passbook_base_rpc.CONNECTOR:
        params, operation, reason = passbook_base_rpc.review(body, keys, owner_window)
    elif "connector" in parameters:
        from passbook_managed_http import WORKER_AUTH, WORKER_PUT, worker_target
        target = worker_target(destination)
        if (not owner_window or parameters != WORKER_PUT or not target
                or body.get("account") != target[0] or body.get("operation") != "Install Worker secret"
                or keys != sorted([target[1], WORKER_AUTH])):
            raise ManagedError("This request does not match the approved Worker secret destination.")
        params = {**WORKER_PUT, "url": destination}
        operation = f"Install {target[1]} on {target[0]}"
        reason = ("Deploy this secret immediately on Cloudflare. Agent #547 may launch on Base "
                  "after its next successful check. A confirmed launch cannot be undone.")
    elif signing == LAB_SIGNING:
        params["signing"] = signing
        message = lab_payload(params, keys)
        if not owner_window or message is None:
            raise ManagedError("Use a local request with the exact Evidence Lab commit text.")
        digest = hashlib.sha256(message).hexdigest()
        paths = [line.split(" ")[0] for line in params["body"].split("\n")[2:]]
        operation = "Sign a bee-self-test commit locally"
        reason = f"SHA-256 {digest}. {len(paths)} file(s): " + ", ".join(paths)[:260]
        operation_risk = "A signature approves this exact change."
    elif signing is not None:
        from passbook_managed_http import ADVENT_DESTINATION, ADVENT_KEY
        payload = params.get("body")
        if signing != "hiveverse-advent":
            raise ManagedError("PassBook does not support that signing method. No key was used.")
        if (destination != ADVENT_DESTINATION
                or keys != [ADVENT_KEY] or method != "POST" or headers
                or not isinstance(payload, dict) or payload.get("do") not in ADVENT_CALLS
                or len(canonical(payload).encode()) > 1900
                or grant_tools.placeholders(canonical(payload))):
            raise ManagedError("This signing operation does not match the Advent connection.")
        params["signing"] = signing
        verb = payload["do"]
        if verb == "set":
            day, door = payload.get("day"), payload.get("door")
            if type(day) is not int or not 1 <= day <= 24 or not isinstance(door, dict):
                raise ManagedError("Choose the Advent door to open.")
            title = text(door.get("title"), limit=60, required=True)
            reason = text(door.get("line"), limit=240, required=True)
            operation = f"Open Advent Door {day} · {title}"
        elif verb in ADVENT_DOOR_CALLS:
            # A call on one door carries that door and nothing else, so the card says exactly what it does.
            day = payload.get("day")
            if set(payload) != {"do", "day"} or type(day) is not int or not 1 <= day <= 24:
                raise ManagedError("Choose the Advent door.")
            operation, reason = (part.format(day=day) for part in ADVENT_DOOR_CALLS[verb])
            operation_risk = f"It changes what the Hive community sees for Advent Door {day}."
        else:
            if set(payload) != {"do"} and verb != "show":
                raise ManagedError("This signing operation does not match the Advent connection.")
            operation, reason = ADVENT_READS[verb]
    else:
        reason = text(body.get("reason"), limit=500)
    encoded = canonical(params)
    placeholders = grant_tools.placeholders(encoded)
    if signing is None and "connector" not in params and passbook_aws.target(destination):
        # AWS takes a signature, never the secret. The card names the action, because one address answers for all.
        wrong = passbook_aws.problem(destination, headers) if passbook_aws.asked(headers) else (
            passbook_aws.HOW if any("SECRET_ACCESS_KEY" in key.upper() for key in keys) else "")
        if wrong:
            raise ManagedError(wrong, "aws-signing")
        try:
            does = passbook_aws.action(destination, headers, params.get("body")) if passbook_aws.asked(headers) else ""
        except passbook_aws.AwsError as error:
            raise ManagedError(str(error), "aws-signing") from None
        operation_risk = operation_risk or passbook_aws.risk(method, destination, headers, params.get("body"))
        # Always in the same place: an agent's own words can hold any name ("ListUsers, not CreateAccessKey").
        if does and operation != does and not operation.endswith(f"({does})"):
            operation = f"{operation[:97 - len(does)]} ({does})"
    elif passbook_aws.asked(headers):
        raise ManagedError(passbook_aws.problem(destination, headers) or passbook_aws.HOW, "aws-signing")
    if not set(placeholders).issubset(set(keys)):
        raise ManagedError("The operation asks for a key that was not listed.")
    if not placeholders and signing is None and "connector" not in params:
        # A convenient safe default for the ordinary single bearer-key case.
        # Multi-key/auth schemes must supply their exact header templates.
        if len(keys) != 1 or any(key.lower() == "authorization" for key in headers):
            raise ManagedError("Choose how this connection uses the selected keys.")
        params["headers"] = {**headers, "Authorization": "Bearer {{" + keys[0] + "}}"}
    if signing is None and "connector" not in params:
        from passbook_managed_http import worker_target
        if worker_target(destination):
            # These Worker secrets have a connection of their own, with its own one-time review: a hand-built
            # request to the same address does not get to go around it now that a key may go in a body.
            raise ManagedError("This Worker secret is installed through its own connection.")
    # A key may go in a header or in the body, never in the URL (checked above). Until 2026-12-14 a key in the body
    # was refused outright, so creating a secret at a service could not be asked for at all; now it is asked about on
    # the request card like any other use, and PassBook fills it in (passbook_managed_http `_filled`).
    if signing is None and "connector" not in params and set(
            grant_tools.placeholders(*params["headers"].values(), canonical(params.get("body")))) != set(keys):
        raise ManagedError("Every requested key must be used by this connection.")
    task = text(body.get("taskId"), limit=200)
    project = text(body.get("project"), limit=128)
    account = text(body.get("account"), limit=200)
    idem = text(body.get("idempotencyKey"), limit=200, required=True)
    # Include HTTP method in the permission operation even if a caller reuses a
    # friendly label. A read grant must never authorize a DELETE at the same URL.
    op = operation if operation.startswith(method + " ") else method + " " + operation
    permission = {"agentId": agent, "workspace": binding["workspace"], "project": project, "keys": keys,
                  "operation": op, "destination": destination, "account": account}
    fingerprint = hashlib.sha256(canonical({**permission, "parameters": params}).encode()).hexdigest()
    digest = hashlib.sha256(canonical({**permission, "taskId": task, "parameters": params}).encode()).hexdigest()
    # A request that changes something at a path that usually means keys, money, members, webhooks or secrets:
    # the plain reason, shown with the request, and only a once grant answers it (`_covering_grant`,
    # passbook_integrations `_challenge`). Set only when there is one, so every other request is the same
    # record it always was (a `passbook use` request in flight compares its whole operation).
    risky = grant_tools.risky_endpoint(method, destination) or operation_risk
    return {**permission, "installationId": binding["installationId"], "parameters": params,
            "taskId": task, "idempotencyKey": idem, "fingerprint": fingerprint, "digest": digest,
            "agentName": text(body.get("agentName") or agent, limit=100),
            "workspaceName": binding["name"], "deviceName": text(body.get("deviceName"), limit=100),
            "reason": reason, **({"risky": risky} if risky else {})}


def _covering_grant(tx: Transaction, request: Mapping[str, Any]) -> dict[str, Any] | None:
    """The grant that already answers this request, or None.

    A grant for more than one use made since path rules carries `destinationRule`, the template of the URL it
    was given for (passbook_grant `destination_template`), and covers any request with the same template:
    a yes to reading /v1/files/file-abc123 covers /v1/files/file-def456. A grant without one (every grant made
    before, and every once grant) covers only its exact destination. A risky request is covered only by a
    once grant made for it.
    """
    for grant in tx.all("grant"):
        if grant.get("revokedAt") or (grant.get("expiresMs") and grant["expiresMs"] <= now_ms()):
            continue
        if any(grant.get(key) != request.get(key) for key in ("installationId", "agentId", "workspace", "operation", "account", "project")):
            continue
        rule = grant.get("destinationRule")
        if (grant_tools.destination_template(request.get("destination") or "") != rule if rule
                else grant.get("destination") != request.get("destination")):
            continue
        if request.get("risky") and grant["scope"] != "once":
            continue
        if grant["scope"] != "all-keys" and not set(request["keys"]).issubset(grant["keys"]):
            continue
        if grant["scope"] == "task" and (not request["taskId"] or grant["taskId"] != request["taskId"]):
            continue
        if grant["scope"] == "once" and (grant.get("usedAt") or grant["fingerprint"] != request["fingerprint"]):
            continue
        return grant
    return None


def _request(body: Mapping[str, Any], root: Path, tx: Transaction, binding: Mapping[str, Any], broker: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    candidate = _normalize(body, binding)
    candidate["workspaceName"] = passbook.workspace_label(binding["workspace"], env_for(root))
    denied = _policy_denials(root, binding, candidate, candidate["keys"], broker)
    if denied:
        raise ManagedError("This operation is restricted by your key permissions.", "policy-denied")
    raw = _raw(root, binding["workspace"])
    missing = [key for key in candidate["keys"] if not raw.get(key)]
    # Per connection: one app connected to two workspaces keeps their retries apart. The first connection keeps the
    # key it always had, so a retry already in flight still finds its request.
    scope = [candidate["installationId"], candidate["agentId"], candidate["idempotencyKey"]]
    if binding.get("workspace") != (tx.get("binding", candidate["installationId"]) or {}).get("workspace"):
        scope.append(candidate["workspace"])
    alias_id = hashlib.sha256(canonical(scope).encode()).hexdigest()
    alias = tx.get("request-key", alias_id)
    if alias:
        if alias["digest"] != candidate["digest"]:
            raise ManagedError("This retry changed the requested operation.", "idempotency-conflict")
        row = tx.get("request", alias["requestId"])
        if row:
            row["missingKeys"] = missing
            tx.put("request", row["id"], row)
            return row, candidate
    # Agent-local idempotency namespace prevents one agent from learning or
    # taking over another agent's operation by guessing its retry key.
    for row in tx.all("request"):
        if all(row.get(key) == candidate[key] for key in ("installationId", "workspace", "agentId", "idempotencyKey")):
            if row["digest"] != candidate["digest"]:
                raise ManagedError("This retry changed the requested operation.", "idempotency-conflict")
            row["missingKeys"] = missing
            tx.put("request", row["id"], row)
            return row, candidate
    # Concurrent retries from the same task collapse only when the complete
    # operation matches. A larger permission never joins a smaller request.
    for row in tx.all("request"):
        if (row["installationId"] == candidate["installationId"] and row.get("workspace") == candidate["workspace"]
                and row["digest"] == candidate["digest"]
                and row["status"] == "pending" and row["expiresMs"] > now_ms()):
            tx.put("request-key", alias_id, {"requestId": row["id"], "digest": candidate["digest"]})
            return row, candidate
    expires = now_ms() + PENDING_MS
    if sum(row["status"] == "pending" and row["agentId"] == candidate["agentId"]
           and row["installationId"] == candidate["installationId"] and row["expiresMs"] > now_ms()
           for row in tx.all("request")) >= 50:
        raise ManagedError("This agent already has many pending key requests. Resolve them before asking for more.", "request-limit")
    row = {**compact(candidate), "id": identifier(), "status": "pending", "createdAt": stamp(),
           "expiresAt": stamp(expires), "expiresMs": expires, "missingKeys": missing}
    cover = _covering_grant(tx, row)
    if cover:
        row.update({"status": "approved", "grantId": cover["id"]})
    tx.put("request", row["id"], row)
    tx.put("request-key", alias_id, {"requestId": row["id"], "digest": candidate["digest"]})
    record(root, binding, "ask", row["keys"], request_id=row["id"], agent_id=row["agentId"])
    return row, {**candidate, "_created": True}


def _supply(body: Mapping[str, Any], root: Path, tx: Transaction, binding: Mapping[str, Any]) -> dict[str, Any]:
    row = require_request(tx, binding, body.get("requestId")) if body.get("requestId") else None
    if row and row["status"] != "pending":
        raise ManagedError("This request has already been answered.", "already-resolved")
    key = text(body.get("key"), limit=128, required=True)
    if key.startswith(MACHINES_OWN) or not KEY.fullmatch(key) or (row and key not in row["keys"]):
        raise ManagedError("This key was not requested.")
    value = body.get("value")
    if not isinstance(value, str) or not value or len(value) > 32_000 or "\x00" in value or "\n" in value or "\r" in value:
        raise ManagedError("Enter a valid key value.")
    dek, profile = _password_key(root, binding["workspace"], body.get("password"))
    raw = _raw(root, binding["workspace"])
    overwrite = body.get("overwrite") is True and row is None
    if raw.get(key) and not overwrite:
        raise ManagedError("This key is already saved. It does not need adding again.", "already-present")
    sealed = vault.seal_value(key, value, dek, profile_id=profile)
    # Existing PassBook writer preserves comments/other values and writes an
    # encrypted value atomically. The managed transaction serializes its writers.
    passbook.set_values({key: sealed}, environ=env_for(root, binding["workspace"]),
                        path=workspace_path(root, binding["workspace"]), overwrite=overwrite)
    passbook_sync.touch_meta(workspace_path(root, binding["workspace"]), [key])
    if row:
        row["missingKeys"] = [name for name in row["keys"] if not _raw(root, binding["workspace"]).get(name)]
        tx.put("request", row["id"], row)
    record(root, binding, "write", [key], request_id=row["id"] if row else "")
    return {"ok": True, **({"request": _public_request(row)} if row else {}), "saved": True}


def credential_names(root: Path, binding: Mapping[str, Any]) -> dict[str, Any]:
    credentials: set[str] = set()
    configuration: set[str] = set()
    env = env_for(root)
    names = set(passbook.workspaces(env)) | {"main", binding["workspace"]}
    stores: list[dict[str, Any]] = []
    for workspace in sorted(names):
        path = workspace_path(root, workspace)
        raw = _raw(root, workspace)
        skip = vault.skip_list(root=path.parent)
        own: set[str] = set()
        for key, value in raw.items():
            if vault.matches_skip(key, skip) and not value.startswith("hive-sealed:"):
                configuration.add(key)
            else:
                credentials.add(key)
                if value:
                    own.add(key)
        if own or workspace == binding["workspace"] or path.exists():
            # Names per workspace, so a connected app can show every store PassBook keeps. Never values.
            stores.append({"id": workspace, "name": passbook.workspace_label(workspace, env),
                           "credentialNames": sorted(own), "connected": workspace == binding["workspace"]})
    return {"ok": True, "state": "paused" if binding.get("paused") else "ready",
            "credentialNames": sorted(credentials), "configurationNames": sorted(configuration - credentials),
            "workspaceNames": sorted(key for key, value in _raw(root, binding["workspace"]).items() if value),
            "workspaceStores": stores}


def _service_write(body: Mapping[str, Any], root: Path, binding: Mapping[str, Any], broker: Any) -> dict[str, Any]:
    if body.get("agentId"):
        raise ManagedError("Agent requests use connection operations.", "agent-write-forbidden")
    incoming = body.get("values")
    if not isinstance(incoming, dict):
        raise ManagedError("The requested keys are invalid.")
    keys = keys_of(list(incoming))
    if any(not isinstance(value, str) or not value or len(value) > 32_000 or any(c in value for c in "\0\r\n") for value in incoming.values()):
        raise ManagedError("A key value is invalid.")
    if any(key.startswith(MACHINES_OWN) for key in keys):
        raise ManagedError("That name is PassBook's own and cannot be saved through a connection.", "policy-denied")
    if _policy_denials(root, binding, {}, keys, broker):
        raise ManagedError("This connection is restricted by your key permissions.", "policy-denied")
    if _ready(binding, root, broker) != "ready":
        raise ManagedError("Unlock your keys before saving this connection.", "locked")
    dek, profile = broker._held_dek(binding["workspace"])
    sealed = {key: vault.seal_value(key, value, dek, profile_id=profile) for key, value in incoming.items()}
    path = workspace_path(root, binding["workspace"])
    passbook.set_values(sealed, environ=env_for(root, binding["workspace"]), path=path, overwrite=True)
    passbook_sync.touch_meta(path, keys)
    record(root, binding, "write", keys)
    return {"ok": True, "saved": keys}


def _service_remove(body: Mapping[str, Any], root: Path, binding: Mapping[str, Any], broker: Any) -> dict[str, Any]:
    if body.get("agentId"):
        raise ManagedError("Agent requests use connection operations.", "agent-write-forbidden")
    keys = keys_of(body.get("keys"))
    if _policy_denials(root, binding, {}, keys, broker):
        raise ManagedError("This connection is restricted by your key permissions.", "policy-denied")
    if _ready(binding, root, broker) != "ready":
        raise ManagedError("Unlock your keys before removing this connection.", "locked")
    result = passbook.remove_values(keys, workspace_id=binding["workspace"],
                                   environ=env_for(root, binding["workspace"]))
    record(root, binding, "remove", result["removed"])
    return {"ok": True, "removed": result["removed"], "absent": result["absent"]}


def handle(action: str, body: Mapping[str, Any], root: Path, tx: Transaction, binding: Mapping[str, Any], broker: Any) -> dict[str, Any]:
    if action == "supply-key":
        return _supply(body, root, tx, binding)
    if action == "service-write":
        return _service_write(body, root, binding, broker)
    if action == "service-remove":
        return _service_remove(body, root, binding, broker)
    ready = _ready(binding, root, broker)
    if action == "service-values":
        if body.get("agentId"):
            raise ManagedError("Agent requests use connection operations.", "agent-read-forbidden")
        keys = keys_of(body.get("keys"))
        if _policy_denials(root, binding, {}, keys, broker):
            raise ManagedError("This connection is restricted by your key permissions.", "policy-denied")
        record(root, binding, "read" if ready == "ready" else "denied", keys, granted=ready == "ready")
        return {"ok": True, "state": ready, "values": _values(root, binding["workspace"], keys, broker) if ready == "ready" else {}}
    row, candidate = _request(body, root, tx, binding, broker)
    safe = _public_request(row)
    if row["status"] == "consumed":
        if "result" in row:
            return {"ok": True, "state": "ready", "requestId": row["id"], "result": row["result"]}
        return {"ok": True, "state": "denied", "requestId": row["id"], "code": "outcome-unknown",
                "detail": "This operation may have completed. Check its result before trying again."}
    if row["status"] in {"denied", "cancelled", "expired"} or row["expiresMs"] <= now_ms():
        return {"ok": True, "state": "denied", "request": safe}
    if row["missingKeys"]:
        return {"ok": True, "state": "absent", "request": safe, "created": candidate.get("_created", False)}
    if ready != "ready":
        return {"ok": True, "state": "locked", "request": safe, "created": candidate.get("_created", False)}
    cover = _covering_grant(tx, row)
    if not cover:
        if row["status"] != "pending":
            row["status"] = "pending"
            row.pop("grantId", None)
            tx.put("request", row["id"], row)
        return {"ok": True, "state": "awaiting-approval", "request": _public_request(row),
                "created": candidate.get("_created", False)}
    if action == "request":
        return {"ok": True, "state": "ready", "request": safe}
    parameters = restore(row, candidate["parameters"])
    values = _values(root, binding["workspace"], row["keys"], broker)
    if set(values) != set(row["keys"]):
        return {"ok": True, "state": "locked", "request": safe}
    row["status"] = "consumed"
    tx.put("request", row["id"], row)
    if cover["scope"] == "once":
        cover["usedAt"] = stamp()
        tx.put("grant", cover["id"], cover)
    # Commit the reservation before contacting a provider. On a crash we report
    # an uncertain outcome instead of repeating a potentially destructive call.
    return {"_execute": {"requestId": row["id"], "parameters": parameters,
                         "values": values, "installationId": binding["installationId"],
                         "binding": {"app": binding["app"], "workspace": binding["workspace"], "installationId": binding["installationId"]},
                         "agentId": row["agentId"]}}


def execute(plan: Mapping[str, Any], root: Path) -> dict[str, Any]:
    from passbook_managed_http import proxy
    # The reservation is durable first; the receipt is durable before secrets
    # leave for the provider. If the ledger cannot be written, do not send.
    record(root, plan["binding"], "use", sorted(plan["values"]),
           request_id=plan["requestId"], agent_id=plan["agentId"])
    import passbook_base_rpc
    if plan["parameters"].get("connector") == passbook_base_rpc.CONNECTOR:
        if plan.get("table") != "authorize" or plan["binding"]["workspace"] != "main":
            raise ManagedError("This operation needs the owner's signed review.")
        result = passbook_base_rpc.sync(plan["parameters"], plan["values"], access.read_policy(root))
    else:
        result = proxy(plan["parameters"], plan["values"])
    table = plan.get("table", "request")
    authorization = table == "authorize"
    for retried in (False, True):
        try:
            with Store(root).transaction(timeout=5 if authorization else 20) as tx:
                row = tx.get(table, plan["requestId"])
                if row and row["installationId"] == plan["installationId"]:
                    row["result"] = result
                    tx.put(table, row["id"], row)
            break
        except sqlite3.OperationalError as exc:
            if not authorization or not is_busy(exc):
                raise
            if retried:
                raise ManagedError("The request ran, but PassBook could not save the result.", "result-unavailable") from None
    return {"ok": True, "state": "ready", "requestId": plan["requestId"], "result": result}
