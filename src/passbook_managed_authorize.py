# SPDX-License-Identifier: Apache-2.0
"""Desktop-owned app authorization. Links identify requests; they grant nothing.

The requesting installation proves possession before enrollment and on every
poll. An owner password, submitted in the PassBook window, authorizes the exact
saved installation and the workspace/background choice on that window. App
names are protocol labels, not operating-system code-signing attestations.

`app: "codex"` is the protocol label of `passbook use`, whichever agent runs it,
and the policy still judges the operation as that path. Who asked is kept apart,
as `asker`: the agent the broker proved by the signature of the program the
caller runs under, else what the caller said, marked unverified (2026-12-11: a
Claude Code request was shown to its owner, and recorded, as Codex).

A `passbook use` request that says `surface: "requests"` is not answered in the
password window at all. It is put to its owner as every other use of a key is
(passbook_broker `review_operation`): the request card, with how long the yes
stands, Touch ID, a notification, and a standing yes that covers the next one.
The one-time approval window also accepts Touch ID for an open workspace.
"""
from __future__ import annotations

from hashlib import sha256
from typing import Any, Mapping

import passbook_managed_store as managed_store

from passbook_managed_store import (ManagedError, _verify_proof, canonical, identifier,
                                   installation_id, now_ms, verified_body)

LIFETIME_MS = 10 * 60 * 1000
MAX_REQUESTS = 32
MAX_ATTEMPTS = 5
# A `passbook use` request that has been answered or used is kept this long, for the command that asked to
# collect its result, and then no longer counts toward MAX_REQUESTS: an agent allowed a key for a week makes
# many requests in ten minutes, and each one stayed on the count until it expired.
SETTLED_MS = 2 * 60 * 1000
SETTLED = frozenset({"consumed", "denied", "cancelled", "unanswered"})
# Every record there is, answered ones included: what a program that asks in a loop can make this store hold.
MAX_KEPT = 256


UNNAMED = "A program on this computer"


def _asker(claimed: Any, vouched: Any) -> str:
    """Who asked, as stored: an agent the broker proved by signature, else the caller's word marked unverified.

    `vouched` is set only by the broker's own socket handler, from the caller's process lineage; whatever a
    request carries under that name is dropped there first (passbook_broker `_handle`).
    """
    import passbook_access as access
    if isinstance(vouched, str) and access.agent_name(vouched):
        return access.agent_name(vouched)
    said = access.agent_name(claimed if isinstance(claimed, str) else "")
    if not said:
        return ""
    # "Claude Code" and "claude-code" are one agent; store the id the rest of PassBook uses.
    ids = {label.casefold(): ident for ident, label in access.AGENT_LABELS.items()}
    return access.unvouched(ids.get(said.casefold(), said))


def _asker_label(row) -> str:
    import passbook_access as access
    # A request saved before `asker` existed named nobody; it was only ever labelled with its path.
    asker = row.get("asker") or ""
    return access.agent_label(asker) if asker else UNNAMED


def _summary(row):
    from passbook_integrations import stamp
    import passbook_access as access
    status = "expired" if row["expiresMs"] <= now_ms() else row["status"]
    summary = {"id": row["id"], "status": status, "name": "Codex" if row["app"] == "codex" else "HivemindOS",
               "code": row["id"][:8].upper(), "expiresAt": stamp(row["expiresMs"])}
    if row["app"] == "codex":
        # `name` stays the path's label: PassBook windows built before this read it to pick their wording.
        asker = row.get("asker") or ""
        summary.update(asker=_asker_label(row),
                       askerVerified=bool(asker) and not access.agent_name(asker).endswith(access.UNVOUCHED))
        if row.get("detail"):
            summary["detail"] = row["detail"]
    return summary


def _binding(row, workspace):
    # This identity has no managed host binding. It can only resume the exact
    # operation the owner reviewed, never ask for values or approve grants.
    return {"installationId": row["installationId"], "app": "codex",
            "name": "Codex", "workspace": workspace}


def _operation_digest(operation):
    return sha256(canonical(operation).encode()).hexdigest()


def _open_key(root, workspace, broker):
    from passbook_integrations import vault, workspace_path
    dek, profile = broker._held_dek(workspace)
    if profile and profile == vault.active_profile_id(root=workspace_path(root, workspace).parent):
        return dek
    return None


def _approve_operation(row, body, workspace, root, tx, broker):
    from passbook_integrations import _password_key, record
    from passbook_managed_use import _policy_denials, _raw

    operation = row["operation"]
    if "connector" in operation["parameters"] and workspace != "main":
        raise ManagedError("Use the main workspace for this Worker secret.")
    if body.get("operationDigest") != _operation_digest(operation):
        raise ManagedError("Review the updated Codex request before approving it.", "invalid-challenge")
    binding = _binding(row, workspace)
    keys = operation["keys"]
    if _policy_denials(root, binding, operation, keys, broker):
        raise ManagedError("This operation is restricted by your key permissions.", "policy-denied")
    if any(not _raw(root, workspace).get(key) for key in keys):
        raise ManagedError("Choose a workspace that contains the requested keys.", "missing-key")
    if body.get("touchId"):
        # The signed window proved presence. Only the selected, still-open
        # workspace can seal this answer; never silently reopen another one.
        dek = _open_key(root, workspace, broker)
        if dek is None:
            raise ManagedError("Unlock this workspace with your PassBook password.", "locked")
    else:
        dek, _ = _password_key(root, workspace, body.get("password"))
        if broker._held_dek(workspace)[0] != dek:
            opened = broker._signin({"workspace": workspace, "password": body["password"], "app": "codex"}, root, None)
            if not opened.get("ok"):
                raise ManagedError("This workspace could not be opened.", "locked")
    row.update(workspace=workspace, status="approved")
    row["approval"] = managed_store.authority_seal("app-operation", row, dek)
    record(root, binding, "approve", keys, request_id=row["id"], agent_id=row.get("asker") or "", granted=True)
    tx.put("authorize", row["id"], row)
    return {"ok": True, "request": _summary(row)}


def settle_operation(tx, request_id, *, outcome, workspace, dek, detail="", root=None):
    """Write the owner's answer, given on the request card, into a waiting `passbook use` request.

    `outcome` is "approve", "deny" or "unanswered". An approval is sealed with the key the service holds for
    the workspace, exactly as one typed into the password window is, so a row edited on disk is still not an
    approval. False when the request is no longer waiting (cancelled, expired, answered elsewhere).
    """
    from passbook_integrations import record

    row = tx.get("authorize", request_id)
    if not row or row.get("app") != "codex" or not row.get("operation") or _summary(row)["status"] != "pending":
        return False
    if outcome == "approve":
        if "connector" in row["operation"].get("parameters", {}):
            return False
        if dek is None:
            return False
        row.update(workspace=workspace, status="approved")
        row["approval"] = managed_store.authority_seal("app-operation", row, dek)
        record(root, _binding(row, workspace), "approve", row["operation"]["keys"], request_id=row["id"],
               agent_id=row.get("asker") or "", granted=True)
    else:
        row.update(status="denied" if outcome == "deny" else "unanswered", settledMs=now_ms())
        if detail:
            row["detail"] = str(detail)[:300]
    tx.put("authorize", row["id"], row)
    return True


def _use_operation(row, root, tx, broker, body):
    from passbook_managed_use import _policy_denials, _values, restore

    status = _summary(row)["status"]
    if status not in {"approved", "consumed"}:
        return {"ok": True, "request": _summary(row)}
    workspace = row.get("workspace")
    dek = broker._held_dek(workspace)[0]
    if dek is None or not managed_store.approved("app-operation", row, dek):
        raise ManagedError("PassBook could not verify the approval for this operation.", "invalid-proof")
    if status == "consumed":
        if "result" not in row:
            raise ManagedError("This operation may have completed. Check before trying again.", "outcome-unknown")
        return {"ok": True, "request": _summary(row), "result": row["result"]}
    operation = row["operation"]
    parameters = restore(operation, {"body": body["attachment"]} if "attachment" in body else {})
    binding = _binding(row, workspace)
    keys = operation["keys"]
    # A risky request let through to its host once on the request card has no saved host to be checked
    # against: the yes is held by the service for this request (passbook_broker `once_send`), and spent here.
    answered = bool(getattr(broker, "once_send", None)) and broker.once_send(row["id"])
    if _policy_denials(root, binding, operation, keys, broker, host_answered=answered):
        raise ManagedError("This operation is restricted by your key permissions.", "policy-denied")
    values = _values(root, workspace, keys, broker)
    if set(values) != set(keys):
        raise ManagedError("The approved keys are unavailable in this workspace.", "locked")
    if answered:
        broker.once_send(row["id"], spend=True)
    row["status"] = "consumed"
    row["settledMs"] = now_ms()
    row["approval"] = managed_store.authority_seal("app-operation", row, dek)
    tx.put("authorize", row["id"], row)
    return {"_execute": {"requestId": row["id"], "parameters": parameters,
                         "values": values, "installationId": row["installationId"],
                         "binding": binding, "agentId": row.get("asker") or "", "table": "authorize"}}


def _request(body, tx):
    request_id = body.get("requestId")
    if not isinstance(request_id, str) or len(request_id) != 32:
        raise ManagedError("This app authorization is no longer available.", "request-not-found")
    row = tx.get("authorize", request_id)
    if not row:
        raise ManagedError("This app authorization is no longer available.", "request-not-found")
    return row


def handle(action: str, envelope: Mapping[str, Any], root, tx, broker):
    from passbook_integrations import (_connect, _workspace_rows, text, workspace_path)
    if action == "authorize-begin":
        body = verified_body(envelope)
        existing_app = body.get("app") == "hivemindos" and set(body) == {"publicKey", "app"}
        # `surface: "requests"`: the caller will not open the password window, so the owner is asked on the
        # request card instead. One that does not say it (a command line from before 2026-12-11) opens the window.
        codex = (body.get("app") == "codex" and set(body) - {"surface"} == {"publicKey", "app", "operation"}
                 and body.get("surface") in (None, "requests"))
        if not (existing_app or codex):
            raise ManagedError("This app authorization is not supported.")
        public = text(body.get("publicKey"), limit=64, required=True)
        ident = installation_id(public)
        _verify_proof(envelope, tx, {"installationId": ident, "publicKey": public})
        operation = None
        if codex:
            from passbook_managed_use import _normalize, compact
            args = body["operation"]
            if not isinstance(args, dict):
                raise ManagedError("Choose an operation for Codex to use.")
            operation = _normalize({**args, "agentId": "codex", "agentName": "Codex", "project": ""},
                                   _binding({"installationId": ident}, ""), owner_window=True)
            # The workspace is chosen in PassBook after the operation is shown.
            operation.pop("workspace")
            operation = compact(operation)
            asker = _asker(args.get("agentName") or args.get("agentId"), envelope.get("vouchedAgent"))

        def reviewed(answer, row):
            if "attachmentDigest" in (operation or {}):
                answer["needsBody"] = True
            # A production secret write needs the owner's exact, signed
            # one-time review even when both keys have standing grants.
            if not codex or body.get("surface") != "requests" or "connector" in operation["parameters"]:
                return answer
            # Which workspace the caller is in is a hint for which store to look in first, never an authority:
            # the service picks one that holds the keys (passbook_broker `_operation_workspace`).
            hint = args.get("workspace") if isinstance(args.get("workspace"), str) else ""
            return {**answer, "_review": {"requestId": row["id"], "installationId": row["installationId"],
                                          "operation": row["operation"], "asker": row.get("asker") or "",
                                          "workspace": hint[:64]}}

        def gone(row):
            if row["expiresMs"] <= now_ms():
                return True
            return (row.get("operation") is not None and row["status"] in SETTLED
                    and now_ms() - int(row.get("settledMs") or row["createdMs"]) > SETTLED_MS)

        rows = tx.all("authorize")
        for row in rows:
            if gone(row):
                tx.delete("authorize", row["id"])
        rows = [row for row in rows if not gone(row)]
        existing = [row for row in rows if row["installationId"] == ident]
        pending = next((row for row in existing if row["status"] == "pending"), None)
        if pending:
            if pending.get("operation") != operation:
                raise ManagedError("Finish or decline the open request before changing it.", "authorization-busy")
            return reviewed({"ok": True, "request": _summary(pending)}, pending)
        # Only what is still waiting or about to run counts: an answered request is kept for its result alone.
        kept = len(rows)
        rows = [row for row in rows if row.get("operation") is None or row["status"] not in SETTLED]
        if (len(rows) >= MAX_REQUESTS or kept >= MAX_KEPT
                or any(now_ms() - row["createdMs"] < 10_000 for row in existing)):
            raise ManagedError("Wait a moment before starting another app authorization.", "authorization-busy")
        row = {"id": identifier(), "status": "pending", "installationId": ident,
               "publicKey": public, "app": body["app"], "createdMs": now_ms(),
               "expiresMs": now_ms() + LIFETIME_MS, "attempts": 0}
        if operation is not None:
            row["operation"] = operation
            row["asker"] = asker
        tx.put("authorize", row["id"], row)
        return reviewed({"ok": True, "request": _summary(row)}, row)

    signed = action in {"authorize-status", "authorize-cancel", "authorize-use"}
    body = verified_body(envelope) if signed else envelope.get("body")
    if not isinstance(body, dict):
        raise ManagedError("This app authorization is invalid.")
    allowed = {"requestId"} if action != "authorize-decide" else {
        "requestId", "decision", "workspace", "createWorkspace", "background", "consent", "password", "sameAs",
        "operationDigest", "touchId"}
    if action == "authorize-use":
        allowed.add("attachment")
    if set(body) - allowed:
        raise ManagedError("This app authorization contains unsupported information.")
    row = _request(body, tx)
    if signed:
        _verify_proof(envelope, tx, row)
    summary = _summary(row)
    if action == "authorize-status":
        return {"ok": True, "request": summary}
    if action == "authorize-use":
        if row["app"] != "codex" or not row.get("operation"):
            raise ManagedError("This authorization is only for connecting an app.")
        if "attachment" in body and "attachmentDigest" not in row["operation"]:
            raise ManagedError("This request did not include an attachment.", "attachment-mismatch")
        return _use_operation(row, root, tx, broker, body)
    if action == "authorize-cancel":
        if summary["status"] == "pending":
            row.update(status="cancelled", settledMs=now_ms())
            tx.put("authorize", row["id"], row)
        return {"ok": True, "request": _summary(row)}
    if summary["status"] == "expired":
        raise ManagedError("This app authorization expired. Start again in HivemindOS.", "request-expired")
    if summary["status"] != "pending":
        raise ManagedError("This app authorization has already been answered.", "already-resolved")
    if action == "authorize-inspect":
        import passbook_keystore
        if row["app"] == "codex":
            operation = row["operation"]
            workspaces = [item for item in _workspace_rows(root) if item["hasProfile"]]
            for item in workspaces:
                item["unlocked"] = _open_key(root, item["id"], broker) is not None
            # Older approval windows forward this field to a required native bool.
            # A one-time operation never grants background access.
            return {"ok": True, "request": summary, "workspaces": workspaces,
                    "backgroundAvailable": False,
                    "workspace": next((item["id"] for item in workspaces if item["id"] == "main"), None),
                    "operation": {key: operation[key] for key in ("keys", "operation", "destination", "reason")},
                    "operationDigest": _operation_digest(operation)}
        # The app may connect several workspaces (managed_store.find_binding), so the window lists the ones it
        # already has and offers the rest; it no longer pins the choice to the one connected first.
        connected = [binding["workspace"] for binding in managed_store.bindings_of(tx, row["installationId"])]
        return {"ok": True, "request": summary, "workspaces": _workspace_rows(root),
                "workspace": None, "connected": connected,
                "backgroundAvailable": passbook_keystore.available()}
    if action != "authorize-decide":
        raise ManagedError("This app authorization is not supported.")
    if "touchId" in body:
        if (body["touchId"] is not True or row["app"] != "codex" or body.get("decision") != "allow"
                or body.get("background") is not False or body.get("createWorkspace") is not False
                or body.get("password") or body.get("sameAs")):
            raise ManagedError("Touch ID is available only for a one-time request.")
        # Only this fixed proof is accepted. No ticket or identity from the body.
        if not broker._owner_proof({"window": True}, root, envelope.get("_caller"))[0]:
            raise ManagedError("Confirm this request in PassBook.", "window-required")
    if body.get("decision") == "deny":
        # Refusal reduces authority and does not require a password. There is
        # still no enrollment, credential access, or result pickup via the link.
        row.update(status="denied", settledMs=now_ms())
        tx.put("authorize", row["id"], row)
        return {"ok": True, "request": _summary(row)}
    if body.get("decision") != "allow" or body.get("consent") is not True or not isinstance(body.get("background"), bool):
        raise ManagedError("Review and authorize this connection to continue.", "consent-required")
    if row["attempts"] >= MAX_ATTEMPTS or row.get("retryAt", 0) > now_ms():
        raise ManagedError("Wait, then start a new app authorization in HivemindOS.", "authorization-busy")
    workspace = text(body.get("workspace"), limit=64, required=True)
    # An owner-created name is an identifier, never an arbitrary path. _connect
    # also rejects silently moving an existing live binding to another store.
    workspace_path(root, workspace)
    row["attempts"] += 1
    row["retryAt"] = now_ms() + 1000
    tx.put("authorize", row["id"], row)
    try:
        if row["app"] == "codex":
            if workspace not in {item["id"] for item in _workspace_rows(root) if item["hasProfile"]}:
                raise ManagedError("Choose an existing workspace to approve this request.")
            return _approve_operation(row, body, workspace, root, tx, broker)
        result = _connect({"publicKey": row["publicKey"], "app": row["app"], "name": "HivemindOS",
                           "workspace": workspace, "createWorkspace": body.get("createWorkspace") is True,
                           "background": body["background"], "consent": True, "password": body.get("password"),
                           "sameAs": body.get("sameAs") or ""},
                          row["installationId"], root, tx, broker)
    except ManagedError as exc:
        # Return inside the transaction so bounded failed attempts are retained.
        return {"ok": False, "error": str(exc), "code": exc.code}
    row["status"] = "approved"
    tx.put("authorize", row["id"], row)
    return {"ok": True, "request": _summary(row), "binding": result["binding"], "state": result["state"]}
