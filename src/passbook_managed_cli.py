# SPDX-License-Identifier: Apache-2.0
"""Installed CLI transport for application integrations. JSON on stdin only."""
from __future__ import annotations

import json
import sys
import time
from typing import Any

import passbook
import passbook_broker as broker


def exchange(envelope: dict[str, Any], *, install_service: bool = True) -> dict[str, Any]:
    root = passbook.root()
    if not broker.running(root=root):
        started = broker.start(root=root)
        if not started.get("ok"):
            return {"ok": False, "error": "Your key connection could not start. Please try again.", "code": "broker-unavailable"}
    features = broker._ask({"op": "ping"}, root=root) or {}
    if features.get("managed_integrations") != 1:
        return {"ok": False, "error": "Finish updating PassBook to connect this app. Running work has been left intact.",
                "code": "broker-update-required"}
    # A broker started before an update keeps running the old code. One from
    # before web links answers `managed_integrations` and then refuses the link
    # as "not connected", which the app can only show as "could not be linked".
    if str(envelope.get("action") or "").startswith("web-link-") and features.get("web_links") != 1:
        return {"ok": False, "error": "PassBook's background service predates this update. Run `passbook broker restart`, "
                                      "sign in again, and try linking again.",
                "code": "broker-update-required"}
    # Recovery performs password derivation and HTTPS may take up to 30 seconds.
    # The two-second availability probe is not a deadline for completed work.
    # Resuming an approval can spend up to 20 seconds reserving the operation,
    # 30 seconds on HTTPS and 10 seconds saving the result.
    timeout = 65 if envelope.get("action") == "authorize-use" else 35
    answer = broker._ask(envelope, root=root, timeout=timeout) or {
        "ok": False, "error": "Your key connection stopped responding. Please try again.", "code": "broker-unavailable"}
    if envelope.get("action") in {"connect", "authorize-decide"} and answer.get("ok") and (answer.get("binding") or {}).get("background"):
        from passbook_managed_service import install_managed_service
        answer["backgroundService"] = install_managed_service(root=root, install=install_service)
    elif envelope.get("action") == "state" and answer.get("ok") and (answer.get("binding") or {}).get("background"):
        from passbook_managed_service import managed_service_state
        answer["backgroundService"] = managed_service_state(root=root)
    return answer


def integration(_args: Any) -> int:
    try:
        raw = sys.stdin.buffer.read(broker.MAX_REQUEST_BYTES + 1)
        if len(raw) > broker.MAX_REQUEST_BYTES:
            raise ValueError()
        envelope = json.loads(raw)
        if not isinstance(envelope, dict):
            raise ValueError()
        identity_env = getattr(_args, "identity_env", "")
        if identity_env:
            from passbook_connect import envelope as sign_envelope, identity
            key, public, ident = identity(identity_env)
            action, body = envelope.get("action"), envelope.get("body", {})
            if not isinstance(action, str) or not isinstance(body, dict):
                raise ValueError()
            if action == "peer-refresh-proof":
                from passbook_integrations import text
                from passbook_managed_use import keys_of
                if set(body) != {"leaseId", "pairingToken", "keys"}:
                    raise ValueError()
                text(body["leaseId"], limit=64, required=True)
                text(body["pairingToken"], limit=4096, required=True)
                if body["keys"] != []:
                    keys_of(body["keys"])
            if action == "authorize-begin":
                envelope = sign_envelope(action, {**body, "publicKey": public}, key, ident)
            elif action in {"connect", "recovery-pair"}:
                envelope = {"op": "managed", "action": action, "installationId": ident,
                            "body": {**body, "publicKey": public}}
            elif action == "begin":
                envelope = {"op": "managed", "action": action, "body": {}}
            else:
                envelope = sign_envelope(action, body, key, ident)
        elif envelope.get("op") != "managed":
            raise ValueError()
        answer = ({"ok": True, "proof": envelope} if identity_env and envelope.get("action") == "peer-refresh-proof"
                  else exchange(envelope))
        if identity_env and envelope.get("action") == "state" and answer.get("code") == "not-connected":
            answer = exchange({"op": "managed", "action": "state"})
    except (OSError, ValueError, TypeError):
        answer = {"ok": False, "error": "The connection request is invalid.", "code": "invalid-request"}
    print(json.dumps(answer, ensure_ascii=False, separators=(",", ":")))
    return 0 if answer.get("ok") else 1


def authorize_use(operation: dict[str, Any], wait_seconds: float) -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from passbook_connect import envelope
    from passbook_managed_store import b64, installation_id
    from passbook_signin_ask import open_link

    key = Ed25519PrivateKey.generate()
    public = b64(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    ident = installation_id(public)
    # Who is asking, in its own word; the broker proves it by signature where it can and shows it unverified
    # where not. The variable an agent's runtime sets for every command it runs is taken over an `agentName`
    # that may have been copied from an example (2026-12-11: a Claude Code request was shown as Codex).
    import passbook_access as access
    runtime = access.agent_runtime()
    if runtime:
        operation = {**operation, "agentName": runtime}
    def send(action: str, body: dict[str, Any]) -> dict[str, Any]:
        answer = exchange(envelope(action, body, key, ident))
        if answer.get("code") == "storage-busy":
            # Keep the original identity and request. Only the nonce changes.
            answer = exchange(envelope(action, body, key, ident))
        return answer

    answer = send("authorize-begin", {"app": "codex", "publicKey": public, "operation": operation})
    if not answer.get("ok"):
        return answer
    request = answer["request"]
    request_id = request["id"]
    if len(request_id) != 32 or any(char not in "0123456789abcdef" for char in request_id):
        return {"ok": False, "error": "PassBook returned an invalid approval request."}
    body = {"requestId": request_id}
    if not open_link(f"passbook://authorize?requestId={request_id}"):
        send("authorize-cancel", body)
        return {"ok": False, "error": "PassBook could not open its approval window."}
    print(f"Approve the request from {request.get('asker') or 'this app'} in PassBook. Request code: {request['code']}",
          file=sys.stderr, flush=True)
    deadline = time.monotonic() + min(540, max(1, wait_seconds))
    while time.monotonic() < deadline:
        answer = send("authorize-status", body)
        if answer.get("code") == "storage-busy":
            continue
        if not answer.get("ok"):
            return answer
        state = answer["request"]["status"]
        if state == "approved":
            return send("authorize-use", body)
        if state != "pending":
            return {"ok": False, "state": state, "error": "The operation was not approved."}
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    stopped = send("authorize-cancel", body)
    if stopped.get("request", {}).get("status") == "approved":
        return send("authorize-use", body)
    if not stopped.get("ok"):
        return stopped
    return {"ok": False, "state": "expired", "error": "The approval window timed out. Ask again to start a new request."}


def use(args: Any) -> int:
    try:
        raw = sys.stdin.buffer.read(48_001)
        operation = json.loads(raw) if len(raw) <= 48_000 else None
        if not isinstance(operation, dict):
            raise ValueError()
        answer = authorize_use(operation, args.wait_seconds)
    except (OSError, ValueError, KeyError, TypeError):
        answer = {"ok": False, "error": "PassBook could not complete this approval."}
    print(json.dumps(answer, ensure_ascii=False, separators=(",", ":")))
    return 0 if answer.get("ok") else 1
