# SPDX-License-Identifier: Apache-2.0
"""Installed CLI transport for application integrations. JSON on stdin only."""
from __future__ import annotations

import json
import sys
import time
from typing import Any

import passbook
import passbook_broker as broker
import passbook_managed_store as limits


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
    refusal = broker.upload_preflight(envelope, features)
    if refusal:
        return refusal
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
        # A signed envelope embeds JSON as a string, including escape characters.
        maximum = 2 * limits.SIGNED_BYTES + broker.MAX_REQUEST_BYTES
        raw = sys.stdin.buffer.read(maximum + 1)
        if len(raw) > maximum:
            raise limits.ManagedError(limits.too_large(maximum)["error"], "request-too-large")
        envelope = json.loads(raw)
        if not isinstance(envelope, dict):
            raise ValueError()
        if len(raw) > broker.MAX_REQUEST_BYTES and envelope.get("action") not in limits.UPLOAD_ACTIONS:
            raise limits.ManagedError(limits.too_large(broker.MAX_REQUEST_BYTES)["error"], "request-too-large")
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
    except limits.ManagedError as exc:
        answer = {"ok": False, "error": str(exc), "code": exc.code}
    except (OSError, ValueError, TypeError):
        answer = {"ok": False, "error": "The connection request is invalid.", "code": "invalid-request"}
    print(json.dumps(answer, ensure_ascii=False, separators=(",", ":")))
    return 0 if answer.get("ok") else 1


LATE_WORDS = ("Its owner did not answer while it waited, and an expired request leaves PassBook. Tell them, "
              "and run the same command again when they are there.")


def _request_cards() -> bool:
    """Whether the running service asks about `passbook use` on the request card (passbook_broker
    `review_operation`). One started before that update answers in the password window instead."""
    features = broker._ask({"op": "ping"}, root=passbook.root()) or {}
    return features.get("operation_requests") == 1


def authorize_use(operation: dict[str, Any], wait_seconds: float, *, transport=None,
                  own_name: bool = True) -> dict[str, Any]:
    """Ask for `operation` on the request card and run it once allowed.

    `transport` and `own_name` are for PassBook's own service answering a paired agent (passbook_agents): it
    talks to the integration handler in its own process, and names the agent itself instead of reading this
    process's agent variables, which describe the service, not the agent.
    """
    try:
        limits.check_operation(operation)
    except limits.ManagedError as exc:
        return {"ok": False, "error": str(exc), "code": exc.code}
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
    runtime = access.agent_runtime() if own_name else ""
    if runtime:
        operation = {**operation, "agentName": runtime}
    def tell(message: str) -> None:
        # Words for a person at a terminal. PassBook's own service (a transport) has none: its error output is a
        # pipe nobody reads once it has started, and writing there raised BrokenPipeError mid-request (2026-12-14).
        if transport is not None:
            return
        try:
            print(message, file=sys.stderr, flush=True)
        except OSError:
            pass

    def send(action: str, body: dict[str, Any]) -> dict[str, Any]:
        carry = transport or exchange
        answer = carry(envelope(action, body, key, ident))
        for pause in (0, .2, .5, 1, 2):
            if answer.get("code") != "storage-busy":
                break
            # Nothing was done: the record could not be opened. Keep the original identity and request.
            # Only the nonce changes.
            time.sleep(pause)
            answer = carry(envelope(action, body, key, ident))
        return answer

    # Asked on the request card, like every other use of a key: how long the yes stands, Touch ID, a
    # notification, and a standing yes that covers the next request (Liam, 2026-12-11). The window that took the
    # vault password is opened only for a service from before that.
    cards = True if transport is not None else _request_cards()
    begin: dict[str, Any] = {"app": "codex", "publicKey": public, "operation": operation}
    if cards:
        try:
            here = passbook.workspace() or ""
        except Exception:  # noqa: BLE001 - no workspace chosen is the common case
            here = ""
        if transport is not None:  # the service knows which workspace a paired agent's shared key is in
            here = str(operation.get("workspace") or here)
        # Where to look for the keys first. The service picks a workspace that holds them; this decides nothing.
        begin = {**begin, "operation": {**operation, "workspace": here} if here else operation, "surface": "requests"}
    deadline = time.monotonic() + min(540, max(1, wait_seconds))
    answer = send("authorize-begin", begin)
    if not answer.get("ok"):
        return answer
    request = answer["request"]
    request_id = request["id"]
    if len(request_id) != 32 or any(char not in "0123456789abcdef" for char in request_id):
        return {"ok": False, "error": "PassBook returned an invalid approval request."}
    body = {"requestId": request_id}
    if answer.get("review") == "signin":
        # The vault is locked: its owner signs in, in PassBook (Touch ID or the password), and then is asked.
        from passbook_signin_ask import ask as ask_signin
        tell("PassBook is locked. Asking its owner to sign in, in PassBook.")
        opened = ask_signin(workspace=str(answer.get("workspace") or ""),
                            reason=str(operation.get("reason") or operation.get("operation") or "use a key")[:200],
                            wait=max(1.0, deadline - time.monotonic()))
        if opened.get("ok"):
            answer = send("authorize-begin", begin)
            if not answer.get("ok"):
                return answer
        if answer.get("review") == "signin":
            send("authorize-cancel", body)
            return {"ok": False, "state": "locked",
                    "error": str(opened.get("error") or "PassBook is locked. Its owner signs in, then ask again.")}
    # The service keeps only a digest of a large attachment while the
    # owner decides. Send the original again only with the signed pickup.
    pickup = {**body, "attachment": operation["parameters"]["body"]} if answer.get("needsBody") else body
    if answer.get("review") == "requests":
        tell(f"PassBook: waiting for its owner to allow this request from {request.get('asker') or 'this app'}. "
             "They answer in PassBook, in HivemindOS or on their phone.")
    else:
        if not open_link(f"passbook://authorize?requestId={request_id}"):
            send("authorize-cancel", body)
            return {"ok": False, "error": "PassBook could not open its approval window."}
        tell(f"Approve the request from {request.get('asker') or 'this app'} in PassBook. "
             f"Request code: {request['code']}")
    started = time.monotonic()
    while time.monotonic() < deadline:
        answer = send("authorize-status", body)
        if answer.get("code") == "storage-busy":
            continue
        if not answer.get("ok"):
            return answer
        state = answer["request"]["status"]
        if state == "approved":
            return send("authorize-use", pickup)
        detail = str(answer["request"].get("detail") or "").rstrip(".")
        if state == "unanswered":
            # Nobody answered in time, or (said in `detail`) the answer could not be used.
            waited = not detail or detail.startswith("no answer in time")
            return {"ok": False, "state": state, "error": LATE_WORDS if waited else f"The operation did not run: {detail}."}
        if state != "pending":
            return {"ok": False, "state": state,
                    "error": f"The operation was not approved: {detail}." if detail else "The operation was not approved."}
        # A request a standing yes already covers is answered within moments: look often at first.
        time.sleep(min(0.1 if time.monotonic() - started < 2 else 1, max(0, deadline - time.monotonic())))
    stopped = send("authorize-cancel", body)
    if stopped.get("request", {}).get("status") == "approved":
        return send("authorize-use", pickup)
    if not stopped.get("ok"):
        return stopped
    if cards:
        return {"ok": False, "state": "unanswered", "error": LATE_WORDS}
    return {"ok": False, "state": "expired", "error": "The approval window timed out. Ask again to start a new request."}


def use(args: Any) -> int:
    try:
        raw = sys.stdin.buffer.read(limits.OPERATION_BYTES + 1)
        if len(raw) > limits.OPERATION_BYTES:
            print(json.dumps(limits.too_large()))
            return 1
        operation = json.loads(raw)
        if not isinstance(operation, dict):
            raise ValueError()
        answer = authorize_use(operation, args.wait_seconds)
    except (OSError, ValueError, KeyError, TypeError):
        answer = {"ok": False, "error": "PassBook could not complete this approval."}
    print(json.dumps(answer, ensure_ascii=False, separators=(",", ":")))
    return 0 if answer.get("ok") else 1
