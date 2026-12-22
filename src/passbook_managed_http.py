# SPDX-License-Identifier: Apache-2.0
"""Bound HTTPS operations. Never follow redirects carrying authentication."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

import passbook_aws
import passbook_grant

LAB_DESTINATION = "https://github.com/HivemindOS-Agents/bee-self-test"
LAB_SIGNING = "bee-self-test-commit"
LAB_KEY = "AUDIT_SIGNING_KEY"
LAB_ID = "a74a5deda85b995e"


def lab_payload(params: Mapping[str, Any], keys) -> bytes | None:
    """Only the public host commit protocol. No outbound call, arbitrary data or other key."""
    body = params.get("body")
    if (set(keys) != {LAB_KEY} or not isinstance(body, str) or len(body) > 16000
            or params != {"method": "POST", "url": LAB_DESTINATION, "headers": {},
                          "signing": LAB_SIGNING, "body": body}):
        return None
    head, kind, *rows = body.split("\n") + [] if "\n" in body else ["", ""]
    if head != "hiveos-host-sig-v1" or kind != LAB_SIGNING or not rows or rows != sorted(set(rows)):
        return None
    seen = set()
    for row in rows:
        path, _, blob = row.partition(" ")
        if (not re.fullmatch(r"(?:(?:scripts|\.github)/[\w./-]+|lift/[\w.-]+/(?:tasks\.json|held-out\.json|held-out/[\w./-]+))", path, re.ASCII)
                or set(path.split("/")) & {"", ".", ".."} or path in seen
                or not re.fullmatch(r"[0-9a-f]{40}|-", blob)):
            return None
        seen.add(path)
    return body.encode("ascii")


def _lab_sign(parameters, values):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    message = lab_payload(parameters, values)
    if message is None:
        return {"ok": False, "error": "Invalid Evidence Lab commit."}
    try:
        key = serialization.load_der_private_key(base64.b64decode(values[LAB_KEY].strip(), validate=True), None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if hashlib.sha256(base64.b64encode(public)).hexdigest()[:16] != LAB_ID:
            raise ValueError()
        signature = base64.b64encode(key.sign(message)).decode("ascii")
    except Exception:
        return {"ok": False, "error": "The key does not match the published Evidence Lab signer."}
    return {"ok": True, "trailer": f"Lab-Host-Sig: {LAB_ID} {signature}"}


ADVENT_DESTINATION = "https://hivemindos-hiveverse.hivemindos.workers.dev/advent/ops"
ADVENT_KEY = "HIVEMINDOS_TIP_BOT_TOKEN"
# What an approved request calls itself when it names no client of its own.
CLIENT = "PassBook"
# Cloudflare's own refusals at its edge (1006 to 1020: a banned address, a blocked client, a firewall rule): the
# request never reached the service, so its answer says nothing about the key or the operation.
EDGE_REFUSAL = re.compile(r"^\s*error code: (10(?:0[6-9]|1\d|20))\s*$")


# Owner-reviewed deployment to two named endpoints only. Pin the full URL (including
# account and Worker) without putting the account identifier in the source.
WORKER_ENDPOINT_SHA256 = "12803363f20d10e369b10e6a2009dcdfc8f382c19cf511aa8d25e25f18cd2ce0"
MARKET_ENDPOINT_SHA256 = "a5019d9925c88718073813eae02b89f1047831148c3265b5032f8ac6c97b1757"
WORKER_AUTH = "CLOUDFLARE_GATEWAY_TRAIN_TOKEN"
WORKER_PUT = {"method": "PUT", "connector": "cloudflare-worker-secret"}


def worker_target(url: str) -> tuple[str, str] | None:
    match = re.fullmatch(r"https://api[.]cloudflare[.]com/client/v4/accounts/[a-f0-9]{32}/workers/scripts/([a-z-]+)/secrets", url)
    if not match:
        return None
    target = {
        WORKER_ENDPOINT_SHA256: ("hivemindos-platform-api", "HIVEPUNKZ_INTERNAL_SERVICE_TOKEN"),
        MARKET_ENDPOINT_SHA256: ("hivepunkz-agents", "COINGECKO_API_KEY"),
    }.get(hashlib.sha256(url.encode()).hexdigest())
    return target if target and match[1] == target[0] else None


def _filled(content: Any, values: Mapping[str, str]) -> Any:
    """A request body with each `{{KEY}}` filled in, inside the strings it was written in: a JSON body stays valid
    JSON whatever the value holds, because the value is escaped when the body is written out, not spliced into it."""
    if isinstance(content, str):
        return passbook_grant._fill(content, values)[0]
    if isinstance(content, list):
        return [_filled(item, values) for item in content]
    if isinstance(content, dict):
        return {key: _filled(item, values) for key, item in content.items()}
    return content


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def proxy(parameters: Mapping[str, Any], values: Mapping[str, str]) -> dict[str, Any]:
    if parameters.get("signing") == LAB_SIGNING:
        return _lab_sign(parameters, values)
    url = str(parameters["url"])
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.fragment:
        return {"ok": False, "error": "This connection requires a secure destination."}
    headers = {}
    aws = parameters.get("signing") is None and "connector" not in parameters and passbook_aws.asked(
        parameters.get("headers", {}))
    for key, template in parameters.get("headers", {}).items():
        if aws and key.lower() == "authorization":
            continue  # signed below, over the finished request
        headers[key] = passbook_grant._fill(template, values)[0]
    payload = parameters.get("body")
    if payload is not None and "connector" not in parameters and parameters.get("signing") is None:
        # A key may go in the body too (creating a secret at a service, say): asked about on the request card like
        # any other use, and scrubbed from the reply like any other (2026-12-14).
        payload = _filled(payload, values)
    response_secrets = dict(values)
    worker_put = "connector" in parameters
    if worker_put:
        # No template substitution. Build every field here after owner approval.
        target = worker_target(url)
        if not target:
            return {"ok": False, "error": "Unknown Worker destination."}
        secret_name = target[1]
        if (parameters != {**WORKER_PUT, "url": url}
                or set(values) != {secret_name, WORKER_AUTH}
                or not all(isinstance(v, str) and v.strip() for v in values.values())
                or any(ord(c) < 32 or ord(c) > 126 for c in values[WORKER_AUTH])):
            return {"ok": False, "error": "Invalid Worker secret operation."}
        headers = {"Authorization": "Bearer " + values[WORKER_AUTH]}
        payload = {"name": secret_name, "type": "secret_text", "text": values[secret_name]}
    elif parameters.get("signing") == "hiveverse-advent":
        if (url != ADVENT_DESTINATION or parameters.get("method") != "POST" or headers
                or set(values) != {ADVENT_KEY} or not isinstance(payload, dict)):
            return {"ok": False, "error": "This Advent request does not match the approved operation."}
        at = int(time.time())
        message = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        signature = hmac.new(values[ADVENT_KEY].encode(), f"advent-ops:{at}:{message}".encode(),
                             hashlib.sha256).hexdigest()
        payload = {"at": at, "payload": message, "sig": signature}
        response_secrets["ADVENT_SIGNATURE"] = signature
    # Every request says who it is. Cloudflare refuses urllib's default client identity ("Python-urllib/3.x") at
    # its edge with 403 "error code: 1010", before the service is reached: an approved request to any workers.dev
    # service was turned away that way (2026-12-11, a studio quote the owner had just approved). A request that
    # names its own client keeps it.
    if not any(key.lower() == "user-agent" for key in headers):
        headers["User-Agent"] = CLIENT
    data = None if payload is None else (payload if isinstance(payload, str) else json.dumps(payload)).encode("utf-8")
    if aws:
        data = passbook_aws.ready(parameters.get("method", "GET"), headers, data)
    if data and not any(key.lower() == "content-type" for key in headers):
        headers["Content-Type"] = "application/json"
    if aws:
        try:
            url, headers, response_secrets["AWS_SIGNATURE"] = passbook_aws.sign(
                parameters.get("method", "GET"), url, headers, data, values, template=parameters["headers"])
        except (KeyError, ValueError) as error:
            return {"ok": False, "error": str(error) if isinstance(error, ValueError) else passbook_aws.HOW}
    request = urllib.request.Request(url, method=parameters.get("method", "GET"), headers=headers, data=data)
    try:
        # LibreSSL ignores these standard host trust settings when loading its
        # defaults. Pass them explicitly, keeping certificate/hostname checks
        # enabled and the system trust store unchanged when neither is set.
        context = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or None,
                                             capath=os.environ.get("SSL_CERT_DIR") or None)
        # Ignore ambient proxy variables: an agent-supplied environment must not
        # redirect an authenticated operation to an unintended intermediary.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                             urllib.request.HTTPSHandler(context=context))
        try:
            answer = opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            answer = error
        with answer:
            status = answer.code
            raw = answer.read(passbook_grant.MAX_OUTPUT + 1)
            response_headers = dict(answer.headers)
        if 300 <= status < 400:
            return {"ok": False, "status": status,
                    "error": "This service requested a different destination. Review the connection before continuing."}
        if worker_put:
            # A secret installation returns a status only, including on failure.
            try:
                ack = json.loads(raw) if status in (200, 201) else {}
            except (ValueError, RecursionError):
                ack = {}
            result = ack.get("result") if isinstance(ack, dict) else None
            return {"ok": isinstance(result, dict) and ack.get("success") is True
                    and result.get("name") == secret_name and result.get("type") == "secret_text",
                    "status": status}
        def scrub(content: Any) -> str:
            cleaned = passbook_grant.redact(str(content), response_secrets)
            # The process-output scrubber skips short values to keep ordinary
            # command output legible. Managed credential responses cannot make
            # that tradeoff: a valid short credential still must not be echoed.
            for name, value in sorted(values.items(), key=lambda item: len(item[1]), reverse=True):
                if value and len(value) < passbook_grant.MIN_REDACTABLE:
                    cleaned = cleaned.replace(value, passbook_grant.REDACTION.format(name=name))
            return cleaned
        text = raw.decode("utf-8", errors="replace")
        refused = EDGE_REFUSAL.match(text) if status == 403 else None
        if refused:
            # Said plainly, so nobody reads it as the service's own no, or as a bad key.
            return {"ok": False, "status": status, "used": sorted(values),
                    "error": f"Cloudflare refused this request before it reached the service (error {refused.group(1)}). "
                             "The key was not rejected. Check the request's client name and address, then try again."}
        return {"ok": True, "status": status, "body": scrub(text)[:passbook_grant.MAX_OUTPUT],
                "headers": {key: scrub(value) for key, value in response_headers.items()
                            if key.lower() not in {"set-cookie", "authorization", "proxy-authorization"}
                            and scrub(key) == key},
                "truncated": len(raw) > passbook_grant.MAX_OUTPUT, "used": sorted(values)}
    except (OSError, ValueError, urllib.error.URLError):
        return {"ok": False, "error": "The service could not be reached. Check its status before retrying this operation."}
