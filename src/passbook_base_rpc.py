# SPDX-License-Identifier: Apache-2.0
"""Owner-reviewed Base RPC rotation. Only PassBook handles the three secret values."""
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

CONNECTOR = "cloudflare-base-rpc"
DESTINATION = "https://api.cloudflare.com/client/v4/accounts"
BUNDLE = "BASE_KEYED_RPC_URLS"
ACCOUNT = "CLOUDFLARE_ACCOUNT_ID"
TOKEN = "CLOUDFLARE_API_TOKEN"
KEYS = sorted([BUNDLE, ACCOUNT, TOKEN])
MARKER = BUNDLE + "_SHA256"
WORKERS = {
    "agents": "hivepunkz-agents",
    "gateway": "hivemindos-paid-agent-gateway",
    "world": "hivemindos-hiveverse",
    "nft-3d": "hivemindos-nft-3d",
}


def selection(params):
    ids = params.get("workers")
    if (not isinstance(ids, list) or not ids or any(not isinstance(i, str) for i in ids)
            or ids != [i for i in WORKERS if i in ids]
            or params != {"connector": CONNECTOR, "method": "PATCH", "workers": ids}):
        raise ValueError("Invalid Worker selection")
    return ids


def review(body, keys, owner_window):
    from passbook_managed_store import ManagedError
    try:
        ids = selection(body["parameters"])
    except ValueError:
        raise ManagedError("Invalid Base RPC Worker selection.") from None
    if (not owner_window or keys != KEYS or body.get("destination") != DESTINATION
            or body.get("account") != "HivemindOS" or body.get("operation") != "Sync Base RPC"):
        raise ManagedError("Base RPC needs the exact Cloudflare connection and owner review.")
    names = ", ".join(WORKERS[i] for i in ids)
    return ({**body["parameters"], "url": DESTINATION}, "Sync Base RPC for " + names,
            "Check " + names + ". Stage and deploy only changed Base RPC bindings to 100% of traffic.")


class Refused(Exception):
    """Only fixed diagnostics may reach the caller."""


class Pending(Exception):
    pass


def _request(values, policy, deadline):
    import passbook_grant
    from passbook_managed_http import _NoRedirect, CLIENT
    opener = urllib.request.build_opener(_NoRedirect())

    def api(path, method="GET", body=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refused("timeout")
        # Check each actual route too. A path or method restriction still holds inside a connector.
        for key in [TOKEN] + ([ACCOUNT] if path else []) + ([BUNDLE] if method == "PATCH" else []):
            if passbook_grant.destinations_for(key, policy) and not passbook_grant.host_allowed(
                    key, DESTINATION + path, policy, method=method)["allowed"]:
                raise Refused("restricted-destination")
        headers = {"Authorization": "Bearer " + values[TOKEN], "User-Agent": CLIENT}
        if body is not None:
            headers["Content-Type"] = ("application/merge-patch+json" if method == "PATCH"
                                       else "application/json")
        request = urllib.request.Request(DESTINATION + path, method=method, headers=headers,
                                         data=None if body is None else json.dumps(body).encode())
        try:
            with opener.open(request, timeout=min(remaining, 10)) as response:
                reply = json.load(response)
        except urllib.error.HTTPError as exc:
            if method == "GET" and exc.code == 404:
                with exc:
                    if any(e.get("code") == 10071 for e in json.load(exc).get("errors", [])):
                        raise Pending from None
            raise Refused("cloudflare") from None
        if reply.get("success") is not True:
            raise Refused("cloudflare")
        return reply["result"]
    return api


def _version_id(row):
    ident = row["id"]
    if not isinstance(ident, str) or not re.fullmatch(r"(?i)[0-9a-f]{8}(?:[0-9a-f]{24}|(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})", ident):
        raise Refused("invalid-version")
    return ident


class Worker:
    def __init__(self, api, account, worker):
        self.api = api
        self.path = "/" + account + "/workers/scripts/" + worker
        self.stage = "/" + account + "/workers/workers/" + worker + "/versions/latest?deploy=false"

    def live(self):
        versions = self.api(self.path + "/deployments")["deployments"][0]["versions"]
        if len(versions) != 1 or versions[0]["percentage"] != 100:
            raise Refused("split-traffic")
        return _version_id({"id": versions[0]["version_id"]})

    def latest(self):
        return _version_id(self.api(self.path + "/versions?per_page=1")["items"][0])

    def version(self, ident):
        row = self.api(self.path + "/versions/" + ident)
        if _version_id(row) != ident:
            raise Refused("version-mismatch")
        return row

    def staged(self, previous, made):
        # Only reads can be retried. A concurrent upload must never be promoted.
        for attempt in range(7):
            if attempt:
                time.sleep(attempt * 0.5)
            latest = self.latest()
            if latest == previous:
                continue
            if latest != made:
                break
            try:
                return self.version(made)
            except Pending:
                continue
        raise Refused("unverified-stage")

    def rotate(self, before, patch, current):
        previous = before["id"]
        if self.live() != previous or self.latest() != previous:
            raise Refused("changed-before-stage")
        message = before.get("annotations", {}).get("workers/message")
        if message:
            patch = {**patch, "annotations": {"workers/message": message}}
        made = _version_id(self.api(self.stage, "PATCH", patch))
        after = self.staged(previous, made)
        if (after["number"] != before["number"] + 1 or not current(after)
                or (message and after.get("annotations", {}).get("workers/message") != message)
                or self.latest() != made or self.live() != previous):
            raise Refused("changed-after-stage")
        self.api(self.path + "/deployments", "POST", {
            "strategy": "percentage", "versions": [{"version_id": made, "percentage": 100}],
            "annotations": {"workers/message": "Sync Base RPC providers"}})
        if self.live() != made:
            raise Refused("switch-unverified")


def sync(parameters, values, policy):
    completed = {}
    try:
        if parameters.get("url") != DESTINATION or sorted(values) != KEYS:
            raise Refused("invalid-request")
        ids = selection({k: v for k, v in parameters.items() if k != "url"})
        account, bundle = values[ACCOUNT], values[BUNDLE]
        if (not re.fullmatch("[a-f0-9]{32}", account) or not re.fullmatch("[!-~]+", values[TOKEN])
                or not bundle.strip()):
            raise Refused("invalid-credentials")
        for item in re.split(r"[,\s]+", bundle.strip()):
            parsed = urllib.parse.urlsplit(item)
            if parsed.scheme != "https" or not parsed.hostname or parsed.port == 0:
                raise Refused("invalid-bundle")
        api = _request(values, policy, time.monotonic() + 50)
        accounts = api("")
        chosen = next((a for a in accounts if re.search("hivemindos|rizzma|liam", a["name"], re.I)), accounts[0])
        if chosen["id"] != account:
            raise Refused("account-mismatch")
        digest = hashlib.sha256(bundle.encode()).hexdigest()
        patch = {"env": {BUNDLE: {"type": "secret_text", "text": bundle},
                         MARKER: {"type": "plain_text", "text": digest}}}

        def current(version):
            bindings = version["resources"]["bindings"]
            return (any(b["name"] == BUNDLE and b["type"] == "secret_text" for b in bindings)
                    and any(b["name"] == MARKER and b["type"] == "plain_text"
                            and b.get("text") == digest for b in bindings))

        changes = []
        for ident in ids:
            worker = Worker(api, account, WORKERS[ident])
            before = worker.version(worker.live())
            if current(before):
                completed[ident] = "current"
            elif worker.latest() != before["id"]:
                raise Refused("pending-upload")
            else:
                changes.append((ident, worker, before))
        for ident, worker, before in changes:
            worker.rotate(before, patch, current)
            completed[ident] = "updated"
        return {"ok": True, "workers": completed}
    except Refused as exc:
        code = str(exc)
    except Exception:
        # No provider responses, URLs, headers, or exception messages leave the broker.
        code = "verification-failed"
    return {"ok": False, "code": code, "workers": completed}
