# SPDX-License-Identifier: Apache-2.0
"""Owner-reviewed Base RPC rotation. Only PassBook handles credential values."""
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
STORE_TOKEN = "CLOUDFLARE_INFRA_ADMIN_API_KEY"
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


def required_keys(ids):
    return sorted([*KEYS, STORE_TOKEN]) if "gateway" in ids else KEYS


def review(body, keys, owner_window):
    from passbook_managed_store import ManagedError
    try:
        ids = selection(body["parameters"])
    except ValueError:
        raise ManagedError("Invalid Base RPC Worker selection.") from None
    if (not owner_window or keys != required_keys(ids) or body.get("destination") != DESTINATION
            or body.get("account") != "HivemindOS" or body.get("operation") != "Sync Base RPC"):
        raise ManagedError("Base RPC needs the exact Cloudflare connection and owner review.")
    names = ", ".join(WORKERS[i] for i in ids)
    storage = (" Use the infrastructure key only to create the gateway's versioned Base RPC secret and stage its Secrets Store binding if needed."
               if "gateway" in ids else "")
    return ({**body["parameters"], "url": DESTINATION}, "Sync Base RPC for " + names,
            "Check " + names + "." + storage + " Stage and deploy only changed Base RPC bindings to 100% of traffic.")


class Refused(Exception):
    """Only fixed diagnostics may reach the caller."""


class Pending(Exception):
    pass


class ProviderError(Refused):
    """Expose only fixed operation names and bounded protocol numbers."""
    def __init__(self, path, method, status, reply):
        super().__init__("cloudflare")
        step = {"PATCH": "stage", "POST": "promote"}.get(method)
        if "/secrets_store/" in path:
            step = "store-create" if method == "POST" else "store-list"
        elif not step:
            step = ("accounts" if not path else "traffic" if path.endswith("/deployments")
                    else "latest" if path.endswith("/versions?per_page=1") else "version")
        self.detail = {"step": step}
        if type(status) is int and 100 <= status <= 599:
            self.detail["status"] = status
        errors = reply.get("errors") if isinstance(reply, dict) else None
        if isinstance(errors, list) and errors and isinstance(errors[0], dict):
            code = errors[0].get("code")
            if type(code) is int and 0 < code <= 9999999:
                self.detail["number"] = code


def _request(values, policy, deadline):
    import passbook_grant
    from passbook_managed_http import _NoRedirect, CLIENT
    opener = urllib.request.build_opener(_NoRedirect())

    def api(path, method="GET", body=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refused("timeout")
        # Check each actual route too. A path or method restriction still holds inside a connector.
        store_write = method == "POST" and "/secrets_store/" in path
        gateway_stage = method == "PATCH" and path.endswith(
            "/workers/workers/" + WORKERS["gateway"] + "/versions/latest?deploy=false")
        auth = STORE_TOKEN if store_write or gateway_stage else TOKEN
        sends_bundle = store_write or (method == "PATCH" and not gateway_stage)
        for key in [auth] + ([ACCOUNT] if path else []) + ([BUNDLE] if sends_bundle else []):
            if passbook_grant.destinations_for(key, policy) and not passbook_grant.host_allowed(
                    key, DESTINATION + path, policy, method=method)["allowed"]:
                raise Refused("restricted-destination")
        headers = {"Authorization": "Bearer " + values[auth], "User-Agent": CLIENT}
        if body is not None:
            headers["Content-Type"] = ("application/merge-patch+json" if method == "PATCH"
                                       else "application/json")
        request = urllib.request.Request(DESTINATION + path, method=method, headers=headers,
                                         data=None if body is None else json.dumps(body).encode())
        try:
            with opener.open(request, timeout=min(remaining, 10)) as response:
                status = getattr(response, "status", None)
                reply = json.load(response)
        except urllib.error.HTTPError as exc:
            with exc:
                try:
                    reply = json.loads(exc.read(65536))
                except ValueError:
                    reply = {}
            error = ProviderError(path, method, exc.code, reply)
            if method == "GET" and exc.code == 404 and error.detail.get("number") == 10071:
                raise Pending from None
            raise error from None
        if reply.get("success") is not True:
            raise ProviderError(path, method, status, reply)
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


def desired_bindings(ident, before, bundle, digest):
    if ident != "gateway":
        return {BUNDLE: {"type": "secret_text", "text": bundle},
                MARKER: {"type": "plain_text", "text": digest}}
    # At 128 text bindings even the marker cannot fit. The immutable secret's
    # name identifies the bundle. Old versions retain their original binding.
    stores = {b.get("store_id") for b in before["resources"]["bindings"]
              if b["type"] == "secrets_store_secret" and b.get("store_id")}
    if len(stores) != 1 or not re.fullmatch("[0-9a-f]{32}", next(iter(stores))):
        raise Refused("store-ambiguous")
    return {BUNDLE: {"type": "secrets_store_secret", "store_id": stores.pop(),
                     "secret_name": "PASSBOOK_BASE_RPC_" + digest}}


def matches(version, desired):
    actual = {b["name"]: b for b in version["resources"]["bindings"]}
    return all(all(actual.get(name, {}).get(k) == v for k, v in fields.items()
                   if not (k == "text" and fields["type"] == "secret_text"))
               for name, fields in desired.items())


def ensure_stored(api, account, binding, bundle):
    # Never rotate a shared secret in place or delete an old version. A
    # previous interrupted stage may already have created this exact entry.
    path = "/" + account + "/secrets_store/stores/" + binding["store_id"] + "/secrets"
    name = binding["secret_name"]
    metadata = {"name": name, "scopes": ["workers"], "comment": "PassBook managed Base RPC for chat gateway"}
    rows = [r for r in api(path + "?search=" + name) if r.get("name") == name]
    if not rows:
        rows = api(path, "POST", [{**metadata, "value": bundle}])
        if isinstance(rows, dict):
            rows = [rows]
    if len(rows) != 1 or any(rows[0].get(k) != v for k, v in metadata.items()):
        raise Refused("store-unverified")


def sync(parameters, values, policy):
    completed = {}
    ident = None
    try:
        ids = selection({k: v for k, v in parameters.items() if k != "url"})
        if parameters.get("url") != DESTINATION or sorted(values) != required_keys(ids):
            raise Refused("invalid-request")
        account, bundle = values[ACCOUNT], values[BUNDLE]
        if (not re.fullmatch("[a-f0-9]{32}", account)
                or any(not re.fullmatch("[!-~]+", values[k]) for k in (TOKEN, STORE_TOKEN) if k in values)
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
        changes = []
        for ident in ids:
            worker = Worker(api, account, WORKERS[ident])
            before = worker.version(worker.live())
            desired = desired_bindings(ident, before, bundle, digest)
            if matches(before, desired):
                completed[ident] = "current"
            elif worker.latest() != before["id"]:
                raise Refused("pending-upload")
            else:
                changes.append((ident, worker, before, desired))
        for ident, worker, before, desired in changes:
            if desired[BUNDLE]["type"] == "secrets_store_secret":
                ensure_stored(api, account, desired[BUNDLE], bundle)
            worker.rotate(before, {"env": desired}, lambda v: matches(v, desired))
            completed[ident] = "updated"
        return {"ok": True, "workers": completed}
    except ProviderError as exc:
        if ident in WORKERS:
            exc.detail["worker"] = ident
        return {"ok": False, "code": "cloudflare", "workers": completed, "failure": exc.detail}
    except Refused as exc:
        code = str(exc)
    except Exception:
        # No provider responses, URLs, headers, or exception messages leave the broker.
        code = "verification-failed"
    return {"ok": False, "code": code, "workers": completed}
