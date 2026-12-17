"""All HTTP traffic here goes to an in-memory Cloudflare stand-in."""
import io
import json
import urllib.request

import pytest

import passbook_base_rpc as rpc
import passbook_managed_cli as cli
import passbook_signin_ask
from test_passbook_integrations import Installation, root, operation
from test_passbook_managed_authorize import owner, approve

VALUES = {rpc.ACCOUNT: "a"*32, rpc.TOKEN: "dummy-token", rpc.BUNDLE: "https://provider.test/dummy"}
PARAMS = {"connector": rpc.CONNECTOR, "method": "PATCH", "workers": list(rpc.WORKERS)}
OP = operation(keys=rpc.KEYS, account="HivemindOS", operation="Sync Base RPC",
               destination=rpc.DESTINATION, parameters=PARAMS)
FIRST, NEXT = "1"*32, "2"*32
STORE = "3"*32


class Cloud:
    def __init__(self):
        self.writes = []
        self.versions = {name: {FIRST: {"id": FIRST, "number": 4, "resources": {"bindings": []},
                                        "annotations": {"workers/message": "train abc"}}}
                         for name in rpc.WORKERS.values()}
        self.live = dict.fromkeys(self.versions, FIRST)
        self.stored = {}
        self.gateway = rpc.WORKERS["gateway"]
        self.versions[self.gateway][FIRST]["resources"]["bindings"] = [
            {"type": "secret_text", "name": f"EXISTING_{i}"} for i in range(128)
        ] + [{"type": "secrets_store_secret", "name": "OTHER", "store_id": STORE}]
        self.split = None
        self.race = False
        self.account = VALUES[rpc.ACCOUNT]

    def open(self, req, timeout):
        assert 0 < timeout <= 10
        privileged = ((req.method == "POST" and "/secrets_store/" in req.full_url)
                      or (req.method == "PATCH" and self.gateway in req.full_url))
        assert req.get_header("Authorization") == ("Bearer dummy-store" if privileged else "Bearer dummy-token")
        assert req.full_url.startswith(rpc.DESTINATION)
        path = req.full_url[len(rpc.DESTINATION):]
        if not path:
            result = [{"id": self.account, "name": "HivemindOS"}]
        elif "/secrets_store/" in path:
            base = f"/{self.account}/secrets_store/stores/{STORE}/secrets"
            if req.method == "GET":
                assert path.startswith(base + "?search=PASSBOOK_BASE_RPC_")
                result = list(self.stored.values())
            else:
                assert path == base and req.method == "POST"
                entry, = json.loads(req.data)
                assert entry.pop("value") == VALUES[rpc.BUNDLE]
                assert entry["scopes"] == ["workers"] and entry["name"] not in self.stored
                self.stored[entry["name"]] = entry
                result = [entry]
        else:
            _, account, workers, kind, name, suffix = path.split("/", 5)
            assert (account, workers) == (VALUES[rpc.ACCOUNT], "workers")
            versions = self.versions[name]
            assert kind == ("workers" if req.method == "PATCH" else "scripts")
            if req.method == "GET":
                if suffix == "deployments":
                    result = {"deployments": [{"versions": [{"version_id": self.live[name],
                                                               "percentage": 90 if name == self.split else 100}]}]}
                elif suffix == "versions?per_page=1":
                    result = {"items": [{"id": next(reversed(versions))}]}
                else:
                    assert suffix.startswith("versions/")
                    result = versions[suffix.split("/")[1]]
            else:
                self.writes.append((name, req.method))
                data = json.loads(req.data)
                if req.method == "PATCH":
                    assert suffix == "versions/latest?deploy=false"
                    assert req.get_header("Content-type") == "application/merge-patch+json"
                    assert set(data) == {"annotations", "env"}
                    if name == self.gateway:
                        assert set(data["env"]) == {rpc.BUNDLE}
                        binding = data["env"][rpc.BUNDLE]
                        assert binding["type"] == "secrets_store_secret" and binding["store_id"] == STORE
                        assert binding["secret_name"] in self.stored
                        assert VALUES[rpc.BUNDLE] not in json.dumps(data)
                    else:
                        assert set(data["env"]) == {rpc.BUNDLE, rpc.MARKER}
                        assert data["env"][rpc.BUNDLE] == {"type": "secret_text", "text": VALUES[rpc.BUNDLE]}
                    assert data["annotations"] == versions[FIRST]["annotations"]
                    bindings = versions[FIRST]["resources"]["bindings"] + [dict(name=k, **v) for k, v in data["env"].items()]
                    versions[NEXT] = dict(id=NEXT, number=5, annotations=data["annotations"],
                                          resources={"bindings": bindings})
                    if self.race:
                        self.live[name] = "3"*32
                    result = {"id": NEXT}
                else:
                    assert req.method == "POST" and suffix == "deployments"
                    assert data["versions"] == [{"version_id": NEXT, "percentage": 100}]
                    self.live[name] = NEXT
                    result = {}
        return io.BytesIO(json.dumps({"success": True, "result": result, "reflected": VALUES}).encode())


@pytest.fixture
def cloud(monkeypatch):
    service = Cloud()
    monkeypatch.setattr(urllib.request, "build_opener", lambda *_: service)
    return service


def run(values=VALUES, **params):
    if "gateway" in params.get("workers", PARAMS["workers"]):
        values = {**values, rpc.STORE_TOKEN: "dummy-store"}
    return rpc.sync({**PARAMS, "url": rpc.DESTINATION, **params}, values, {})


def test_each_worker_updates_once_and_the_next_release_is_read_only(cloud):
    assert run() == {"ok": True, "workers": dict.fromkeys(rpc.WORKERS, "updated")}
    assert run() == {"ok": True, "workers": dict.fromkeys(rpc.WORKERS, "current")}
    assert cloud.writes == [(w, verb) for w in rpc.WORKERS.values() for verb in ("PATCH", "POST")]
    assert len(cloud.stored) == 1
    bindings = cloud.versions[cloud.gateway][NEXT]["resources"]["bindings"]
    assert sum(b["type"] in {"secret_text", "plain_text"} for b in bindings) == 128


def test_gateway_requires_one_existing_store_before_any_write(cloud):
    bindings = cloud.versions[cloud.gateway][FIRST]["resources"]["bindings"]
    bindings.append({"type":"secrets_store_secret", "name":"OTHER2", "store_id":"4"*32})
    assert run()["code"] == "store-ambiguous"
    bindings.clear()
    assert run()["code"] == "store-ambiguous"
    assert not cloud.writes and not cloud.stored


def test_gateway_store_creation_requires_bundle_policy(cloud, monkeypatch):
    import passbook_grant
    monkeypatch.setattr(passbook_grant, "destinations_for", lambda *_: ["api.cloudflare.com"])
    monkeypatch.setattr(passbook_grant, "host_allowed", lambda key, url, policy, method:
                        {"allowed": not (key == rpc.BUNDLE and method == "POST")})
    assert run(workers=["gateway"])["code"] == "restricted-destination"
    assert not cloud.writes and not cloud.stored


def test_preflight_checks_every_target_before_writes(cloud):
    last = rpc.WORKERS["nft-3d"]
    assert not run({**VALUES, rpc.BUNDLE: "http://bad"})["ok"]
    assert not run(workers=["other"])["ok"]
    cloud.account = "b"*32
    assert run()["code"] == "account-mismatch"
    cloud.account = VALUES[rpc.ACCOUNT]
    cloud.split = last
    assert run()["code"] == "split-traffic"
    cloud.split = None
    cloud.versions[last][NEXT] = {}
    assert run()["code"] == "pending-upload"
    assert not cloud.writes


def test_concurrent_traffic_change_never_promotes_the_staged_version(cloud):
    cloud.race = True
    assert run(workers=["world"])["code"] == "changed-after-stage"
    assert cloud.writes == [(rpc.WORKERS["world"], "PATCH")]


def test_only_signed_window_with_exact_targets_can_authorize(root, cloud, monkeypatch):
    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": VALUES})["ok"]
    assert not host.call("use", OP)["ok"]
    client = Installation(root)
    for change in ({"keys": [rpc.BUNDLE]}, {"destination": "https://other.test"},
                   {"parameters": {**PARAMS, "body": {}}}, {"parameters": {**PARAMS, "workers": ["bad"]}}):
        assert not client.call("authorize-begin", {"publicKey": client.public, "app": "codex",
                                                    "operation": {**OP, **change}})["ok"]
    monkeypatch.setattr(cli, "exchange", host.transport)
    monkeypatch.setattr(cli, "_request_cards", lambda: True)

    def review(link):
        rid = link.removeprefix("passbook://authorize?requestId=")
        info = owner(host, "authorize-inspect", rid)
        assert info["backgroundAvailable"] is False
        assert rpc.WORKERS["world"] in info["operation"]["operation"]
        assert rpc.WORKERS["agents"] not in info["operation"]["operation"]
        assert not cloud.writes
        assert approve(host, rid, operationDigest=info["operationDigest"])["ok"]
        return True

    monkeypatch.setattr(passbook_signin_ask, "open_link", review)
    answer = cli.authorize_use({**OP, "parameters": {**PARAMS, "workers": ["world"]}}, 4)
    assert answer["ok"] and answer["result"] == {"ok": True, "workers": {"world": "updated"}}
    assert all(v not in json.dumps(answer) for v in VALUES.values())
    assert cloud.writes == [(rpc.WORKERS["world"], "PATCH"), (rpc.WORKERS["world"], "POST")]


def test_denial_does_not_contact_cloudflare(root, cloud):
    host, client = Installation(root), Installation(root)
    assert host.connect(workspace="main")["ok"]
    req = client.call("authorize-begin", {"publicKey": client.public, "app": "codex",
                                           "surface": "requests", "operation": {**OP, "keys": rpc.required_keys(list(rpc.WORKERS))}})
    assert req["ok"] and "review" not in req
    rid = req["request"]["id"]
    assert owner(host, "authorize-decide", rid, decision="deny")["ok"]
    assert client.call("authorize-use", {"requestId": rid})["request"]["status"] == "denied"
    assert not cloud.writes


def test_provider_failure_cannot_reflect_secrets(cloud, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError(str(VALUES))
    monkeypatch.setattr(cloud, "open", fail)
    assert run() == {"ok": False, "code": "verification-failed", "workers": {}}


def test_policy_covers_the_real_http_methods(cloud, monkeypatch):
    import passbook_grant
    monkeypatch.setattr(passbook_grant, "destinations_for", lambda *_: ["api.cloudflare.com"])
    monkeypatch.setattr(passbook_grant, "host_allowed",
                        lambda key, url, policy, method: {"allowed": method == "GET"})
    assert run()["code"] == "restricted-destination"
    assert not cloud.writes


@pytest.mark.parametrize("verb,step", [("GET", "traffic"), ("PATCH", "stage"), ("POST", "promote")])
def test_provider_diagnostic_only_reports_fixed_fields(cloud, monkeypatch, verb, step):
    original = cloud.open

    def refuse(req, timeout):
        if req.method == verb and "/workers/" in req.full_url:
            body = json.dumps({"errors": [{"code": 10021, "message": str(VALUES)}]}).encode()
            raise urllib.error.HTTPError(req.full_url, 400, str(VALUES), {}, io.BytesIO(body))
        return original(req, timeout)

    monkeypatch.setattr(cloud, "open", refuse)
    assert run() == {"ok": False, "code": "cloudflare", "workers": {},
                     "failure": {"worker": "agents", "step": step, "status": 400, "number": 10021}}


def test_account_failure_does_not_echo_untrusted_fields(cloud, monkeypatch):
    body = {"success": False, "errors": [{"code": str(VALUES), "message": str(VALUES)}]}
    monkeypatch.setattr(cloud, "open", lambda *a, **kw: io.BytesIO(json.dumps(body).encode()))
    assert run() == {"ok": False, "code": "cloudflare", "workers": {}, "failure": {"step": "accounts"}}


def test_only_gateway_review_requests_store_write_access():
    from passbook_managed_store import ManagedError
    with pytest.raises(ManagedError):
        rpc.review(OP, rpc.KEYS, True)
    keys = rpc.required_keys(list(rpc.WORKERS))
    assert "Secrets Store" in rpc.review(OP, keys, True)[2]
    with pytest.raises(ManagedError):
        rpc.review({**OP, "parameters": {**PARAMS, "workers": ["agents"]}}, keys, True)
