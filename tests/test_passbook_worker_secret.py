"""The only network endpoint used in these tests is a fake HTTPS opener."""
import hashlib
import io
import json
import urllib.request
import pytest

from test_passbook_integrations import Installation, root, operation
from test_passbook_managed_authorize import owner, approve
import passbook_managed_http as http
import passbook_managed_cli as cli
import passbook_signin_ask

WORKER = "hivemindos-platform-api"
TOKEN = "CLOUDFLARE_GATEWAY_TRAIN_TOKEN"
SECRET = "HIVEPUNKZ_INTERNAL_SERVICE_TOKEN"
URL = "https://api.cloudflare.com/client/v4/accounts/" + "a"*32 + "/workers/scripts/" + WORKER + "/secrets"
VALUES = {TOKEN: "dummy-provider-token", SECRET: 'dummy-secret-"test"'}
PARAMS = {"method": "PUT", "connector": "cloudflare-worker-secret"}


@pytest.fixture
def request_data(monkeypatch):
    monkeypatch.setattr(http, "WORKER_ENDPOINT_SHA256", hashlib.sha256(URL.encode()).hexdigest())
    return operation(keys=list(VALUES), account=WORKER, destination=URL,
                     operation="Install Worker secret", parameters=PARAMS.copy())


@pytest.mark.parametrize("status", [200, 201, 403])
def test_single_use_review_and_no_response_leak(root, monkeypatch, request_data, status):
    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": VALUES})["ok"]
    monkeypatch.setattr(cli, "exchange", host.transport)
    monkeypatch.setattr(cli, "_request_cards", lambda: True)
    seen = []

    def review(link):
        rid = link.removeprefix("passbook://authorize?requestId=")
        inspection = owner(host, "authorize-inspect", rid)
        op = inspection["operation"]
        assert op["destination"] == URL and op["keys"] == sorted(VALUES)
        assert SECRET in op["operation"] and WORKER in op["operation"]
        assert not seen
        assert approve(host, rid, operationDigest=inspection["operationDigest"])["ok"]
        return True

    def send(req, timeout):
        assert req.full_url == URL and req.method == "PUT"
        assert req.get_header("Authorization") == "Bearer " + VALUES[TOKEN]
        assert json.loads(req.data) == {"name": SECRET, "type": "secret_text", "text": VALUES[SECRET]}
        seen.append(1)
        answer = io.BytesIO(json.dumps({"success": True, "result": {"name": SECRET, "type":"secret_text"},
                                        "untrusted": VALUES}).encode())
        answer.code, answer.headers = status, {"x-reflected": VALUES[TOKEN]}
        return answer

    monkeypatch.setattr(passbook_signin_ask, "open_link", review)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *args: type("Mock", (), {"open": staticmethod(send)})())
    result = cli.authorize_use(request_data, 4)
    assert result["ok"] and result["result"] == {"ok": status in (200, 201), "status": status}
    assert seen == [1]


def test_closed_to_other_grants_and_changed_destinations(root, request_data):
    host, client = Installation(root), Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert not host.call("use", request_data)["ok"]
    for change in ({"destination": URL + "?other"}, {"destination": URL.replace("a"*32, "b"*32)},
                   {"destination": URL.replace(WORKER, "other")}, {"keys": [SECRET, "OTHER"]},
                   {"account": "other"}, {"operation": "Read balance"}):
        answer = client.call("authorize-begin", {"publicKey":client.public, "app":"codex",
                                                   "operation": {**request_data, **change}})
        assert not answer["ok"], change
    for extra in ({"method":"GET"}, {"headers":{"X-Other":"hello"}}, {"body":{}}, {"url": URL}):
        op = {**request_data, "parameters": {**PARAMS, **extra}}
        assert not client.call("authorize-begin", {"publicKey":client.public,"app":"codex","operation":op})["ok"]
    manual = {**request_data, "parameters":{"method":"PUT", "body":{"text":"{{"+SECRET+"}}"},
                                       "headers":{"Authorization":"Bearer {{"+TOKEN+"}}"}}}
    assert not client.call("authorize-begin", {"publicKey":client.public,"app":"codex","operation":manual})["ok"]


def test_deny_prevents_use(root, request_data):
    host, client = Installation(root), Installation(root)
    assert host.connect(workspace="main")["ok"]
    req = client.call("authorize-begin", {"publicKey":client.public,"app":"codex","surface":"requests",
                                           "operation":request_data})
    assert req["ok"] and "review" not in req
    rid = req["request"]["id"]
    assert owner(host, "authorize-decide", rid, decision="deny")["ok"]
    assert client.call("authorize-use", {"requestId":rid})["request"]["status"] == "denied"


def test_second_destination_binds_its_own_secret_only(root, monkeypatch, request_data):
    url = URL.replace(WORKER, "hivepunkz-agents")
    monkeypatch.setattr(http, "MARKET_ENDPOINT_SHA256", hashlib.sha256(url.encode()).hexdigest(), raising=False)
    market = {**request_data, "keys": [TOKEN, "COINGECKO_API_KEY"], "destination": url, "account": "hivepunkz-agents"}
    client = Installation(root)
    def begin(op):
        return client.call("authorize-begin", {"publicKey":client.public, "app":"codex", "operation": op})
    for op in ({**market, "keys": list(VALUES)}, {**request_data, "keys": market["keys"]}):
        assert not begin(op)["ok"]
    seen = []
    def send(req, timeout):
        seen.append((req.full_url, json.loads(req.data)))
        out = io.BytesIO(b'{"success":true,"result":{"name":"COINGECKO_API_KEY","type":"secret_text"}}')
        out.code, out.headers = 201, {}
        return out
    monkeypatch.setattr(urllib.request, "build_opener", lambda *args: type("Mock", (), {"open": staticmethod(send)})())
    assert not http.proxy({**PARAMS, "url":url}, VALUES)["ok"] and seen == []
    assert begin(market)["ok"]
    result = http.proxy({**PARAMS, "url":url}, {TOKEN:"dummy-auth", "COINGECKO_API_KEY":"dummy-market"})
    assert result == {"ok":True, "status":201}
    assert seen == [(url, {"name":"COINGECKO_API_KEY","type":"secret_text","text":"dummy-market"})]
