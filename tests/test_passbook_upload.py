"""Exercise actual socket framing against a disposable service and stubbed provider."""
import io
import json
import socket
import threading
from types import SimpleNamespace

import pytest

from test_passbook_integrations import Installation, calls, operation, root  # noqa: F401
from test_passbook_managed_authorize import approve, owner
import passbook_broker as broker
import passbook_managed_cli as cli
import passbook_managed_store as store
import passbook_mcp as mcp
import passbook_signin_ask


@pytest.fixture
def service(root, monkeypatch):
    app = Installation(root)
    assert app.connect(workspace="main")["ok"]
    assert app.call("service-write", {"values": {"API_KEY": "synthetic-test-key"}})["ok"]

    def dial(path, timeout):
        assert path == root
        client, server = socket.socketpair()
        client.settimeout(timeout)
        threading.Thread(target=broker._serve_one, args=(server, root), daemon=True).start()
        return client

    monkeypatch.setattr(broker, "_dial", dial)
    monkeypatch.setattr(broker, "_caller", lambda connection: {})
    monkeypatch.setattr(broker, "_signed_agents_on", lambda: False)
    return app


def review(size=200_000):
    return operation(parameters={"method": "POST", "body": {
        "image": "data:image/png;base64," + "abcd" * (size // 4), "text": '字🙂"\\' * 100}})


@pytest.mark.parametrize("client", ["cli", "mcp"])
def test_upload_through_approval_once(root, service, calls, monkeypatch, capsys, client):
    op = review(1_100_000)
    if client == "cli":
        op["parameters"]["body"] = ""
        op["parameters"]["body"] = "x" * (store.OPERATION_BYTES - len(store.canonical(op).encode()))
    windows = []

    def open_window(url):
        request_id = url.split("=")[-1]
        windows.append(request_id)
        inspected = owner(service, "authorize-inspect", request_id)
        assert approve(service, request_id, operationDigest=inspected["operationDigest"])["ok"]
        return True

    monkeypatch.setattr(cli, "_request_cards", lambda: False)
    monkeypatch.setattr(passbook_signin_ask, "open_link", open_window)
    if client == "cli":
        monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(store.canonical(op).encode())))
        assert cli.use(SimpleNamespace(wait_seconds=5)) == 0
        result = json.loads(capsys.readouterr().out)
    else:
        result = mcp._local_use(op, {})
    assert result["result"]["status"] == 200
    assert len(calls) == len(windows) == 1
    assert calls[0][0]["body"] == op["parameters"]["body"]
    with store.Store(root).transaction() as tx:
        [row] = tx.all("authorize")
        assert row["status"] == "consumed" and "body" not in row["operation"]["parameters"]
        assert "data:image" not in store.canonical(row)


def test_invalid_signature_and_swapped_attachment_never_reach_provider(root, service, calls):
    agent = Installation(root)
    op = review()
    env = agent.envelope("authorize-begin", {"publicKey": agent.public, "app": "codex", "operation": op})
    env["op"] = "managed"
    changed = dict(env, bodyJson=env["bodyJson"].replace("abcd", "efgh"))
    assert cli.exchange(changed)["code"] == "invalid-proof"
    started = cli.exchange(env)
    assert started["needsBody"]
    rid = started["request"]["id"]
    inspected = owner(service, "authorize-inspect", rid)
    assert approve(service, rid, operationDigest=inspected["operationDigest"])["ok"]
    def pickup(data):
        return cli.exchange(dict(agent.envelope("authorize-use", {"requestId": rid, **data}), op="managed"))
    for data in ({}, {"attachment": "changed"}):
        assert pickup(data)["code"] == "attachment-mismatch"
    assert calls == []
    for _ in range(2):
        assert pickup({"attachment": op["parameters"]["body"]})["result"]["status"] == 200
    assert len(calls) == 1


def test_managed_host_approval_and_idempotency(root, service, calls):
    op = review()
    def send(action, body):
        return cli.exchange(dict(service.envelope(action, body), op="managed"))
    asked = send("request", op)
    assert asked["state"] == "awaiting-approval"
    assert service.approve(asked)["ok"]
    assert send("use", {**op, "parameters": {"body": "changed"}})["code"] == "idempotency-conflict"
    for _ in range(2):
        assert send("use", op)["result"]["status"] == 200
    assert len(calls) == 1 and calls[0][0]["body"] == op["parameters"]["body"]
    with store.Store(root).transaction() as tx:
        assert "data:image" not in store.canonical(tx.all("request"))


# pytest puts each case ID in PYTEST_CURRENT_TEST, which is size-limited on Windows.
@pytest.mark.parametrize("body", ["x" * 48_001, "字" * 14_000, '"' * 24_000],
                         ids=["ascii", "multibyte", "escaped-quotes"])
def test_old_broker_never_receives_large_envelope(monkeypatch, body):
    sent = []
    def old(payload, **options):
        sent.append(payload["op"])
        return {"ok": True, "managed_integrations": 1}
    monkeypatch.setattr(broker, "_ask", old)
    op = operation(parameters={"body": body})
    answer = cli.exchange({"op": "managed", "action": "use", "bodyJson": store.canonical(op)})
    assert answer["code"] == "broker-update-required"
    assert set(sent) == {"ping"}


def test_limits_before_approval(monkeypatch, capsys):
    monkeypatch.setattr(broker, "_ask", lambda *a, **kw: pytest.fail("unexpected broker request"))
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"x" * (store.OPERATION_BYTES + 1))))
    assert cli.use(SimpleNamespace(wait_seconds=5)) == 1
    assert json.loads(capsys.readouterr().out)["limitBytes"] == store.OPERATION_BYTES
    assert mcp._local_use(operation(parameters={"headers": {"X": "a" * 48_001}}), {})["code"] == "request-too-large"
    with pytest.raises(store.ManagedError, match="48,000"):
        store.verified_body({"action": "service-write", "bodyJson": " " * 48_001})


def test_incomplete_upload_never_dispatches(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(broker, "_handle", lambda *args: seen.append(True))
    client, server = socket.socketpair()
    worker = threading.Thread(target=broker._serve_one, args=(server, tmp_path), daemon=True)
    worker.start()
    with client:
        client.sendall(b'{"op":"managed-upload","action":"use","signature":"test","bodyBytes":60000}\n')
        assert client.recv(1) == b"+"
        assert broker._active_calls() >= 1
        client.sendall(b"{}")
        client.shutdown(socket.SHUT_WR)
        assert not json.loads(client.recv(1024))["ok"]
    worker.join(2)
    assert not worker.is_alive() and not seen and not broker._active_calls()


def test_regular_proxy_body_still_goes_through_workspace_policy(service, root, calls, monkeypatch):
    payload = {"op": "proxy", "body": review()["parameters"]["body"],
               "url": "https://service.example/account", "workspace": "main", "method": "POST"}
    assert broker._ask(payload, root=root)["code"] == "managed-connection-required"
    assert not calls
    # Exercise the same transport with an unmanaged workspace and stubbed handler.
    monkeypatch.setattr(broker, "_managed_refusal", lambda *args: None)
    monkeypatch.setattr(broker, "_proxy", lambda request, *args: {"ok": request == payload})
    assert broker._ask(payload, root=root)["ok"]


def test_capacity_is_measured_in_utf8_before_signing(monkeypatch):
    op = operation(parameters={"body": ""})
    spare = store.OPERATION_BYTES - len(store.canonical(op).encode())
    op["parameters"]["body"] = "a" * (spare - 4) + "🙂"
    store.check_operation(op)
    op["parameters"]["body"] += "x"
    with pytest.raises(store.ManagedError, match="16,777,216"):
        store.check_operation(op)


@pytest.mark.parametrize("action,size", [("service-write", 60_000), ("use", store.SIGNED_BYTES + 1)])
def test_invalid_upload_header_refused_before_admission(tmp_path, action, size):
    client, server = socket.socketpair()
    threading.Thread(target=broker._serve_one, args=(server, tmp_path), daemon=True).start()
    with client:
        client.sendall(broker._line({"op": "managed-upload", "action": action, "bodyBytes": size,
                                     "signature": "synthetic"}))
        assert not json.loads(client.recv(1024))["ok"]


def test_service_replacement_between_ping_and_upload(monkeypatch, root):
    leaked = []
    client, server = socket.socketpair()
    def old_service():
        with server:
            header = server.recv(65536)
            leaked.append(b"data:image" in header)
            server.sendall(b'{"ok":false,"error":"unknown operation"}\n')
            try:
                leaked.append(bool(server.recv(16)))
            except ConnectionResetError:
                leaked.append(False)
    worker = threading.Thread(target=old_service, daemon=True)
    worker.start()
    monkeypatch.setattr(broker, "_dial", lambda *args: client)
    request = dict(Installation(root).envelope("use", review()), op="managed")
    assert broker._ask(request, root=root)["code"] == "broker-update-required"
    worker.join(2)
    assert leaked == [False, False]


def test_two_reviews_keep_separate_bodies_and_do_not_block_status(service, root, calls, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import passbook_managed_http

    requests = [review(180_000), review(240_000)]
    for op in requests:
        asked = service.call("request", op)
        assert service.approve(asked)["ok"]

    both = threading.Barrier(3, timeout=5)
    release = threading.Event()
    stub = passbook_managed_http.proxy

    def waiting(params, values):
        both.wait()
        assert release.wait(5)
        return stub(params, values)

    monkeypatch.setattr(passbook_managed_http, "proxy", waiting)
    with ThreadPoolExecutor(max_workers=2) as workers:
        work = [workers.submit(cli.exchange, dict(service.envelope("use", op), op="managed")) for op in requests]
        try:
            both.wait()
            assert broker._ask({"op": "status"}, root=root)["activeCalls"] >= 2
            assert broker.running(root=root)
        finally:
            release.set()
        assert all(w.result()["result"]["status"] == 200 for w in work)
    assert sorted(call[0]["body"]["image"] for call in calls) == sorted(
        op["parameters"]["body"]["image"] for op in requests)


def test_integration_stdin_accepts_escaped_envelope_and_rejects_large_controls(service, monkeypatch, capsys):
    def through_stdin(envelope):
        payload = json.dumps(dict(envelope, op="managed")).encode()
        assert len(payload) > broker.MAX_REQUEST_BYTES
        monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(payload)))
        cli.integration(SimpleNamespace())
        return json.loads(capsys.readouterr().out)

    assert through_stdin(service.envelope("request", review()))["state"] == "awaiting-approval"
    rejected = through_stdin(service.envelope("state", {"padding": "x" * 80_000}))
    assert rejected["code"] == "request-too-large"


def test_small_operations_keep_working_before_service_switch(monkeypatch):
    seen = []
    def old(payload, **options):
        seen.append(payload["op"])
        return {"ok": True, "managed_integrations": 1}
    monkeypatch.setattr(broker, "_ask", old)
    answer = cli.exchange({"op": "managed", "action": "use", "bodyJson": store.canonical(operation())})
    assert answer["ok"] and seen.count("managed") == 1
