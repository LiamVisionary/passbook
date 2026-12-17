"""Authorization links carry identifiers, never enrollment or pickup authority."""
import json
import importlib.util
from pathlib import Path
import sqlite3
import pytest

from test_passbook_integrations import Installation, PASSWORD, calls, root  # noqa: F401
import passbook_managed_authorize as authorize
import passbook_managed_store as storage


def test_first_codex_request_retries_a_busy_database_without_a_second_prompt(root, monkeypatch, calls):
    import passbook_managed_cli as cli
    import passbook_signin_ask
    from test_passbook_integrations import operation

    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"API_KEY": "synthetic-test-key"}})["ok"]
    transaction = storage.Store.transaction
    attempts, windows = [], []

    def exchange(envelope):
        if envelope["action"] == "authorize-begin":
            attempts.append(envelope)
        return host.transport(envelope)

    def busy_once(store, **options):
        if len(attempts) == 1 and not windows:
            raise sqlite3.OperationalError("database is locked")
        return transaction(store, **options)

    def open_window(url):
        windows.append(url)
        request_id = url.removeprefix("passbook://authorize?requestId=")
        review = owner(host, "authorize-inspect", request_id)
        assert approve(host, request_id, operationDigest=review["operationDigest"])["ok"]
        return True

    monkeypatch.setattr(storage.Store, "transaction", busy_once)
    monkeypatch.setattr(cli, "exchange", exchange)
    monkeypatch.setattr(passbook_signin_ask, "open_link", open_window)

    assert cli.authorize_use(operation(), 5)["result"]["status"] == 200
    first, second = attempts
    assert first["installationId"] == second["installationId"]
    assert first["bodyJson"] == second["bodyJson"] and first["nonce"] != second["nonce"]
    assert len(windows) == len(calls) == 1
    with storage.Store(root).transaction() as tx:
        [request] = tx.all("authorize")
        assert request["status"] == "consumed"


@pytest.mark.parametrize("blocked_action", ["authorize-status", "authorize-use", "save-result"])
def test_approved_codex_request_completes_once_after_database_contention(root, monkeypatch, calls, blocked_action):
    import passbook_managed_cli as cli
    import passbook_signin_ask
    from test_passbook_integrations import operation

    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"API_KEY": "synthetic-test-key"}})["ok"]
    transaction = storage.Store.transaction
    attempts, windows = [], []
    blocked = False

    def exchange(envelope):
        attempts.append(envelope)
        return host.transport(envelope)

    def busy_once(store, **options):
        nonlocal blocked
        if windows and not blocked:
            action = "save-result" if calls else attempts[-1]["action"]
            if action == blocked_action:
                blocked = True
                raise sqlite3.OperationalError("database is locked")
        return transaction(store, **options)

    def open_window(url):
        request_id = url.removeprefix("passbook://authorize?requestId=")
        review = owner(host, "authorize-inspect", request_id)
        assert approve(host, request_id, operationDigest=review["operationDigest"])["ok"]
        assert calls == []
        windows.append(request_id)
        return True

    monkeypatch.setattr(storage.Store, "transaction", busy_once)
    monkeypatch.setattr(cli, "exchange", exchange)
    monkeypatch.setattr(passbook_signin_ask, "open_link", open_window)

    result = cli.authorize_use(operation(), 5)
    assert blocked and result["result"]["status"] == 200
    assert len(windows) == len(calls) == 1
    assert len({attempt["installationId"] for attempt in attempts}) == 1
    assert len({attempt["nonce"] for attempt in attempts}) == len(attempts)
    assert {json.loads(attempt["bodyJson"])["requestId"] for attempt in attempts[1:]} == {windows[0]}
    with storage.Store(root).transaction() as tx:
        [request] = tx.all("authorize")
        assert request["status"] == "consumed" and request["result"] == result["result"]


def test_codex_opens_owner_review_and_resumes_door_10_once(root, monkeypatch, calls):
    import passbook_managed_cli as cli
    import passbook_signin_ask
    from passbook_managed_http import ADVENT_DESTINATION, ADVENT_KEY
    from test_passbook_integrations import operation

    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {ADVENT_KEY: "synthetic-advent-token"}})["ok"]
    seen = []
    request = operation(
        keys=[ADVENT_KEY], operation="Set Door 10: Camera & Buzz", destination=ADVENT_DESTINATION,
        parameters={"method": "POST", "signing": "hiveverse-advent",
                    "body": {"do": "set", "day": 10, "door": {"title": "Camera & Buzz",
                             "line": "Take a selfie, tag friends, and share on Buzz."}}},
    )
    monkeypatch.setattr(cli, "exchange", host.transport)

    def review(link):
        request_id = link.removeprefix("passbook://authorize?requestId=")
        seen.append(request_id)
        inspect = owner(host, "authorize-inspect", request_id)
        assert inspect["ok"] and inspect["request"]["name"] == "Codex"
        assert inspect["backgroundAvailable"] is False
        assert inspect["operation"]["keys"] == [ADVENT_KEY]
        assert inspect["operation"]["operation"] == "POST Open Advent Door 10 · Camera & Buzz"
        assert inspect["operation"]["reason"] == request["parameters"]["body"]["door"]["line"]
        assert not calls, "opening PassBook must not use the key"
        assert not host.call("authorize-use", {"requestId": request_id})["ok"]
        assert not owner(host, "authorize-use", request_id)["ok"]
        approval = approve(host, request_id, operationDigest=inspect["operationDigest"])
        assert approval["request"]["status"] == "approved"
        return True

    monkeypatch.setattr(passbook_signin_ask, "open_link", review)
    result = cli.authorize_use(request, 5)
    assert result["ok"] and result["result"]["status"] == 200
    assert len(calls) == 1 and calls[0][0]["body"]["day"] == 10
    assert calls[0][0]["headers"] == {}
    assert "synthetic-advent-token" not in json.dumps(result)


def test_codex_approval_binds_the_exact_reviewed_operation(root, calls):
    from test_passbook_integrations import operation

    host, client = Installation(root), Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"API_KEY": "synthetic-api-key"}})["ok"]
    begin = client.call("authorize-begin", {"publicKey": client.public, "app": "codex", "operation": operation()})
    request_id = begin["request"]["id"]
    inspect = owner(host, "authorize-inspect", request_id)
    assert approve(host, request_id, operationDigest="other")["code"] == "invalid-challenge"
    with storage.Store(root).transaction() as tx:
        row = tx.get("authorize", request_id)
        row.pop("retryAt")
        tx.put("authorize", request_id, row)
    assert approve(host, request_id, operationDigest=inspect["operationDigest"])["ok"]
    assert client.call("state")["code"] == "not-connected"
    assert client.call("service-values", {"keys": ["API_KEY"]})["code"] == "not-connected"
    assert client.call("authorize-use", {"requestId": request_id})["ok"]
    assert client.call("authorize-use", {"requestId": request_id})["ok"]
    assert len(calls) == 1
    with storage.Store(root).transaction() as tx:
        row = tx.get("authorize", request_id)
        row["status"] = "approved"
        tx.put("authorize", request_id, row)
    assert client.call("authorize-use", {"requestId": request_id})["code"] == "invalid-proof"
    assert len(calls) == 1


def test_advent_signing_cannot_be_redirected_to_another_destination(root):
    from passbook_managed_http import ADVENT_KEY
    from test_passbook_integrations import operation

    app = Installation(root)
    request = operation(keys=[ADVENT_KEY], parameters={"method": "POST", "signing": "hiveverse-advent",
                                                      "body": {"do": "set", "day": 10}})
    rejected = app.call("authorize-begin", {"publicKey": app.public, "app": "codex", "operation": request})
    assert not rejected["ok"]


def test_advent_transport_signs_door_10_without_sending_the_key(monkeypatch):
    from hashlib import sha256
    import hmac
    import io
    import passbook_managed_http as http

    secret = "synthetic-advent-token"
    payload = {"do": "set", "day": 10, "door": {"title": "Camera & Buzz"}}
    observed = {}

    def open_request(request, timeout):
        observed.update(url=request.full_url, headers=dict(request.header_items()), data=request.data)
        response = io.BytesIO(b'{"ok":true}')
        response.code = 200
        response.headers = {}
        return response

    monkeypatch.setattr(http.time, "time", lambda: 1796894580)
    monkeypatch.setattr(http.urllib.request, "build_opener", lambda *args: type("Opener", (), {"open": staticmethod(open_request)})())
    result = http.proxy({"url": http.ADVENT_DESTINATION, "method": "POST", "signing": "hiveverse-advent",
                         "body": payload}, {http.ADVENT_KEY: secret})
    wire = json.loads(observed["data"])
    assert json.loads(wire["payload"]) == payload
    assert observed["url"] == http.ADVENT_DESTINATION and "Authorization" not in observed["headers"]
    assert observed["headers"]["User-agent"] == "PassBook"
    assert secret.encode() not in observed["data"]
    assert wire["sig"] == hmac.new(secret.encode(),
        f"advent-ops:{wire['at']}:{wire['payload']}".encode(), sha256).hexdigest()
    assert result["status"] == 200


def test_every_request_names_its_client_so_an_edge_does_not_refuse_it(monkeypatch):
    import io
    import passbook_managed_http as http

    sent = []

    def open_request(request, timeout):
        sent.append(dict(request.header_items()))
        response = io.BytesIO(b'{"ok":true}')
        response.code = 200
        response.headers = {}
        return response

    monkeypatch.setattr(http.urllib.request, "build_opener", lambda *args: type("Opener", (), {"open": staticmethod(open_request)})())
    destination = "https://service.example.workers.dev/v1/quote"
    # urllib's own name ("Python-urllib/3.x") is what Cloudflare turns away with 1010: it is never what goes out.
    plain = http.proxy({"url": destination, "method": "POST", "headers": {"x-token": "{{TOKEN}}"}, "body": "{}"}, {"TOKEN": "synthetic-token-value"})
    assert plain["ok"] and sent[0]["User-agent"] == "PassBook"
    assert http.proxy({"url": destination}, {})["ok"] and sent[1]["User-agent"] == "PassBook"
    # A request that names its own client keeps it, however the header is spelled.
    named = http.proxy({"url": destination, "headers": {"user-agent": "MyApp/2.0"}}, {})
    assert named["ok"] and sent[2]["User-agent"] == "MyApp/2.0"


def test_an_edge_refusal_is_said_as_one_and_not_as_the_services_answer(monkeypatch):
    import io
    import passbook_managed_http as http

    def answer(status, body):
        def open_request(request, timeout):
            response = io.BytesIO(body)
            response.code = status
            response.headers = {"Server": "cloudflare"}
            return response
        monkeypatch.setattr(http.urllib.request, "build_opener", lambda *args: type("Opener", (), {"open": staticmethod(open_request)})())
        return http.proxy({"url": "https://service.example.workers.dev/v1/quote", "headers": {"x-token": "{{TOKEN}}"}}, {"TOKEN": "synthetic-token-value"})

    refused = answer(403, b"error code: 1010")
    assert not refused["ok"] and refused["status"] == 403 and "before it reached the service (error 1010)" in refused["error"]
    assert "The key was not rejected" in refused["error"] and refused["used"] == ["TOKEN"]
    # The service's own 403, and any other answer, comes back as it was given.
    own = answer(403, b'{"error":"not_released"}')
    assert own["ok"] and own["status"] == 403 and own["body"] == '{"error":"not_released"}'
    assert answer(200, b"error code: 1010")["ok"]


def begin(app):
    return app.call("authorize-begin", {"publicKey": app.public, "app": "hivemindos"})


def owner(app, action, request_id, **body):
    return app.transport({"action": action, "body": {"requestId": request_id, **body}})


def approve(app, request_id, **body):
    return owner(app, "authorize-decide", request_id, decision="allow", workspace="main",
                 background=False, consent=True, createWorkspace=True, password=PASSWORD, **body)


def test_owner_password_connects_exact_request_and_signed_host_picks_up(root):
    app = Installation(root)
    first = begin(app)
    request_id = first["request"]["id"]
    assert first["ok"] and first["request"]["status"] == "pending"
    assert begin(app)["request"]["id"] == request_id
    assert app.call("state")["code"] == "not-connected"
    inspected = owner(app, "authorize-inspect", request_id)
    assert inspected["ok"] and inspected["request"]["name"] == "HivemindOS"
    assert approve(app, request_id)["request"]["status"] == "approved"
    assert app.call("authorize-status", {"requestId": request_id})["request"]["status"] == "approved"
    state = app.call("state")
    assert state["state"] == "ready" and state["binding"]["workspace"] == "main"
    assert state["grants"] == []
    assert approve(app, request_id)["code"] == "already-resolved"
    assert PASSWORD not in json.dumps(state)
    assert PASSWORD.encode() not in (root / storage.FILENAME).read_bytes()


def test_password_failure_does_not_bind_and_retry_is_bounded(root, monkeypatch):
    app = Installation(root)
    assert app.connect(workspace="main")["ok"]
    request_id = begin(app)["request"]["id"]
    clock = authorize.now_ms()
    monkeypatch.setattr(authorize, "now_ms", lambda: clock)
    for _ in range(authorize.MAX_ATTEMPTS):
        answer = owner(app, "authorize-decide", request_id, decision="allow", workspace="main",
                       background=False, consent=True, password="wrong-password")
        assert answer["code"] == "authentication-failed"
        clock += 1001
    assert approve(app, request_id)["code"] == "authorization-busy"
    assert app.call("authorize-status", {"requestId": request_id})["request"]["status"] == "pending"


def test_unsigned_tampered_other_installation_and_replay_refused(root):
    app, other = Installation(root), Installation(root)
    envelope = app.envelope("authorize-begin", {"publicKey": app.public, "app": "hivemindos"})
    first = app.transport(envelope)
    request_id = first["request"]["id"]
    assert app.transport(envelope)["code"] == "replayed-proof"
    assert other.call("authorize-status", {"requestId": request_id})["code"] == "invalid-proof"
    assert not owner(app, "authorize-status", request_id)["ok"]
    tampered = app.envelope("authorize-begin", {"publicKey": app.public, "app": "hivemindos"})
    tampered["installationId"] = other.id
    assert app.transport(tampered)["code"] == "invalid-proof"
    assert not owner(app, "authorize-decide", request_id, decision="allow", ownerVerified=True)["ok"]


@pytest.mark.parametrize("action,status", [("authorize-decide", "denied"), ("authorize-cancel", "cancelled")])
def test_denial_and_host_cancel_never_connect(root, action, status):
    app = Installation(root)
    request_id = begin(app)["request"]["id"]
    answer = (owner(app, action, request_id, decision="deny") if action == "authorize-decide"
              else app.call(action, {"requestId": request_id}))
    assert answer["request"]["status"] == status
    assert approve(app, request_id)["code"] == "already-resolved"
    assert app.call("state")["code"] == "not-connected"


def test_expiry_and_global_pending_limit(root, monkeypatch):
    monkeypatch.setattr(authorize, "MAX_REQUESTS", 2)
    app = Installation(root)
    request_id = begin(app)["request"]["id"]
    assert begin(Installation(root))["ok"]
    assert begin(Installation(root))["code"] == "authorization-busy"
    monkeypatch.setattr(authorize, "now_ms", lambda: storage.now_ms() + authorize.LIFETIME_MS + 1)
    assert app.call("authorize-status", {"requestId": request_id})["request"]["status"] == "expired"
    assert approve(app, request_id)["code"] == "request-expired"
    assert begin(Installation(root))["ok"]


def test_packaged_desktop_staging_includes_authorization_module(tmp_path, monkeypatch):
    repository = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("authorize_test_staging", repository / "scripts/stage-runtime.py")
    staging = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(staging)
    monkeypatch.setattr(staging, "ROOT", tmp_path)
    monkeypatch.setattr(staging, "CLI_DIR", tmp_path / "cli")
    copied = staging.stage_cli()
    assert "passbook_managed_authorize.py" in copied
    assert (tmp_path / "cli/passbook_managed_authorize.py").read_bytes() == (repository / "src/passbook_managed_authorize.py").read_bytes()


def test_begin_reuses_pending_request_after_an_older_denial(root, monkeypatch):
    ids = iter(["f" * 32, "0" * 32])
    monkeypatch.setattr(authorize, "identifier", lambda: next(ids))
    clock = authorize.now_ms()
    monkeypatch.setattr(authorize, "now_ms", lambda: clock)
    app = Installation(root)
    old = begin(app)["request"]["id"]
    assert owner(app, "authorize-decide", old, decision="deny")["ok"]
    clock += 10_001
    current = begin(app)["request"]["id"]
    assert begin(app)["request"]["id"] == current


def test_a_connected_app_asks_for_another_workspace_and_takes_a_proven_password(root, monkeypatch):
    """Liam, 2026-12-06: "what if i want to connect more than 1 passbook workspace to hivemindos?" A second request
    lists what the app already has, and the window may give the new workspace the first one's password."""
    clock = authorize.now_ms()
    monkeypatch.setattr(authorize, "now_ms", lambda: clock)
    app = Installation(root)
    first = begin(app)["request"]["id"]
    assert approve(app, first)["request"]["status"] == "approved"

    clock += 10_001  # one request per ten seconds, as for any app
    second = begin(app)
    assert second["ok"], second
    second_id = second["request"]["id"]
    inspected = owner(app, "authorize-inspect", second_id)
    assert inspected["ok"] and inspected["connected"] == ["main"] and inspected["workspace"] is None

    wrong = owner(app, "authorize-decide", second_id, decision="allow", workspace="client", background=False,
                  consent=True, createWorkspace=True, password="not the main password at all", sameAs="main")
    assert not wrong["ok"] and wrong["code"] == "authentication-failed"
    clock += 1_001  # a failed attempt waits a second before the next
    right = owner(app, "authorize-decide", second_id, decision="allow", workspace="client", background=False,
                  consent=True, createWorkspace=True, password=PASSWORD, sameAs="main")
    assert right["ok"] and right["request"]["status"] == "approved", right
    assert [row["workspace"] for row in app.call("state")["connections"]] == ["main", "client"]


@pytest.mark.parametrize("case, expected", [
    ("signed", "approved"), ("spoof", "window-required"), ("other-app", "window-required"),
    ("changed", "invalid-challenge"), ("locked", "locked"), ("different-profile", "locked"),
    ("restricted", "policy-denied"), ("background", "invalid-request"), ("connect", "invalid-request"),
])
def test_touch_id_only_approves_one_reviewed_operation_in_the_signed_window(root, calls, monkeypatch, case, expected):
    import passbook_broker as broker
    import passbook_managed_use as use
    from test_passbook_integrations import operation

    host, client = Installation(root), Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"API_KEY": "synthetic-test-key"}})["ok"]
    request = {"app": "hivemindos"} if case == "connect" else {"app": "codex", "operation": operation()}
    rid = client.call("authorize-begin", {"publicKey": client.public, **request})["request"]["id"]
    review = owner(host, "authorize-inspect", rid)
    if case != "connect":
        assert next(row for row in review["workspaces"] if row["id"] == "main")["unlocked"]
    monkeypatch.setattr(broker, "_answered_through", lambda who, *_: {1: "PassBook window", 2: "HivemindOS"}.get(who["pid"]))
    if case == "locked":
        broker._forget_dek("main")
        assert not owner(host, "authorize-inspect", rid)["workspaces"][0]["unlocked"]
    if case == "different-profile":
        held, _ = broker._held_dek("main")
        monkeypatch.setattr(broker, "_held_dek", lambda workspace: (held, "changed"))
    if case == "restricted":
        monkeypatch.setattr(use, "_policy_denials", lambda *args: ["API_KEY"])
    body = {"requestId": rid, "decision": "allow", "workspace": "main", "createWorkspace": False,
            "background": case == "background", "consent": True, "password": "", "touchId": True,
            "operationDigest": "other" if case == "changed" else review.get("operationDigest")}
    envelope = {"op": "managed", "action": "authorize-decide", "body": body, "_caller": {"pid": 1}}
    caller = {"pid": {"spoof": 3, "other-app": 2}.get(case, 1)}
    answer = broker._handle(envelope, root, caller)
    assert calls == []
    if case != "signed":
        assert answer["code"] == expected
        assert client.call("authorize-status", {"requestId": rid})["request"]["status"] == "pending"
        return
    assert answer["request"]["status"] == "approved"
    assert broker._handle(envelope, root, caller)["code"] == "already-resolved"
    assert client.call("state")["code"] == "not-connected"
    for _ in range(2):
        assert client.call("authorize-use", {"requestId": rid})["ok"]
    assert len(calls) == 1


def test_authorization_decision_reports_busy_without_answering(root, monkeypatch):
    client = Installation(root)
    rid = client.call("authorize-begin", {"app": "hivemindos", "publicKey": client.public})["request"]["id"]

    def busy(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    with monkeypatch.context() as patch:
        patch.setattr(storage.Store, "transaction", busy)
        assert owner(client, "authorize-decide", rid, decision="deny")["code"] == "storage-busy"
    assert client.call("authorize-status", {"requestId": rid})["request"]["status"] == "pending"


def test_every_door_tool_call_goes_through_the_advent_connection_named_for_what_it_does(root, calls):
    """Liam, 2026-12-14: replacing a door's post stopped working once this Mac took verified connections, because the
    Advent connection carried only `set` and `show`. Each door-tool call now goes through it, still to the one
    destination, still signed over its exact body, and the ones that change what the Hive community sees are asked
    about every time."""
    from passbook_managed_http import ADVENT_DESTINATION, ADVENT_KEY
    from test_passbook_integrations import operation

    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {ADVENT_KEY: "synthetic-advent-token"}})["ok"]

    def begin(body):
        # One open request a connection at a time: each call asks from a client of its own.
        client = Installation(root)
        request = operation(keys=[ADVENT_KEY], operation="Advent", destination=ADVENT_DESTINATION,
                            parameters={"method": "POST", "signing": "hiveverse-advent", "body": body})
        return client.call("authorize-begin", {"publicKey": client.public, "app": "codex", "operation": request})

    expected = {
        "post": ("Replace Advent Door 15's post", True),
        "takedown": ("Take down Advent Door 15", True),
        "clear": ("Shut Advent Door 15", True),
    }
    for verb, (name, risky) in expected.items():
        begun = begin({"do": verb, "day": 15})
        assert begun["ok"], (verb, begun)
        inspect = owner(host, "authorize-inspect", begun["request"]["id"])
        assert inspect["operation"]["operation"] == f"POST {name}"
        assert "Door 15" in inspect["operation"]["reason"]
        with storage.Store(root).transaction() as tx:
            assert bool(tx.get("authorize", begun["request"]["id"])["operation"].get("risky")) is risky
    for verb, name in (("votes", "Read Advent votes"), ("prizes", "Read Advent prize deliveries")):
        begun = begin({"do": verb})
        assert begun["ok"], (verb, begun)
        assert owner(host, "authorize-inspect", begun["request"]["id"])["operation"]["operation"] == f"POST {name}"
    for body in ({"do": "post"}, {"do": "post", "day": 25}, {"do": "post", "day": "15"},
                 {"do": "post", "day": 15, "door": {"title": "x", "line": "y"}}, {"do": "votes", "day": 2},
                 {"do": "delete", "day": 3}):
        assert not begin(body)["ok"], body
    assert not calls, "asking must never use the key"
