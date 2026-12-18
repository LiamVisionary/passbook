# SPDX-License-Identifier: Apache-2.0
"""`passbook use` is asked about on the request card, like every other use of a key.

Liam, 2026-12-11, of the password window `passbook use` opened: "it seems to be all duplicate of our other
approval request. But made worse. It doesn't have passkey. It doesn't have the fingerprints ... I need to be able
to approve the agent using whatever it's trying to use for the 1 week, 1 day, whatever ... I don't want to get 5 of
these requests for 5 things he needs to do in Cloudflare".

These go through the broker's own handler, the way the command line's request arrives, with the owner's answer
given by `resolve`, the way the window, the notch and a phone give it.
"""
import threading
import time

import pytest

from test_passbook_integrations import Installation, PASSWORD, calls, operation, root  # noqa: F401
import passbook_access as access
import passbook_broker as broker
import passbook_managed_authorize as authorize
import passbook_managed_cli as cli
from passbook_managed_http import proxy as local_proxy
import passbook_managed_store as storage
import passbook_signin_ask

HOST = "service.example"


@pytest.fixture
def asked(root, monkeypatch, calls):
    """A workspace connected to an app (so `passbook run` is refused there), holding one key, with the service
    asking about `passbook use` on the request card. Returns what the tests drive it with."""
    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"API_KEY": "synthetic-test-key"}})["ok"]
    monkeypatch.setattr(cli, "exchange", lambda envelope: broker._handle({"op": "managed", **envelope}, root,
                                                                        {"pid": 4242}))
    monkeypatch.setattr(cli, "_request_cards", lambda: True)
    windows = []
    monkeypatch.setattr(passbook_signin_ask, "open_link", lambda url: windows.append(url) or True)
    for held in (broker._PENDING, broker._LATE_PASSES, broker._OPERATION_REVIEWS):
        held.clear()

    class Asked:
        pass

    asked = Asked()
    asked.root, asked.host, asked.windows, asked.calls = root, host, windows, calls

    def as_agent(signed):
        monkeypatch.setattr(broker, "_signed_agents_on", lambda: signed is not None)
        monkeypatch.setattr(broker, "_signed_agent_of", lambda pid: signed)

    def site_allowed():
        policy = access.read_policy(root)
        access.set_guard("API_KEY", policy, destinations=[HOST])
        access.write_policy(policy, root)

    def use(answers=(), *, request=None, wait=8):
        """Run `passbook use`, with the owner giving `answers` in turn as each card appears: (kind, approve, span).
        Returns the command's result and the cards that were shown."""
        shown = []

        def owner():
            for kind, approve, span in answers:
                deadline = time.monotonic() + wait
                while time.monotonic() < deadline:
                    card = next((item for item in broker.pending() if item["kind"] == kind), None)
                    if card:
                        shown.append(card)
                        said = broker.resolve(card["id"], approve=approve, remember=span, answerer=None)
                        assert said["ok"], said
                        break
                    time.sleep(0.02)

        thread = threading.Thread(target=owner, daemon=True)
        thread.start()
        result = cli.authorize_use(request or operation(), wait)
        thread.join(wait)
        return result, shown

    asked.as_agent, asked.site_allowed, asked.use = as_agent, site_allowed, use
    as_agent("codex")
    yield asked
    for held in (broker._PENDING, broker._LATE_PASSES, broker._OPERATION_REVIEWS):
        held.clear()


def test_a_week_given_on_the_card_covers_the_next_request_without_asking(asked):
    # Two answers offered: only the first card may appear. Before 2026-12-14 a key that had never gone to this
    # site put up a second card, for the site alone, the moment the first was allowed.
    result, shown = asked.use([("read", True, "7d"), ("send", True, "")], wait=3)
    assert result["ok"] and result["result"]["status"] == 200, result
    # The request card, not the password window: who asked, which key, what for, and every span.
    assert asked.windows == []
    [card] = shown
    assert card["agent"] == "codex" and card["asker"] == "Codex" and card["keys"] == ["API_KEY"]
    assert card["workspace"] == "main" and card["reason"].startswith(f"GET Read account at {HOST}")
    assert [choice["for"] for choice in card["choices"]] == [choice["for"] for choice in access.GRANT_CHOICES]
    # The key had never gone to this site: the same yes allowed that, and it is kept.
    assert HOST in access.read_policy(asked.root)["guards"]["API_KEY"]["destinations"]
    [grant] = access.sessions(root=asked.root)
    assert grant["agent"] == "codex" and grant["keys"] == ["API_KEY"] and grant["workspace"] == "main"

    # Five more things with the same key: nothing is asked, and each one runs.
    for _ in range(5):
        again, cards = asked.use([])
        assert again["ok"] and cards == [] and broker.pending() == [], again
    assert len(asked.calls) == 6 and asked.windows == []


def test_just_once_is_once(asked):
    asked.site_allowed()
    first, shown = asked.use([("read", True, "")])
    assert first["ok"] and len(shown) == 1
    assert shown[0]["operation"] is True
    assert access.sessions(root=asked.root) == []
    second, shown = asked.use([("read", True, "")])
    assert second["ok"] and len(shown) == 1 and len(asked.calls) == 2


def test_a_no_on_the_card_is_a_no_and_nothing_is_sent(asked):
    asked.site_allowed()
    result, shown = asked.use([("read", False, "")])
    assert not result["ok"] and result["state"] == "denied" and "declined" in result["error"], result
    assert len(shown) == 1 and asked.calls == []
    with storage.Store(asked.root).transaction() as tx:
        [row] = tx.all("authorize")
        assert row["status"] == "denied" and "approval" not in row


def test_another_agent_is_not_covered_by_the_first_ones_week(asked):
    asked.site_allowed()
    assert asked.use([("read", True, "7d")])[0]["ok"]
    asked.as_agent("claude-code")
    result, shown = asked.use([("read", True, "")])
    assert result["ok"] and [card["agent"] for card in shown] == ["claude-code"]


def test_a_name_passbook_could_not_prove_is_kept_apart_from_the_real_agent(asked):
    asked.site_allowed()
    assert asked.use([("read", True, "7d")])[0]["ok"]
    # Not under Codex's signed program, and saying it is Codex: asked, under a name of its own.
    asked.as_agent(None)
    result, shown = asked.use([("read", True, "")], request=operation(agentName="Codex"))
    assert result["ok"] and [card["asker"] for card in shown] == ["Codex (not verified)"]


def test_a_program_with_no_name_is_allowed_once_at_a_time(asked):
    asked.site_allowed()
    asked.as_agent(None)
    held = {}

    def owner():
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and not held:
            for card in broker.pending():
                held["card"] = card
                held["week"] = broker.resolve(card["id"], approve=True, remember="7d", answerer=None)
                held["once"] = broker.resolve(card["id"], approve=True, answerer=None)
            time.sleep(0.02)

    thread = threading.Thread(target=owner, daemon=True)
    thread.start()
    result = cli.authorize_use(operation(agentName="", agentId=""), 8)
    thread.join(8)
    assert result["ok"], result
    assert held["card"]["asker"] == broker.OPERATION_APP and [c["for"] for c in held["card"]["choices"]] == [""]
    assert not held["week"]["ok"] and "only be allowed once" in held["week"]["detail"]
    assert held["once"]["ok"] and access.sessions(root=asked.root) == []


def test_a_rule_that_says_always_is_not_a_yes_to_this(asked):
    """Until 2026-12-11 every `passbook use` was asked about. A rule written for commands does not end that."""
    asked.site_allowed()
    policy = access.read_policy(asked.root)
    policy["default"] = policy["agents"] = {"mode": "always"}
    access.write_policy(policy, asked.root)
    assert access.decide_key("codex", "API_KEY", access.read_policy(asked.root), root=asked.root,
                             workspace="main", project="", agent="codex") == {
        "outcome": "grant", "mode": "always", "why": "always allowed"}
    result, shown = asked.use([("read", True, "7d")])
    assert result["ok"] and len(shown) == 1
    # And the week given in answer is what covers the next one, though the rule answers first.
    again, shown = asked.use([])
    assert again["ok"] and shown == []


def test_a_key_its_owner_said_never_for_is_refused_without_a_card(asked):
    asked.site_allowed()
    policy = access.read_policy(asked.root)
    policy.setdefault("apps", {}).setdefault("*", {}).setdefault("keys", {})["API_KEY"] = {"mode": "never"}
    access.write_policy(policy, asked.root)
    assert access.decide_key("codex", "API_KEY", access.read_policy(asked.root), root=asked.root,
                             workspace="main", project="")["outcome"] == "refuse"
    result, shown = asked.use([])
    assert not result["ok"] and result["state"] == "denied" and shown == [] and asked.calls == []


def test_a_locked_vault_asks_for_a_sign_in_first_and_then_the_card(asked, monkeypatch):
    asked.site_allowed()
    broker._forget_dek("main")
    signins = []

    def sign_in(*, workspace, reason, wait, **_):
        signins.append((workspace, reason))
        assert broker._signin({"workspace": workspace, "password": PASSWORD, "app": "test"}, asked.root, None)["ok"]
        return {"ok": True, "already": False}

    monkeypatch.setattr(passbook_signin_ask, "ask", sign_in)
    result, shown = asked.use([("read", True, "")])
    assert result["ok"] and len(shown) == 1 and asked.windows == []
    assert signins == [("main", "Read account")]


def test_a_vault_that_stays_locked_is_said_plainly(asked, monkeypatch):
    broker._forget_dek("main")
    monkeypatch.setattr(passbook_signin_ask, "ask",
                        lambda **_: {"ok": False, "asked": True, "error": "Not signed in within 8 seconds."})
    result, shown = asked.use([])
    assert not result["ok"] and result["state"] == "locked" and "Not signed in" in result["error"]
    assert shown == [] and broker.pending() == [] and asked.calls == []
    with storage.Store(asked.root).transaction() as tx:
        assert [row["status"] for row in tx.all("authorize")] == ["cancelled"]


def test_a_key_no_workspace_holds_is_said_and_never_asked_about(asked):
    result, shown = asked.use([], request=operation(keys=["NOT_HERE"]))
    assert not result["ok"] and result["code"] == "missing-key" and "NOT_HERE" in result["error"]
    assert shown == [] and broker.pending() == []


def test_a_late_yes_lets_the_next_try_through(asked, monkeypatch):
    asked.site_allowed()
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", "1")
    result, shown = asked.use([])
    assert not result["ok"] and result["state"] == "unanswered" and "expired request leaves PassBook" in result["error"]
    assert broker.pending() == [], "an expired request leaves the screen (Liam 2026-12-18)"
    [card] = broker.pending(kept=True)
    assert card["stopped"] and card["keys"] == ["API_KEY"]
    assert broker.resolve(card["id"], approve=True, answerer=None)["late"] is True
    assert broker.pending() == []
    again, shown = asked.use([])
    assert again["ok"] and shown == [] and len(asked.calls) == 1
    # Once: the try after that asks again.
    third, shown = asked.use([("read", True, "")])
    assert third["ok"] and len(shown) == 1


def test_a_yes_that_arrives_after_the_command_gave_up_is_kept_for_its_next_try(asked):
    asked.site_allowed()
    # The command waits one second; the service is still asking when it gives up and cancels.
    result, shown = asked.use([], wait=1)
    assert not result["ok"] and result["state"] == "unanswered", result
    [card] = broker.pending()
    assert broker.resolve(card["id"], approve=True, answerer=None)["ok"]
    deadline = time.monotonic() + 5
    while broker._OPERATION_REVIEWS and time.monotonic() < deadline:
        time.sleep(0.02)
    again, shown = asked.use([])
    assert again["ok"] and shown == [] and len(asked.calls) == 1


def test_many_requests_under_one_yes_are_not_stopped_by_the_count_of_open_ones(asked):
    asked.site_allowed()
    assert asked.use([("read", True, "7d")])[0]["ok"]
    for _ in range(authorize.MAX_REQUESTS + 3):
        again, _shown = asked.use([])
        assert again["ok"], again
    assert len(asked.calls) == authorize.MAX_REQUESTS + 4


def test_an_approval_written_on_disk_without_the_vault_key_is_not_one(asked):
    """The card's yes is sealed with the key the service holds, as the password window's was."""
    asked.site_allowed()
    begin = asked.host.envelope("authorize-begin", {"app": "codex", "publicKey": asked.host.public,
                                                    "operation": operation()})
    request_id = cli.exchange(begin)["request"]["id"]
    with storage.Store(asked.root).transaction() as tx:
        row = tx.get("authorize", request_id)
        row.update(status="approved", workspace="main", approval="0" * 64)
        tx.put("authorize", request_id, row)
    used = cli.exchange(asked.host.envelope("authorize-use", {"requestId": request_id}))
    assert not used["ok"] and used["code"] == "invalid-proof" and asked.calls == []


def test_a_command_line_from_before_this_still_gets_the_password_window(asked, monkeypatch):
    monkeypatch.setattr(cli, "_request_cards", lambda: False)

    def window(url):
        asked.windows.append(url)
        request_id = url.removeprefix("passbook://authorize?requestId=")
        review = asked.host.transport({"action": "authorize-inspect", "body": {"requestId": request_id}})
        assert asked.host.transport({"action": "authorize-decide", "body": {
            "requestId": request_id, "decision": "allow", "workspace": "main", "background": False, "consent": True,
            "password": PASSWORD, "operationDigest": review["operationDigest"]}})["ok"]
        return True

    monkeypatch.setattr(passbook_signin_ask, "open_link", window)
    result, shown = asked.use([])
    assert result["ok"] and len(asked.windows) == 1 and shown == [] and broker.pending() == []


def test_answering_everything_for_a_while_covers_these_too(asked):
    asked.site_allowed()
    access.open_session(duration="1h", root=asked.root, workspace="main")
    result, shown = asked.use([])
    assert result["ok"] and shown == [] and len(asked.calls) == 1


def test_a_program_asking_in_a_loop_cannot_fill_the_store_with_answered_requests(asked, monkeypatch):
    monkeypatch.setattr(authorize, "MAX_KEPT", 3)
    for _ in range(3):
        refused, _shown = asked.use([], request=operation(keys=["NOT_HERE"]))
        assert refused["code"] == "missing-key"
    assert asked.use([], request=operation(keys=["NOT_HERE"]))[0]["code"] == "authorization-busy"


def test_a_risky_request_is_asked_about_once_on_one_card_and_nothing_is_kept(asked):
    """A request that changes API keys is asked about every time; still one card a time, not two in a row."""
    risky = operation(destination=f"https://{HOST}/v1/api-keys", parameters={"method": "POST"},
                      operation="Make a key")
    first, shown = asked.use([("read", True, "")], request=risky, wait=20)
    assert first["ok"] and len(shown) == 1 and shown[0]["kind"] == "read", (first, shown)
    assert "API_KEY" not in access.read_policy(asked.root).get("guards", {}), "a risky yes is never kept"
    again, shown = asked.use([("read", True, "")], request=risky, wait=20)
    assert again["ok"] and len(shown) == 1 and len(asked.calls) == 2, (again, shown)


def test_a_key_in_the_body_is_asked_about_on_one_card_every_time(asked):
    """Liam, 2026-12-14: an agent moving a key to Cloudflare was refused, because a key could only go in a header.
    Now it is a question on the request card, and writing a secret is asked about every time."""
    secret = operation(destination=f"https://{HOST}/accounts/a/workers/scripts/w/secrets", operation="Move a key",
                       parameters={"method": "PUT", "body": {"name": "MOVED", "type": "secret_text",
                                                             "text": "{{API_KEY}}"}})
    result, shown = asked.use([("read", True, ""), ("send", True, "")], request=secret, wait=3)
    assert result["ok"], result
    [card] = shown
    assert card["sends"]["risky"] == "changes webhooks or secrets" and card["sends"]["host"] == HOST
    parameters, values = asked.calls[-1]
    assert parameters["body"]["text"] == "{{API_KEY}}" and set(values) == {"API_KEY"}
    assert "API_KEY" not in access.read_policy(asked.root).get("guards", {}), "a yes to writing a secret is not kept"


def test_lab_signing_is_local_and_requires_a_fresh_card_for_each_payload(asked, monkeypatch):
    import base64
    import hashlib
    import json
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import passbook_managed_http as http

    private = Ed25519PrivateKey.generate()
    raw = private.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    synthetic = base64.b64encode(raw).decode()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ident = hashlib.sha256(base64.b64encode(public)).hexdigest()[:16]
    monkeypatch.setattr(http, "LAB_ID", ident)
    assert asked.host.call("service-write", {"values": {http.LAB_KEY: synthetic}})["ok"]
    sent = []
    monkeypatch.setattr(http, "proxy", local_proxy)
    monkeypatch.setattr(http.urllib.request, "build_opener", lambda *a: sent.append(True))
    payload = "hiveos-host-sig-v1\nbee-self-test-commit\nscripts/test.py " + "f" * 40
    for yes in [False, True]:
        request = operation(keys=[http.LAB_KEY], destination=http.LAB_DESTINATION,
                            parameters={"method": "POST", "signing": http.LAB_SIGNING, "body": payload})
        result, shown = asked.use([("read", yes, "")], request=request)
        assert len(shown) == 1, result
        assert hashlib.sha256(payload.encode()).hexdigest() in shown[0]["reason"]
        assert not any(c["for"] for c in shown[0]["choices"])
        assert synthetic not in json.dumps([result, shown])
        assert result["ok"] is yes
        if yes:
            title, key_id, sig = result["result"]["trailer"].split()
            assert (title, key_id) == ("Lab-Host-Sig:", ident)
            private.public_key().verify(base64.b64decode(sig), payload.encode())
    assert not sent and not asked.calls


def test_lab_signature_rejects_bad_payloads_wrong_key_and_redirects(monkeypatch):
    import passbook_managed_http as http
    monkeypatch.setattr(http.urllib.request, "build_opener", lambda *a: pytest.fail("network"))
    good = "hiveos-host-sig-v1\nbee-self-test-commit\nscripts/test.py " + "a" * 40
    params = {"method": "POST", "signing": http.LAB_SIGNING, "body": good, "headers": {},
              "url": http.LAB_DESTINATION}
    assert http.lab_payload(params, [http.LAB_KEY]) == good.encode()
    assert not local_proxy(params, {http.LAB_KEY: "wrong"})["ok"]
    for change in [{"body": good + "\n"}, {"body": good.replace("scripts/", "scripts/../")},
                   {"body": "something else"}, {"body": good.replace("scripts/", "work/")},
                   {"body": good.replace("bee-self-test-commit", "identity")}, {"headers": {"A": "B"}},
                   {"url": "https://example.org"}, {"method": "GET"}]:
        assert http.lab_payload({**params, **change}, [http.LAB_KEY]) is None
    assert http.lab_payload(params, ["OTHER"]) is None


def test_managed_mcp_without_a_host_can_open_the_normal_owner_card(root, monkeypatch):
    import passbook_mcp as mcp
    monkeypatch.setattr(mcp, "_managed_client", lambda: None)
    monkeypatch.setattr(mcp, "_managed_store", lambda _: True)
    def call(method, **params):
        return mcp.handle({"jsonrpc": "2.0", "method": method, "id": 1, "params": params}, {"root": root})["result"]
    names = [t["name"] for t in call("tools/list")["tools"]]
    assert names.count("credential_use") == 1
    assert "get_credential" not in names, "a value never reaches an agent of a connected workspace"
    assert {"run_with_credentials", "proxy_request"} <= set(names), "they ask the owner (1.10.86)"
    observed = []
    monkeypatch.setattr(cli, "authorize_use", lambda op, wait: observed.append(op) or {"ok": False, "state": "denied"})
    args = operation()
    assert "denied" in str(call("tools/call", name="credential_use", arguments=args))
    assert observed == [args]


def test_large_review_uses_one_card_and_no_second_password_window(asked):
    asked.site_allowed()
    payload = {"image": "data:image/png;base64," + "xyza" * 80_000}
    result, shown = asked.use([("read", True, "")], request=operation(parameters={"method": "POST", "body": payload}))
    assert result["result"]["status"] == 200
    assert len(shown) == len(asked.calls) == 1 and not asked.windows
    assert "data:image" not in str(shown)
    assert asked.calls[0][0]["body"] == payload
