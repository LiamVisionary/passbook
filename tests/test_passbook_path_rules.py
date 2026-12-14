# SPDX-License-Identifier: Apache-2.0
"""A key may be allowed one endpoint of a host, not only the whole host; and some endpoints are always asked.

A guard's destinations used to be hosts and domains. An owner who wanted an OpenAI key to reach chat completions
and nothing else had to allow api.openai.com, which is also where its admin keys are made. A destination can now
name a path (`api.example.com/v1/chat/completions`), a `*` for one whole segment, and a method in front of it.

Separately, a request that changes something at a path that usually means keys, money, members, webhooks or
secrets is asked about on the request card every time, even to a host the key is allowed, and a yes to it is
never saved; a connected app's grant covers it only once.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_access as access  # noqa: E402
import passbook_broker  # noqa: E402
import passbook_grant as grant  # noqa: E402

from test_passbook_send_approval import _hosts, _in_background, _waiting, machine  # noqa: E402,F401
from test_passbook_integrations import (Installation, PASSWORD, calls, connected, operation,  # noqa: E402,F401
                                        root)
import passbook_integrations as managed  # noqa: E402
import passbook_managed_store as storage  # noqa: E402
import passbook_managed_use as managed_use  # noqa: E402

KEY = "ALCHEMY_API_KEY"
HOST = "api.example.com"


def _policy(*entries: str) -> dict:
    policy: dict = {}
    access.set_guard("K", policy, destinations=list(entries))
    return policy


# ── the grammar ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("written, kept", [
    ("api.example.com", "api.example.com"),
    ("API.Example.COM", "api.example.com"),
    (".example.com", ".example.com"),
    ("*.example.com", ".example.com"),
    ("api.example.com/v1/chat/completions", "api.example.com/v1/chat/completions"),
    ("api.example.com/v1/chat/", "api.example.com/v1/chat"),
    ("Api.Example.com/V1/Files", "api.example.com/V1/Files"),
    ("post api.example.com/v1/chat", "POST api.example.com/v1/chat"),
    ("DELETE api.example.com/v1/files/*/content", "DELETE api.example.com/v1/files/*/content"),
    ("https://api.example.com/v1/models", "api.example.com/v1/models"),
    ("HTTPS://API.example.com", "api.example.com"),
    ("api.example.com:443/v1", "api.example.com/v1"),
    ("GET api.example.com", "GET api.example.com"),
    ("  api.example.com  ", "api.example.com"),
])
def test_an_entry_is_normalised_with_only_the_host_lowercased(written, kept):
    assert grant.destination_entry(written) == kept
    assert grant.destination_entry(kept) == kept, "normalising twice changes nothing"


@pytest.mark.parametrize("written, said", [
    ("", "empty"),
    ("http://api.example.com", "plain http"),
    ("ftp://api.example.com", "not an https address"),
    ("api.example.com/v1?x=1", "query"),
    ("api.example.com/v1#top", "fragment"),
    ("api.example.com:8443", "port 8443"),
    ("user@api.example.com", "user name"),
    ("127.0.0.1", "IP address"),
    ("[::1]/v1", "IP address"),
    ("FETCH api.example.com", "not a method"),
    ("POST api.example.com extra", "too many parts"),
    ("api.example.com/v1//chat", "empty path segment"),
    ("api.example.com/v1/../admin", ". or .."),
    ("api.example.com/v1/file*", "one whole segment"),
    (".com", "top-level domain"),
    ("not a host/", "too many parts"),
    ("bad_host!/v1", "does not name a host"),
])
def test_a_bad_entry_is_refused_in_plain_words(written, said):
    with pytest.raises(ValueError, match=said):
        grant.destination_entry(written)


def test_set_guard_normalises_through_the_one_reader_and_refuses_a_bad_entry():
    policy: dict = {}
    rule = access.set_guard("K", policy, destinations=["POST API.Example.com/V1/Chat", "*.Example.org"])
    assert rule["destinations"] == [".example.org", "POST api.example.com/V1/Chat"]
    assert grant.destinations_for("K", policy) == [".example.org", "POST api.example.com/V1/Chat"]
    with pytest.raises(ValueError, match="plain http"):
        access.set_guard("K", policy, destinations=["http://api.example.com"])
    assert grant.destinations_for("K", policy) == [".example.org", "POST api.example.com/V1/Chat"]


def test_a_guard_from_another_machine_is_kept_even_where_this_one_would_refuse_it():
    """Guard sync and joins pass `strict=False`: an entry this version cannot read is kept, closed, rather
    than dropped (which would narrow nothing) or raised (which would stop the sync)."""
    policy: dict = {}
    access.set_guard("K", policy, destinations=["api.example.com", "Weird Entry Here"], strict=False)
    assert grant.destinations_for("K", policy) == ["api.example.com", "weird entry here"]
    assert not grant.host_allowed("K", "https://weird/", policy, method="GET")["allowed"]


# ── matching ───────────────────────────────────────────────────────────────


def test_a_path_is_a_prefix_on_segment_boundaries():
    policy = _policy("api.example.com/v1/chat")
    allowed = lambda url: grant.host_allowed("K", url, policy, method="POST")["allowed"]  # noqa: E731
    assert allowed("https://api.example.com/v1/chat")
    assert allowed("https://api.example.com/v1/chat/")
    assert allowed("https://api.example.com/v1/chat/completions?stream=1")
    assert not allowed("https://api.example.com/v1/chatter")
    assert not allowed("https://api.example.com/v1")
    assert not allowed("https://api.example.com/")
    assert not allowed("https://api.example.com/V1/chat"), "a path keeps its case"
    assert not allowed("https://other.example.com/v1/chat")


def test_a_star_is_exactly_one_segment():
    policy = _policy("api.example.com/v1/files/*/content")
    allowed = lambda url: grant.host_allowed("K", url, policy, method="GET")["allowed"]  # noqa: E731
    assert allowed("https://api.example.com/v1/files/file-abc123/content")
    assert allowed("https://api.example.com/v1/files/x/content/raw")
    assert not allowed("https://api.example.com/v1/files/content")
    assert not allowed("https://api.example.com/v1/files/a/b/content")
    assert not allowed("https://api.example.com/v1/files//content")


def test_a_path_that_climbs_out_of_its_rule_never_matches_it():
    policy = _policy("api.example.com/v1/chat")
    for url in ("https://api.example.com/v1/chat/../../admin/api_keys",
                "https://api.example.com/v1/chat/%2e%2e/%2e%2e/admin",
                "https://api.example.com/v1/chat/a%2F..%2F..%2Fadmin"):
        verdict = grant.host_allowed("K", url, policy, method="GET")
        assert not verdict["allowed"] and verdict["askable"], url


def test_a_method_in_front_limits_the_rule_to_that_method():
    policy = _policy("POST api.example.com/v1/chat")
    url = "https://api.example.com/v1/chat/completions"
    assert grant.host_allowed("K", url, policy, method="POST")["allowed"]
    assert grant.host_allowed("K", url, policy, method="post")["allowed"]
    assert not grant.host_allowed("K", url, policy, method="GET")["allowed"]
    assert not grant.host_allowed("K", url, policy)["allowed"], "an unknown method is not proved to be POST"
    refused = grant.host_allowed("K", url, policy, method="DELETE")
    assert refused["askable"] and refused["host"] == HOST
    assert "only as POST api.example.com/v1/chat" in refused["why"]


def test_entries_written_before_paths_match_exactly_as_they_did():
    policy = {"guards": {"K": {"destinations": ["api.cloudflare.com", ".example.com"]}}}
    verdict = grant.host_allowed("K", "https://api.cloudflare.com/client/v4/accounts", policy)
    assert verdict == {"allowed": True, "why": "is api.cloudflare.com"}
    assert grant.host_allowed("K", "https://deep.api.example.com/x", policy, method="DELETE") == \
        {"allowed": True, "why": "within .example.com"}
    assert not grant.host_allowed("K", "https://evil-example.com/", policy)["allowed"]
    # Stored in the old way, lowercased by the writer of the day, and still read the same.
    legacy = {"guards": {"K": {"destinations": ["api.example.com/"]}}}
    assert not grant.host_allowed("K", "https://api.example.com/v1", legacy, method="GET")["allowed"], \
        "an odd stored entry is never read as wider than it was"


def test_capture_never_widens_a_path_rule_to_its_whole_host():
    import passbook_capture
    policy = _policy("POST api.example.com/v1/chat")
    with pytest.raises(passbook_capture.CaptureError, match="capture cannot match"):
        passbook_capture.allowlist(["K"], policy)
    policy = _policy("POST api.example.com/v1/chat", "other.example.com")
    assert passbook_capture.allowlist(["K"], policy) == {"K": ["other.example.com"]}


# ── risky endpoints ────────────────────────────────────────────────────────


@pytest.mark.parametrize("method, url, said", [
    ("POST", "https://api.openai.com/v1/organization/admin_api_keys", "creates or changes API keys"),
    ("DELETE", "https://api.example.com/v1/API-Keys/k_123", "creates or changes API keys"),
    ("POST", "https://api.stripe.com/v1/transfers", "moves money"),
    ("PUT", "https://api.github.com/repos/a/b/collaborators/someone", "changes members or access"),
    ("POST", "https://api.github.com/repos/a/b/hooks", "changes webhooks or secrets"),
    ("PATCH", "https://api.example.com/v1/secrets/x", "changes webhooks or secrets"),
    ("POST", "https://api.example.com/v1/%61pi_keys", "creates or changes API keys"),
    ("GET", "https://api.example.com/v1/api_keys", ""),
    ("HEAD", "https://api.stripe.com/v1/transfers", ""),
    ("POST", "https://api.openai.com/v1/chat/completions", ""),
    ("POST", "https://api.example.com/v1/keyspace", ""),
])
def test_risky_endpoints(method, url, said):
    assert grant.risky_endpoint(method, url) == said


def test_templates_replace_the_segments_that_name_one_thing():
    assert grant.path_template("/v1/files/file-abc123/content") == "/v1/files/*/content"
    assert grant.path_template("/v1/users/42") == "/v1/users/*"
    assert grant.path_template("/v1/items/0f8fad5b-d9cb-469f-a165-70867728950e/") == "/v1/items/*"
    assert grant.path_template("/v2/chat/completions") == "/v2/chat/completions"
    assert grant.path_template("") == ""
    assert grant.destination_template("https://API.example.com/v1/files/file-abc123?b=2&a=1") == \
        "https://api.example.com/v1/files/*?a=*&b=*"
    assert grant.destination_template("not a url") == ""


# ── the request card, through the broker's own handler ─────────────────────


def _send(root, *entries: str) -> None:
    policy = access.read_policy(root)
    access.set_guard(KEY, policy, destinations=list(entries))
    access.write_policy(policy, root)


def _payload(url: str, method: str = "POST") -> dict:
    return {"op": "proxy", "app": "agent", "url": url, "method": method,
            "headers": {"X-Key": "{{%s}}" % KEY}, "body": {}, "reason": "manage keys"}


def test_a_risky_request_is_asked_even_to_an_allowed_host_and_a_yes_is_never_kept(machine):
    _send(machine["root"], HOST)
    url = f"https://{HOST}/v1/api_keys"
    box, thread = _in_background(machine["root"], _payload(url))
    asked = _waiting()
    assert asked["kind"] == "send" and asked["host"] == HOST
    assert asked["risky"] == "creates or changes API keys"
    assert asked["method"] == "POST" and asked["path"] == "/v1/api_keys" and asked["keeps"] == ""
    assert not machine["sent"]
    assert passbook_broker.resolve(asked["id"], approve=True)["ok"]
    thread.join(timeout=10)
    assert box["answer"]["ok"], box["answer"]
    assert len(machine["sent"]) == 1
    assert _hosts(machine["root"]) == [HOST], "nothing was added to the guard"

    # Asked again the next time: the yes was for that one request.
    box, thread = _in_background(machine["root"], _payload(url))
    again = _waiting()
    assert again["risky"]
    passbook_broker.resolve(again["id"], approve=False)
    thread.join(timeout=10)
    assert not box["answer"]["ok"] and box["answer"]["why"][KEY] == "declined"
    assert len(machine["sent"]) == 1

    # An ordinary request to the same host is not asked at all.
    assert passbook_broker._handle(_payload(f"https://{HOST}/v1/models", "GET"), root=machine["root"])["ok"]


def test_a_risky_request_to_a_new_host_is_let_through_once_and_the_host_is_not_saved(machine):
    url = "https://api.stripe.com/v1/transfers"
    box, thread = _in_background(machine["root"], _payload(url))
    asked = _waiting()
    assert asked["risky"] == "moves money"
    assert passbook_broker.resolve(asked["id"], approve=True)["ok"]
    thread.join(timeout=10)
    assert box["answer"]["ok"], box["answer"]
    assert _hosts(machine["root"]) == []


def test_a_risky_request_does_not_join_an_ordinary_card_for_the_same_host(machine):
    plain, first = _in_background(machine["root"], _payload(f"https://{HOST}/v1/models", "GET"))
    card = _waiting()
    risky, second = _in_background(machine["root"], _payload(f"https://{HOST}/v1/api_keys"))
    import time
    deadline = time.monotonic() + 5
    while len(passbook_broker.pending()) < 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    cards = {item["id"]: item for item in passbook_broker.pending()}
    assert len(cards) == 2, "the risky request has its own card, with its own reason"
    for item in cards.values():
        passbook_broker.resolve(item["id"], approve=False)
    first.join(timeout=10)
    second.join(timeout=10)
    assert card["risky"] == ""


def test_a_yes_for_a_key_decided_by_endpoint_saves_the_endpoint_not_the_host(machine):
    _send(machine["root"], f"GET {HOST}/v1/models")
    url = f"https://{HOST}/v1/files/file-abc123/content"
    box, thread = _in_background(machine["root"], _payload(url))
    asked = _waiting()
    assert asked["keeps"] == f"POST {HOST}/v1/files/*/content"
    assert passbook_broker.resolve(asked["id"], approve=True)["ok"]
    thread.join(timeout=10)
    assert box["answer"]["ok"], box["answer"]
    assert _hosts(machine["root"]) == [f"GET {HOST}/v1/models", f"POST {HOST}/v1/files/*/content"]
    # Another file at the same endpoint goes without asking; another endpoint is still a question.
    assert passbook_broker._handle(_payload(f"https://{HOST}/v1/files/file-def456/content"),
                                   root=machine["root"])["ok"]
    policy = access.read_policy(machine["root"])
    assert not grant.host_allowed(KEY, f"https://{HOST}/v1/batches", policy, method="POST")["allowed"]


def test_a_yes_for_a_key_with_no_entry_for_the_host_saves_the_host_as_before(machine):
    _send(machine["root"], "POST other.example.com/v1")
    box, thread = _in_background(machine["root"], _payload(f"https://{HOST}/v1/files/file-abc123"))
    asked = _waiting()
    assert asked["keys"] == [KEY] and asked["keeps"] == HOST
    passbook_broker.resolve(asked["id"], approve=True)
    thread.join(timeout=10)
    assert box["answer"]["ok"], box["answer"]
    assert HOST in _hosts(machine["root"])


# ── the command line ───────────────────────────────────────────────────────


def test_guard_to_takes_the_new_forms_and_says_what_is_wrong_with_a_bad_one(machine, capsys):
    import passbook_cli
    assert passbook_cli.main(["guard", KEY, "--to", f"POST https://{HOST}/v1/chat/completions"]) == 0
    out = capsys.readouterr().out
    assert f"POST {HOST}/v1/chat/completions" in out
    assert passbook_cli.main(["guard", KEY, "--to", "http://api.example.com"]) == 1
    err = capsys.readouterr().err
    assert "plain http" in err
    assert _hosts(machine["root"]) == [f"POST {HOST}/v1/chat/completions"]
    assert passbook_cli.main(["guard"]) == 0
    assert f"POST {HOST}/v1/chat/completions" in capsys.readouterr().out


# ── a connected app's grants ───────────────────────────────────────────────


RISKY = {"operation": "Make a key", "destination": "https://service.example/v1/api_keys",
         "parameters": {"method": "POST"}}


def test_a_risky_managed_request_is_marked_and_can_only_be_allowed_once(connected):
    request = connected.call("request", operation(**RISKY))
    assert request["state"] == "awaiting-approval"
    assert request["request"]["risky"] == "creates or changes API keys"
    for scope in ("remember", "task", "all-keys"):
        refused = connected.call("challenge", {"requestId": request["request"]["id"], "scope": scope,
                                               "decision": "allow"})
        assert refused["code"] == "risky-once" and "once" in refused["error"], refused
    assert connected.approve(request, "once")["ok"]


def test_a_standing_grant_never_covers_a_risky_request():
    request = {"installationId": "i", "agentId": "a", "workspace": "w", "operation": "POST Make a key",
               "destination": "https://service.example/v1/api_keys", "account": "", "project": "",
               "keys": ["API_KEY"], "taskId": "t", "fingerprint": "f", "risky": "creates or changes API keys"}
    standing = {**{key: request[key] for key in ("installationId", "agentId", "workspace", "operation",
                                                  "destination", "account", "project")},
                "id": "g", "keys": ["API_KEY"], "scope": "remember", "fingerprint": "other", "expiresMs": 0}

    class Rows:
        def __init__(self, rows):
            self.rows = rows

        def all(self, table):
            return list(self.rows) if table == "grant" else []

    assert managed_use._covering_grant(Rows([standing]), request) is None
    once = {**standing, "scope": "once", "fingerprint": "f"}
    assert managed_use._covering_grant(Rows([once]), request) == once
    ordinary = {key: value for key, value in request.items() if key != "risky"}
    assert managed_use._covering_grant(Rows([standing]), ordinary) == standing


def test_a_remembered_grant_covers_the_same_endpoint_for_another_id(connected):
    files = {"operation": "Read file", "destination": "https://service.example/v1/files/file-abc123"}
    assert connected.approve(connected.call("request", operation(**files)), "remember")["ok"]
    with storage.Store(connected.root).transaction() as tx:
        [kept] = tx.all("grant")
        assert kept["destinationRule"] == "https://service.example/v1/files/*"
    other = operation(**{**files, "destination": "https://service.example/v1/files/file-def456"})
    assert connected.call("request", other)["state"] == "ready"
    listing = operation(**{**files, "destination": "https://service.example/v1/files"})
    assert connected.call("request", listing)["state"] == "awaiting-approval"
    deeper = operation(**{**files, "destination": "https://service.example/v1/files/file-def456/content"})
    assert connected.call("request", deeper)["state"] == "awaiting-approval"


def test_a_once_grant_stays_exact(connected):
    files = {"operation": "Read file", "destination": "https://service.example/v1/files/file-abc123"}
    assert connected.approve(connected.call("request", operation(**files)), "once")["ok"]
    with storage.Store(connected.root).transaction() as tx:
        [kept] = tx.all("grant")
        assert "destinationRule" not in kept
    other = operation(**{**files, "destination": "https://service.example/v1/files/file-def456"})
    assert connected.call("request", other)["state"] == "awaiting-approval"


# ── `passbook use`, through the service's own handler ──────────────────────

from test_passbook_use_requests import asked  # noqa: E402,F401


def test_a_risky_passbook_use_runs_once_on_a_yes_and_leaves_the_guard_as_it_was(asked):
    """The key is guarded to another site. A risky request to this one is asked on the card, and the yes is
    held by the service for that request alone: the use runs, the guard is unchanged, and the next one asks."""
    import passbook_broker as service
    policy = access.read_policy(asked.root)
    access.set_guard("API_KEY", policy, destinations=["other.example"])
    access.write_policy(policy, asked.root)
    result, shown = asked.use([("read", True, ""), ("send", True, "")], request=operation(**RISKY), wait=3)
    assert result["ok"] and result["result"]["status"] == 200, result
    # One card (2026-12-14): the request card carries the host question, with why it is asked every time.
    assert [card["kind"] for card in shown] == ["read"]
    assert shown[0]["sends"]["risky"] == "creates or changes API keys" and shown[0]["sends"]["keeps"] == ""
    assert grant.destinations_for("API_KEY", access.read_policy(asked.root)) == ["other.example"]
    assert len(asked.calls) == 1
    assert service._ONCE_SENDS == {}, "the one-time yes was spent by the use it was for"

    again, shown = asked.use([("read", False, "")], request=operation(**RISKY), wait=3)
    assert not again["ok"] and [card["kind"] for card in shown] == ["read"]
    assert len(asked.calls) == 1
