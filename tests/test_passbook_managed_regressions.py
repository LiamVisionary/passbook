# SPDX-License-Identifier: Apache-2.0
"""Regressions found through the managed setup and credential-use paths."""
from argparse import Namespace
import json
from pathlib import Path
import sys

import pytest

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "src"), str(Path(__file__).resolve().parent)]
from test_passbook_integrations import Installation
import passbook
import passbook_access as access
import passbook_broker as broker
import passbook_connect as connection
import passbook_integrations as managed
import passbook_keystore as keystore
import passbook_managed_store as storage
import passbook_stamp
import passbook_vault as vault


def connect_args(**overrides):
    return Namespace(**{"app": "hivemindos", "identity_env": "SYNTHETIC_HOST_IDENTITY", "json": True,
                        "workspace": "unselected-workspace", "name": "HivemindOS", "non_interactive": False,
                        "no_background": False, **overrides})


def locked_binding(background=False):
    return {"ok": True, "state": "locked", "binding": {
        "app": "hivemindos", "name": "HivemindOS", "workspace": "selected-workspace", "background": background}}


@pytest.mark.parametrize("interactive_flag,is_tty", [(True, True), (False, False)])
def test_headless_reconnect_reports_locked_and_never_claims_keys_are_ready(monkeypatch, capsys, interactive_flag, is_tty):
    monkeypatch.setenv("SYNTHETIC_HOST_IDENTITY", "synthetic-test-host-identity-only-542")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: is_tty)
    seen = []
    monkeypatch.setattr(connection, "exchange", lambda envelope: seen.append(envelope) or locked_binding())
    monkeypatch.setattr(connection, "hidden_input", lambda *_: pytest.fail("headless password prompt"))
    assert connection.connect(connect_args(non_interactive=interactive_flag)) == 1
    output = capsys.readouterr()
    result = json.loads(output.out)
    assert result["code"] == "locked" and result["state"] == "locked" and not result["ok"]
    assert "ready to use" not in output.out + output.err
    assert [item["action"] for item in seen] == ["state"]


@pytest.mark.parametrize("background", [False, True])
def test_interactive_reconnect_unlocks_existing_binding_once_and_preserves_background_choice(monkeypatch, capsys, background):
    monkeypatch.setenv("SYNTHETIC_HOST_IDENTITY", "synthetic-test-host-identity-only-542")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(keystore, "available", lambda: True)
    prompts, seen = [], []
    monkeypatch.setattr(connection, "hidden_input", lambda prompt: prompts.append(prompt) or "synthetic-unlock-password")
    def exchange(envelope):
        seen.append(envelope)
        if envelope["action"] == "state":
            return locked_binding(background)
        assert envelope["action"] == "connect"
        return {**locked_binding(background), "state": "ready"}
    monkeypatch.setattr(connection, "exchange", exchange)
    assert connection.connect(connect_args()) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "ready"
    assert len(prompts) == 1 and [item["action"] for item in seen] == ["state", "connect"]
    body = seen[-1]["body"]
    assert body["workspace"] == "selected-workspace" and body["createWorkspace"] is False
    assert body["password"] == "synthetic-unlock-password" and body["background"] is background


@pytest.fixture
def root(tmp_path, monkeypatch):
    home = tmp_path / "hive"
    for name in ("HIVE_HOME", "HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    for name in ("HIVE_WORKSPACE", "HIVE_WORKSPACE_ID", "HIVE_ENV_FILES", "APP_SANDBOX_CONTAINER_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PASSBOOK_NO_NOTIFY", "1")
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    broker._forget_dek()
    yield home
    broker._forget_dek()


@pytest.fixture
def device_keys(monkeypatch):
    held = {}
    monkeypatch.setattr(keystore, "available", lambda: True)
    def store(name, value):
        held[name] = value
        return {"ok": True, "backend": "synthetic-memory"}
    monkeypatch.setattr(keystore, "store", store)
    monkeypatch.setattr(keystore, "fetch", held.get)
    monkeypatch.setattr(keystore, "forget", lambda name: held.pop(name, None))
    return held


@pytest.mark.parametrize("damage", ["removed-factor", "missing-device-key"])
def test_owner_reconnect_repairs_its_missing_background_factor_without_borrowing_another(root, device_keys, damage):
    app, other = Installation(root), Installation(root)
    assert app.connect(background=True)["ok"] and other.connect(background=True)["ok"]
    with storage.Store(root).transaction() as tx:
        first, second = tx.get("binding", app.id), tx.get("binding", other.id)
    target = managed.workspace_path(root, "hivemindos").parent
    other_key = f"passbook-vault-{second['profile']}-{second['deviceFactor']}"
    original_other_key = device_keys[other_key]
    if damage == "removed-factor":
        vault.remove_factor(first["profile"], first["deviceFactor"], root=target)
    else:
        device_keys.pop(f"passbook-vault-{first['profile']}-{first['deviceFactor']}")
    broker._forget_dek()
    assert app.call("state")["state"] == "locked", "another binding's device factor must not unlock this one"
    assert app.connect(background=True)["state"] == "ready"
    with storage.Store(root).transaction() as tx:
        repaired = tx.get("binding", app.id)
        unchanged = tx.get("binding", other.id)
    assert repaired["deviceFactor"] != first["deviceFactor"]
    assert unchanged == second and device_keys[other_key] == original_other_key
    broker._forget_dek()
    assert app.call("state")["state"] == "ready", "reconnect must survive losing the broker's in-memory key"


def test_a_sealed_skip_name_is_still_sensitive_even_when_another_workspace_has_public_config(root):
    app = Installation(root)
    assert app.connect()["ok"]
    passbook.set_values({"NEXT_PUBLIC_SYNTHETIC": "synthetic-public-config"},
                        path=root / ".env", environ=managed.env_for(root, "main"))
    assert app.call("service-write", {"values": {"NEXT_PUBLIC_SYNTHETIC": "synthetic-protected-value"}})["ok"]
    result = app.call("credential-names")
    assert "NEXT_PUBLIC_SYNTHETIC" in result["credentialNames"]
    assert "NEXT_PUBLIC_SYNTHETIC" not in result["configurationNames"]
    assert "synthetic-protected-value" not in json.dumps(result)


def test_service_remove_preserves_other_workspace_value_and_routes_names_only_receipt(root):
    app = Installation(root)
    assert app.connect()["ok"]
    passbook.set_values({"REMOVE_SYNTHETIC": "synthetic-main-value"},
                        path=root / ".env", environ=managed.env_for(root, "main"))
    assert app.call("service-write", {"values": {"REMOVE_SYNTHETIC": "synthetic-bound-value"}})["ok"]
    result = app.call("service-remove", {"keys": ["REMOVE_SYNTHETIC"]})
    assert result["ok"] and result["removed"] == ["REMOVE_SYNTHETIC"]
    assert "REMOVE_SYNTHETIC" in passbook.parse_env_text((root / ".env").read_text())
    assert "REMOVE_SYNTHETIC" not in passbook.parse_env_text(managed.workspace_path(root, "hivemindos").read_text())
    rows = [json.loads(line) for line in passbook_stamp.proof_path(root).read_text().splitlines()]
    removed = [row for row in rows if row["op"] == "remove" and row["keys"] == ["REMOVE_SYNTHETIC"]]
    assert len(removed) == 1 and removed[0]["workspace"] == "hivemindos"
    assert "synthetic-bound-value" not in json.dumps(rows)


@pytest.fixture
def inherited_managed_main(root):
    app = Installation(root)
    assert app.connect(workspace="main")["ok"]
    assert app.call("service-write", {"values": {
        "MANAGED_ONLY": "synthetic-managed-main", "LOCAL_OVERRIDE": "synthetic-managed-original"}})["ok"]
    manifest = passbook.workspace_manifest()
    manifest["workspaces"].append({"id": "legacy", "inherit": True})
    (root / "workspaces.json").write_text(json.dumps(manifest))
    passbook.set_values({"LOCAL_ONLY": "synthetic-local-only", "LOCAL_OVERRIDE": "synthetic-local-override"},
                        workspace_id="legacy")
    policy = access.read_policy(root)
    policy["reads"] = "open"
    access.write_policy(policy, root)
    return app


@pytest.fixture
def owner(monkeypatch):
    """The owner's answer on the request card, and every key it was asked about.

    A key of a store connected to an app used to be refused before anyone was asked. Since 1.10.86 it is asked
    about, and only its owner's own answer opens it (Liam, 2026-12-14 and 2026-12-18)."""
    class Owner:
        says = "deny"
        asked: list[list[str]] = []

    def queue(app, keys, reason, *args, **kwargs):
        Owner.asked.append(sorted(keys))
        return "synthetic-request", None

    Owner.asked = []
    monkeypatch.setattr(broker, "_queue", queue)
    monkeypatch.setattr(broker, "_await_decision", lambda request_id, event: Owner.says)
    return Owner


@pytest.mark.parametrize("disconnected", [False, True])
def test_legacy_reads_ask_the_owner_for_an_inherited_managed_key_and_keep_local_values(
        root, inherited_managed_main, owner, disconnected):
    app = inherited_managed_main
    if disconnected:
        assert app.call("revoke", {"disconnect": True})["ok"]
    result = broker._handle({"op": "request", "workspace": "legacy", "app": "legacy-reader",
                            "keys": ["MANAGED_ONLY", "LOCAL_ONLY", "LOCAL_OVERRIDE"]}, root)
    assert owner.asked == [["MANAGED_ONLY"]]
    assert result["granted"] == {"LOCAL_ONLY": "synthetic-local-only", "LOCAL_OVERRIDE": "synthetic-local-override"}
    assert result["denied"] == ["MANAGED_ONLY"] and result["why"]["MANAGED_ONLY"] == "declined"
    direct = broker._handle({"op": "request", "workspace": "main", "keys": ["MANAGED_ONLY"]}, root)
    assert not direct["granted"] and direct["denied"] == ["MANAGED_ONLY"] and owner.asked[-1] == ["MANAGED_ONLY"]
    alias = broker._handle({"op": "request", "workspace": "unregistered-alias", "keys": ["MANAGED_ONLY"]}, root)
    assert alias["denied"] == ["MANAGED_ONLY"] and not alias["granted"]


def test_a_standing_rule_is_not_the_owners_answer_for_a_managed_key(root, inherited_managed_main, owner):
    policy = access.read_policy(root)
    policy["default"] = "allow"
    access.write_policy(policy, root)
    result = broker._handle({"op": "request", "workspace": "legacy", "app": "legacy-reader",
                            "keys": ["MANAGED_ONLY", "LOCAL_ONLY"]}, root)
    assert owner.asked == [["MANAGED_ONLY"]]
    assert result["granted"] == {"LOCAL_ONLY": "synthetic-local-only"}


def test_passbook_own_app_reads_a_managed_key_without_a_card_and_an_agent_is_still_asked(
        root, inherited_managed_main, owner, monkeypatch):
    """Liam, 2026-12-18: Balances asking him for 46 keys "looks like a hacker could be asking for that"."""
    import passbook_lineage
    import passbook_peer
    app_pid, cli_pid = 4242, 4343
    monkeypatch.setattr(passbook_lineage, "table", lambda: {cli_pid: app_pid, app_pid: 1})
    monkeypatch.setattr(passbook_peer, "satisfies",
                        lambda pid, requirement: pid == app_pid if requirement == passbook_peer.PASSBOOK_APP else False)
    policy = access.read_policy(root)
    policy["default"] = "allow"
    access.write_policy(policy, root)
    own = broker._handle({"op": "request", "workspace": "legacy", "app": "passbook-app",
                          "reason": "read service balances", "keys": ["MANAGED_ONLY"]}, root, caller={"pid": cli_pid})
    assert owner.asked == [] and own["granted"] == {"MANAGED_ONLY": "synthetic-managed-main"}
    elsewhere = broker._handle({"op": "request", "workspace": "legacy", "app": "passbook-app",
                                "keys": ["MANAGED_ONLY"]}, root, caller={"pid": 999})
    assert owner.asked == [["MANAGED_ONLY"]] and not elsewhere["granted"], "the name alone proves nothing"
    agent = broker._handle({"op": "request", "workspace": "legacy", "app": "passbook-app", "agent": "claude-code",
                            "keys": ["MANAGED_ONLY"]}, root, caller={"pid": cli_pid})
    assert owner.asked[-1] == ["MANAGED_ONLY"] and not agent["granted"], "an agent is asked wherever it runs"


@pytest.mark.parametrize("operation", ["request", "spawn"])
def test_a_busy_mac_cannot_make_passbook_ask_about_one_of_its_own_keys(
        root, inherited_managed_main, owner, monkeypatch, operation):
    """2027-01-01: the process list took 51 seconds for one key of 47, came back empty, and PassBook put up
    "passbook-app wants to use this key" for that one. Who is asking is settled once for a request."""
    import passbook_lineage
    import passbook_peer
    app_pid, cli_pid, looked = 4242, 4343, []

    def table():
        looked.append(1)
        return {cli_pid: app_pid, app_pid: 1} if len(looked) == 1 else {}  # every later look runs out of time

    monkeypatch.setattr(passbook_lineage, "table", table)
    monkeypatch.setattr(passbook_peer, "satisfies",
                        lambda pid, requirement: pid == app_pid if requirement == passbook_peer.PASSBOOK_APP else False)
    monkeypatch.setattr(broker, "_managed_owned_names", lambda workspace, root: {"MANAGED_ONLY", "LOCAL_ONLY"})
    result = broker._handle({"op": operation, "workspace": "legacy", "app": "passbook-app",
                             "reason": "read service balances", "keys": ["MANAGED_ONLY", "LOCAL_ONLY"],
                             "command": [sys.executable, "-c", "pass"]}, root, caller={"pid": cli_pid})
    assert owner.asked == [] and result["denied"] == []
    assert len(looked) == 1, "one request is one process: it is looked up once"


@pytest.mark.parametrize("connected", [True, False])
def test_what_the_signed_hivemindos_app_starts_is_linked_and_its_agents_are_still_asked(
        root, inherited_managed_main, owner, monkeypatch, connected):
    """Liam, 2026-12-18: Hive infra "should be more like linked, same way kind of like how linked devices and
    linked agents works". The connected HivemindOS app is that link: what it starts reads without a card."""
    import passbook_lineage
    import passbook_peer
    app_pid, job_pid = 5151, 5252
    monkeypatch.setattr(passbook_lineage, "table", lambda: {job_pid: app_pid, app_pid: 1})
    monkeypatch.setattr(passbook_peer, "satisfies",
                        lambda pid, requirement: pid == app_pid if requirement == passbook_peer.HIVEMINDOS_APP else False)
    if not connected:
        with storage.Store(root).transaction() as tx:
            for binding in tx.all("binding"):
                binding["paused"] = True
                storage.put_binding(tx, binding)
    policy = access.read_policy(root)
    policy["default"] = "allow"
    access.write_policy(policy, root)
    job = broker._handle({"op": "request", "workspace": "legacy", "app": "hive-brain",
                          "reason": "memory recall", "keys": ["MANAGED_ONLY"]}, root, caller={"pid": job_pid})
    if connected:
        assert owner.asked == [] and job["granted"] == {"MANAGED_ONLY": "synthetic-managed-main"}
    else:
        assert owner.asked == [["MANAGED_ONLY"]] and not job["granted"], "a paused link links nothing"
    owner.asked.clear()
    agent = broker._handle({"op": "request", "workspace": "legacy", "app": "hive-brain", "agent": "scout",
                            "keys": ["MANAGED_ONLY"]}, root, caller={"pid": job_pid})
    assert owner.asked == [["MANAGED_ONLY"]] and not agent["granted"], "an agent the app runs is asked"
    owner.asked.clear()
    stranger = broker._handle({"op": "request", "workspace": "legacy", "app": "hive-brain",
                               "keys": ["MANAGED_ONLY"]}, root, caller={"pid": 999})
    assert owner.asked == [["MANAGED_ONLY"]] and not stranger["granted"], "the name hive-brain proves nothing"


def test_a_run_that_names_no_keys_leaves_out_what_needs_an_answer_and_shows_no_card(
        root, inherited_managed_main, owner):
    """Liam, 2026-12-18: hive-env-run "is also asking me for all of my keys". A run with no --only asked for the
    whole store on one card (659 keys for the collector). It now gets what needs no answer, and asks nobody."""
    result = broker._handle({"op": "spawn", "workspace": "legacy", "app": "hive-env-run", "named": False,
        "keys": ["MANAGED_ONLY", "LOCAL_ONLY"],
        "command": [sys.executable, "-c", "import os; print(bool(os.environ.get('MANAGED_ONLY')), "
                    "os.environ.get('LOCAL_ONLY') == 'synthetic-local-only')"]}, root)
    assert owner.asked == []
    assert result["ok"] and result["stdout"].strip() == "False True"
    assert result["denied"] == ["MANAGED_ONLY"] and result["why"]["MANAGED_ONLY"] == broker.UNNAMED_WHY
    named = broker._handle({"op": "spawn", "workspace": "legacy", "app": "hive-env-run",
        "keys": ["MANAGED_ONLY"], "command": [sys.executable, "-c", "pass"]}, root)
    assert owner.asked == [["MANAGED_ONLY"]] and named["denied"] == ["MANAGED_ONLY"], "named, it is asked"


@pytest.mark.parametrize("says", ["deny", "approve"])
def test_legacy_spawn_receives_an_inherited_managed_value_only_on_the_owners_yes(
        root, inherited_managed_main, owner, says):
    owner.says = says
    result = broker._handle({"op": "spawn", "workspace": "legacy", "app": "legacy-runner",
        "keys": ["MANAGED_ONLY", "LOCAL_ONLY", "LOCAL_OVERRIDE"],
        "command": [sys.executable, "-c", "import os; print('managed' if os.environ.get('MANAGED_ONLY') == "
                    "'synthetic-managed-main' else 'protected' if not os.environ.get('MANAGED_ONLY') "
                    "and os.environ.get('LOCAL_ONLY') == 'synthetic-local-only' "
                    "and os.environ.get('LOCAL_OVERRIDE') == 'synthetic-local-override' else 'wrong')"]}, root)
    assert owner.asked == [["MANAGED_ONLY"]]
    assert result["ok"] and result["missing"] == []
    if says == "approve":
        assert result["stdout"].strip() == "managed" and not result.get("denied")
    else:
        assert result["stdout"].strip() == "protected" and result["denied"] == ["MANAGED_ONLY"]


def test_check_of_a_managed_key_says_its_owner_is_asked_and_asks_nobody(
        root, inherited_managed_main, owner, monkeypatch, capsys):
    import passbook_cli as cli

    monkeypatch.setattr(broker, "_ask", lambda payload, **kwargs: broker._handle(payload, root))
    monkeypatch.setenv("HIVE_WORKSPACE", "main")
    assert cli.main(["check", "MANAGED_ONLY"]) == 0
    output = capsys.readouterr()
    assert "its owner is asked before each use" in output.out
    assert "verified connection" not in output.out + output.err and "passbook signin" not in output.err
    assert owner.asked == []


@pytest.mark.parametrize("workspace", ["main", "legacy"])
def test_push_of_a_managed_key_asks_its_owner_and_stops_on_a_no(
        root, inherited_managed_main, owner, monkeypatch, capsys, workspace):
    import passbook_cli as cli
    import passbook_services as services

    monkeypatch.setenv("HIVE_WORKSPACE", "main")
    monkeypatch.delenv("PASSBOOK_GRANT", raising=False)
    monkeypatch.setattr(passbook, "_UNSEALER", None)
    monkeypatch.setattr(broker, "_OWNER_SAID", {})
    monkeypatch.setattr(broker, "_ask", lambda payload, **kwargs: broker._handle(payload, root))
    monkeypatch.setattr(broker, "spawn_streaming", lambda *a, **k: pytest.fail("retried a refusal"))
    monkeypatch.setattr(services, "write", lambda *a: pytest.fail("recorded a refused push"))
    monkeypatch.setattr(cli, "_run_service_updates", lambda *a: pytest.fail("ran a refused push"))
    assert cli.main(["signin"]) == 0
    assert "Already signed in" in capsys.readouterr().out
    monkeypatch.setenv("HIVE_WORKSPACE", workspace)
    assert cli.main(["push", "MANAGED_ONLY", "--to", "wrangler:edge"]) == 1
    output = capsys.readouterr()
    assert owner.asked and owner.asked[-1] == ["MANAGED_ONLY"]
    assert "did not allow" in output.err and "MANAGED_ONLY" in output.err
    assert "passbook signin" not in output.err and "vault is shut" not in output.err
    assert "synthetic-managed-main" not in output.out + output.err


@pytest.mark.parametrize("says", ["deny", "approve"])
def test_legacy_proxy_of_an_inherited_managed_key_waits_for_the_owner(
        root, inherited_managed_main, owner, monkeypatch, says):
    import passbook_grant
    owner.says = says
    policy = access.read_policy(root)
    policy["guards"] = {"MANAGED_ONLY": {"destinations": ["service.example"]}}
    access.write_policy(policy, root)
    sent = []
    monkeypatch.setattr(passbook_grant, "proxy", lambda params, values, *args, **kwargs:
                        sent.append(dict(values)) or {"ok": True, "status": 200, "body": ""})
    result = broker._handle({"op": "proxy", "workspace": "legacy", "app": "legacy-proxy",
                            "url": "https://service.example/account",
                            "headers": {"Authorization": "Bearer {{MANAGED_ONLY}}"}}, root)
    assert owner.asked and owner.asked[0] == ["MANAGED_ONLY"]
    if says == "approve":
        assert sent == [{"MANAGED_ONLY": "synthetic-managed-main"}]
    else:
        assert not sent and not result["ok"] and result["denied"] == ["MANAGED_ONLY"]


def test_plaintext_resolver_skips_managed_sources_even_without_caller_filter(root, inherited_managed_main):
    assert broker._resolve_values(["MANAGED_ONLY", "LOCAL_ONLY", "LOCAL_OVERRIDE"], workspace="legacy", root=root) == {
        "LOCAL_ONLY": "synthetic-local-only", "LOCAL_OVERRIDE": "synthetic-local-override"}


def test_alias_of_the_same_managed_file_cannot_reopen_plaintext_access(root, inherited_managed_main, device_keys, owner):
    assert inherited_managed_main.connect(workspace="main", background=True)["ok"]
    manifest = passbook.workspace_manifest()
    manifest["workspaces"].append({"id": "alias", "inherit": False, "envPath": str(root / ".env")})
    (root / "workspaces.json").write_text(json.dumps(manifest))
    # Opening the same vault under another display ID must not change ownership.
    assert broker._handle({"op": "signin", "workspace": "alias", "device": True}, root)["ok"]
    result = broker._handle({"op": "request", "workspace": "alias", "keys": ["MANAGED_ONLY"]}, root)
    assert not result["granted"] and result["denied"] == ["MANAGED_ONLY"]
    assert broker._resolve_values(["MANAGED_ONLY"], workspace="alias", root=root) == {}


def test_credential_names_lists_every_workspace_store_by_name_only(root):
    app = Installation(root)
    assert app.connect()["ok"]
    passbook.set_values({"MAIN_ONLY_SYNTHETIC": "synthetic-main-value"},
                        path=root / ".env", environ=managed.env_for(root, "main"))
    assert app.call("service-write", {"values": {"BOUND_ONLY_SYNTHETIC": "synthetic-bound-value"}})["ok"]
    stores = {row["id"]: row for row in app.call("credential-names")["workspaceStores"]}
    assert "MAIN_ONLY_SYNTHETIC" in stores["main"]["credentialNames"]
    assert "BOUND_ONLY_SYNTHETIC" not in stores["main"]["credentialNames"]
    assert stores["hivemindos"]["credentialNames"] == ["BOUND_ONLY_SYNTHETIC"]
    assert stores["hivemindos"]["connected"] and not stores["main"]["connected"]
    assert all(isinstance(row["name"], str) and row["name"] for row in stores.values())
    assert "synthetic-main-value" not in json.dumps(stores) and "synthetic-bound-value" not in json.dumps(stores)
