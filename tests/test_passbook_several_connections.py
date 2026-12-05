# SPDX-License-Identifier: Apache-2.0
"""One app connected to several workspaces, and a workspace given "the same password as" another.

Liam, 2026-12-06: "what if i want to connect more than 1 passbook workspace to hivemindos?", and of a workspace with
no password of its own: "ask for a password mandatory with the option to use same password as another account
(would require signing in with that account's password obv)".
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import passbook
import passbook_broker as broker
import passbook_integrations as managed
import passbook_managed_store as storage
import passbook_vault as vault
from test_passbook_integrations import PASSWORD, Installation, root  # noqa: F401  (root is a fixture)

SHORT_OLD_PASSWORD = "old-pass"  # older than the 12-character rule: it must still be accepted where it is proven


def _plain_workspace(home: Path, workspace: str, label: str, values: dict[str, str]) -> None:
    """A workspace made the old way: registered, keys on disk, no password of its own."""
    managed._register_workspace(home, workspace, label, isolated=True)
    passbook.set_values(values, environ=managed.env_for(home, workspace))
    assert not vault.active_profile_id(root=managed.workspace_path(home, workspace).parent)


def _values(app: Installation, keys: list[str], connection: str = "") -> dict:
    body = {"keys": keys, "reason": "test"}
    if connection:
        body["connection"] = connection
    return app.call("service-values", body)


def test_a_second_workspace_connects_beside_the_first(root):
    app = Installation(root)
    assert app.connect()["ok"]
    assert broker._seal_values({"values": {"FIRST_KEY": "synthetic-first"}, "workspace": "hivemindos"}, root, None)["ok"]
    _plain_workspace(root, "client", "Client", {"CLIENT_KEY": "synthetic-client"})

    second = app.connect(workspace="client", createWorkspace=False, password="client-password-long-enough")
    assert second["ok"], second
    with storage.Store(root).transaction() as tx:
        rows = storage.bindings_of(tx, app.id)
        assert [row["workspace"] for row in rows] == ["hivemindos", "client"]
        assert tx.get("binding", app.id)["workspace"] == "hivemindos"  # the first connection kept its record

    state = app.call("state")
    assert state["binding"]["workspace"] == "hivemindos"
    assert {row["workspace"] for row in state["connections"]} == {"hivemindos", "client"}
    assert app.call("state", {"connection": "client"})["binding"]["workspace"] == "client"

    first_values = _values(app, ["FIRST_KEY", "CLIENT_KEY"])
    assert first_values["ok"], first_values
    assert first_values["values"].get("FIRST_KEY") == "synthetic-first"
    assert "CLIENT_KEY" not in first_values["values"]
    client_values = _values(app, ["FIRST_KEY", "CLIENT_KEY"], "client")
    assert client_values["ok"], client_values
    assert client_values["values"].get("CLIENT_KEY") == "synthetic-client"
    assert "FIRST_KEY" not in client_values["values"]


def test_disconnecting_one_workspace_leaves_the_other(root):
    app = Installation(root)
    assert app.connect()["ok"]
    _plain_workspace(root, "client", "Client", {"CLIENT_KEY": "synthetic-client"})
    assert app.connect(workspace="client", createWorkspace=False, password="client-password-long-enough")["ok"]

    assert app.call("revoke", {"disconnect": True, "connection": "client"})["ok"]
    assert app.call("state", {"connection": "client"})["code"] == "not-connected"
    assert app.call("state")["binding"]["workspace"] == "hivemindos"
    assert [row["workspace"] for row in app.call("state")["connections"]] == ["hivemindos"]

    # Connecting it again makes a fresh connection there; the first one is untouched throughout.
    assert app.connect(workspace="client", createWorkspace=False, password="client-password-long-enough")["ok"]
    assert {row["workspace"] for row in app.call("state")["connections"]} == {"hivemindos", "client"}


def test_a_request_naming_a_workspace_the_app_never_connected_is_refused(root):
    app = Installation(root)
    assert app.connect()["ok"]
    _plain_workspace(root, "client", "Client", {"CLIENT_KEY": "synthetic-client"})
    answer = _values(app, ["CLIENT_KEY"], "client")
    assert not answer["ok"] and answer["code"] == "not-connected"


def test_same_password_as_another_workspace_needs_that_password(root):
    app = Installation(root)
    assert app.connect()["ok"]  # makes "hivemindos" with PASSWORD
    _plain_workspace(root, "client", "Client", {"CLIENT_KEY": "synthetic-client"})

    wrong = app.connect(workspace="client", createWorkspace=False, password="not-the-hivemindos-password", sameAs="hivemindos")
    assert not wrong["ok"] and wrong["code"] == "authentication-failed"
    assert not vault.active_profile_id(root=managed.workspace_path(root, "client").parent)

    right = app.connect(workspace="client", createWorkspace=False, password=PASSWORD, sameAs="hivemindos")
    assert right["ok"], right
    client_root = managed.workspace_path(root, "client").parent
    hive_root = managed.workspace_path(root, "hivemindos").parent
    assert vault.password_opens(PASSWORD, root=client_root)
    # Two locks that share a password, not one: each workspace has its own profile and its own data key.
    assert vault.active_profile_id(root=client_root) != vault.active_profile_id(root=hive_root)


def test_same_password_as_accepts_an_older_short_password_it_proves(root):
    # A workspace locked before the 12-character rule.
    _plain_workspace(root, "personal", "Personal", {"PERSONAL_KEY": "synthetic-personal"})
    personal_root = managed.workspace_path(root, "personal").parent
    vault.create_profile("Owner", password=SHORT_OLD_PASSWORD, root=personal_root, make_active=True, proven=True)
    _plain_workspace(root, "client", "Client", {"CLIENT_KEY": "synthetic-client"})

    app = Installation(root)
    made = app.connect(workspace="client", createWorkspace=False, password=SHORT_OLD_PASSWORD, sameAs="personal")
    assert made["ok"], made
    # A new password that short is still refused when nothing proves it.
    _plain_workspace(root, "other", "Other", {"OTHER_KEY": "synthetic-other"})
    fresh = app.connect(workspace="other", createWorkspace=False, password=SHORT_OLD_PASSWORD)
    assert not fresh["ok"] and fresh["code"] == "authentication-required"


def test_same_as_cannot_name_the_workspace_itself_or_one_that_does_not_exist(root):
    _plain_workspace(root, "client", "Client", {"CLIENT_KEY": "synthetic-client"})
    app = Installation(root)
    for same_as in ("client", "nowhere"):
        answer = app.connect(workspace="client", createWorkspace=False, password=PASSWORD, sameAs=same_as)
        assert not answer["ok"] and answer["code"] == "authentication-required", (same_as, answer)


def test_every_signed_action_accepts_the_connection_it_names(root):
    """`connection` picks the binding and is then taken out of the body, so the actions that check their own fields
    (device transfer, leases) take a request for a second workspace as they take one for the first."""
    app = Installation(root)
    assert app.connect()["ok"]
    _plain_workspace(root, "client", "Client", {"CLIENT_KEY": "synthetic-client"})
    assert app.connect(workspace="client", createWorkspace=False, password="client-password-long-enough")["ok"]
    for action in ("peer-leases", "credential-names"):
        answer = app.call(action, {"connection": "client"})
        assert answer["ok"], (action, answer)
    paused = app.call("pause", {"paused": True, "connection": "client"})
    assert paused["ok"] and paused["binding"]["workspace"] == "client" and paused["binding"]["paused"]
    assert not app.call("state")["binding"].get("paused")  # the first connection is untouched


def test_once_the_first_connection_is_gone_the_next_answers_for_it(root):
    """A host that names no workspace keeps working when the owner disconnects the first one and keeps another."""
    app = Installation(root)
    assert app.connect()["ok"]
    _plain_workspace(root, "client", "Client", {"CLIENT_KEY": "synthetic-client"})
    assert app.connect(workspace="client", createWorkspace=False, password="client-password-long-enough")["ok"]
    assert app.call("revoke", {"disconnect": True})["ok"]  # the first, hivemindos
    state = app.call("state")
    assert state["ok"] and state["binding"]["workspace"] == "client", state
    assert [row["workspace"] for row in state["connections"]] == ["client"]
    assert _values(app, ["CLIENT_KEY"])["values"].get("CLIENT_KEY") == "synthetic-client"
    # Connecting the first workspace again takes its old record back and becomes the first again.
    assert app.connect(password=PASSWORD)["ok"]
    assert app.call("state")["binding"]["workspace"] == "hivemindos"
