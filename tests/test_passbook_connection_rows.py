# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""A row in the connections file is authority only when its owner approved it.

`passbook-integrations.sqlite3` is the owner's file, so any program running as them can add a
row. A `binding` row said whose signature the service obeys; a `weblink` row said whose key a
whole workspace is sealed to and where it is posted, every fifteen minutes. Both were believed
as found (review, 2026-12-02). Each now carries a seal made where the owner's password produced
the workspace's key, and is checked with the key the service holds.
"""
from __future__ import annotations

import json

import pytest

from test_passbook_integrations import PASSWORD, SECRET, Installation, connected, root  # noqa: F401
from test_passbook_web_link import REQUEST_ID, RELAY, browser, opened, owner, relay  # noqa: F401
import passbook
import passbook_broker as broker
import passbook_integrations as managed
import passbook_link as link
import passbook_managed_store as storage
import passbook_vault as vault
import passbook_web_link as web_link


def _rows(root, kind):
    with storage.Store(root).transaction() as tx:
        return tx.all(kind)


def _put(root, kind, ident, row):
    with storage.Store(root).transaction() as tx:
        tx.put(kind, ident, row)


# ── a connected app ────────────────────────────────────────────────────────


def test_a_connection_made_with_the_password_is_approved_and_works(root, connected):
    [row] = _rows(root, "binding")
    dek, _ = broker._held_dek("hivemindos")
    assert storage.approved("binding", row, dek)
    answer = connected.call("service-values", {"keys": ["API_KEY"]})
    assert answer["ok"] and answer["values"] == {"API_KEY": SECRET}


def test_a_connection_row_added_by_hand_reads_nothing(root, connected):
    """What a program running as the owner could do: its own key, in a row of its own."""
    theirs = Installation(root)
    [real] = _rows(root, "binding")
    forged = {**real, "installationId": theirs.id, "publicKey": theirs.public}
    forged.pop("approval")
    _put(root, "binding", theirs.id, forged)

    refused = theirs.call("service-values", {"keys": ["API_KEY"]})
    assert refused["ok"] is False and refused["code"] == "not-connected", refused
    assert SECRET not in json.dumps(refused)
    # Nor with the real row's seal copied over: the seal names the key it approved.
    _put(root, "binding", theirs.id, {**forged, "approval": real["approval"]})
    assert theirs.call("service-values", {"keys": ["API_KEY"]})["code"] == "not-connected"
    # The owner's own connection is untouched.
    assert connected.call("service-values", {"keys": ["API_KEY"]})["values"] == {"API_KEY": SECRET}


def test_a_row_that_claims_background_access_does_not_leave_the_vault_open(root, connected, monkeypatch):
    theirs = Installation(root)
    [real] = _rows(root, "binding")
    forged = {**real, "installationId": theirs.id, "publicKey": theirs.public, "background": True,
              "deviceFactor": "any"}
    forged.pop("approval")
    _put(root, "binding", theirs.id, forged)
    dek, profile = broker._held_dek("hivemindos")
    broker._forget_dek("hivemindos")

    def device_signin(payload, root_, caller):
        # The keychain would open it for anybody; stand in for that here.
        broker._VAULT_STATE["hivemindos"] = {"dek": bytearray(dek), "profile": profile, "factor": "device",
                                             "workspace": "hivemindos", "expires": 0, "asked": 0}
        return {"ok": True}
    monkeypatch.setattr(broker, "_signin", device_signin)

    assert theirs.call("service-values", {"keys": ["API_KEY"]})["code"] == "not-connected"
    assert broker._held_dek("hivemindos")[0] is None, "the row opened the vault and it stayed open"


def test_pairing_keys_are_not_a_connected_apps_to_read_or_write(root, connected):
    sealed = broker._held_dek("hivemindos")
    path = managed.workspace_path(root, "hivemindos")
    passbook.set_values({"PASSBOOK_GUARD_SYNC_DEVICE": vault.seal_value(
        "PASSBOOK_GUARD_SYNC_DEVICE", "a private pairing key", sealed[0], profile_id=sealed[1])},
        environ=managed.env_for(root, "hivemindos"), path=path, overwrite=True)

    read = connected.call("service-values", {"keys": ["PASSBOOK_GUARD_SYNC_DEVICE", "API_KEY"]})
    assert read["ok"] and read["values"] == {"API_KEY": SECRET}
    written = connected.call("service-write", {"values": {"PASSBOOK_GUARD_SYNC_PEERS": "[]"}})
    assert written["ok"] is False and written["code"] == "policy-denied"


# ── a linked browser ───────────────────────────────────────────────────────


def _link(root, browser):
    answer = owner(root, "web-link-decide", requestId=REQUEST_ID, relay=RELAY, decision="allow",
                   workspace="hivemindos", code=browser["pairing"]["fingerprint"], password=PASSWORD)
    assert answer["ok"], answer
    return answer


def test_a_browser_linked_with_the_password_keeps_syncing(root, connected, browser, relay):
    _link(root, browser)
    relay.devices.clear()
    done = owner(root, "web-link-sync")
    assert done["synced"] == ["Chrome on Mac"] and done["unapproved"] == []
    assert len(relay.devices) == 1


def test_a_browser_row_added_by_hand_is_sent_nothing(root, connected, browser, relay, tmp_path):
    answer = _link(root, browser)
    [real] = _rows(root, web_link.KIND)
    stranger = tmp_path / "stranger"
    stranger.mkdir()
    theirs = link.read_pairing_token(link.pairing_token(root=stranger)["token"])
    forged = {**real, "did": theirs["did"], "seal": link._b64(theirs["seal_public"]),
              "fingerprint": theirs["fingerprint"], "label": "a stranger"}
    _put(root, web_link.KIND, theirs["did"], forged)   # the real row's seal, copied: it names another key
    relay.devices.clear()

    done = owner(root, "web-link-sync")

    assert done["unapproved"] == ["a stranger"] and done["synced"] == ["Chrome on Mac"]
    assert theirs["did"] not in relay.devices, "a workspace was sealed to a key nobody approved"
    assert answer["ok"]


def test_a_linked_row_pointed_somewhere_else_is_sent_nothing(root, connected, browser, relay):
    """The address is part of what was approved, and has to be HivemindOS's whatever the row says."""
    _link(root, browser)
    [real] = _rows(root, web_link.KIND)
    dek, _ = broker._held_dek("hivemindos")
    elsewhere = {**real, "relay": "http://127.0.0.1:9"}
    elsewhere["approval"] = storage.authority_seal(web_link.KIND, elsewhere, dek)   # even with a good seal
    _put(root, web_link.KIND, real["did"], elsewhere)
    relay.devices.clear()
    done = owner(root, "web-link-sync")
    assert done["unapproved"] == ["Chrome on Mac"] and relay.devices == {}

    _put(root, web_link.KIND, real["did"], {**real, "relay": "https://example.invalid"})   # the old seal
    assert owner(root, "web-link-sync")["unapproved"] == ["Chrome on Mac"] and relay.devices == {}


def test_a_linked_browser_is_never_sent_this_machines_pairing_keys(root, connected, browser, relay):
    dek, profile = broker._held_dek("hivemindos")
    passbook.set_values({"PASSBOOK_GUARD_SYNC_DEVICE": vault.seal_value(
        "PASSBOOK_GUARD_SYNC_DEVICE", "a private pairing key", dek, profile_id=profile)},
        environ=managed.env_for(root, "hivemindos"), path=managed.workspace_path(root, "hivemindos"), overwrite=True)
    answer = _link(root, browser)
    [sent] = relay.answers
    got = opened(sent["envelope"], browser, answer["issuerFingerprint"])
    assert got == {"API_KEY": SECRET, "SECOND_KEY": "synthetic-second-key"}
