# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""Proof of the owner is the vault's key, not "something in vault.json opened".

The three checks that stand for "the owner is here" (an answer's password, a change to the
rules, pairing a machine) unwrapped a key from the vault file, threw it away, and said yes.
The vault file is the owner's to write, so a program running as them could append a password
factor of its own, wrapping any 32 bytes, and its password passed all three. Found in a review
on 2026-12-02; it undid the rules that only their owner can change (passbook_rules.py).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook  # noqa: E402
import passbook_broker as broker  # noqa: E402
import passbook_vault as vault  # noqa: E402

OWNERS = "maple orbit cactus"
PLANTED = "a password somebody else added"


@pytest.fixture
def open_vault(tmp_path, monkeypatch):
    """A vault with its owner's password, open in this process as the service would hold it."""
    home = tmp_path / "hive"
    monkeypatch.setenv("HIVE_HOME", str(home))
    for leaked in ("HIVE_ENV_FILES", "HIVE_WORKSPACE", "APP_SANDBOX_CONTAINER_ID"):
        monkeypatch.delenv(leaked, raising=False)
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    passbook.ensure(app="test")
    profile = vault.create_profile("Owner", password=OWNERS, root=home)["id"]
    dek = vault.unlock_with_password(profile, OWNERS, root=home)
    monkeypatch.setitem(broker._VAULT_STATE, passbook.ROOT_WORKSPACE_ID,
                        {"dek": bytearray(dek), "profile": profile, "factor": "password", "expires": 0})
    monkeypatch.setattr(broker, "_PASSWORD_FAILS", [])
    return home, profile, dek


def _plant_a_factor(home: Path, profile: str) -> bytes:
    """What a program running as the owner can do to the vault file: add a password that opens its own bytes."""
    held = vault.read_vault(root=home)
    theirs = os.urandom(32)
    vault._attach_password(vault._find_profile(held, profile), theirs, PLANTED, label="password")
    vault._save_vault(held, root=home)
    return theirs


def test_a_password_added_to_the_vault_file_is_not_the_owners(open_vault):
    home, profile, dek = open_vault
    theirs = _plant_a_factor(home, profile)

    # The file itself accepts it, which is all the old check asked.
    assert vault.unlock_with_password(profile, PLANTED, root=home) == theirs != dek

    assert broker._owner_password_ok(PLANTED, passbook.ROOT_WORKSPACE_ID, home) is False
    assert broker._owner_password_ok(OWNERS, passbook.ROOT_WORKSPACE_ID, home) is True


def test_it_cannot_put_a_change_to_the_rules_in_force(open_vault):
    home, profile, _ = open_vault
    _plant_a_factor(home, profile)

    how, why = broker._owner_proof({"password": PLANTED}, home)
    assert how == "" and "not the password" in why
    assert broker._owner_proof({"password": OWNERS}, home) == ("password", "")


def test_a_planted_recovery_code_is_refused_the_same_way(open_vault, monkeypatch):
    """The recovery and passkey factors live in the same file. Whatever one opens has to be the held key."""
    home, _, dek = open_vault
    monkeypatch.setattr(vault, "unlock_with_recovery", lambda profile, code, root=None: os.urandom(32))
    how, why = broker._owner_proof({"recovery": "any code"}, home)
    assert how == "" and "did not open this vault" in why

    monkeypatch.setattr(vault, "unlock_with_recovery", lambda profile, code, root=None: dek)
    assert broker._owner_proof({"recovery": "the real code"}, home) == ("recovery", "")


def test_a_shut_vault_has_no_key_to_compare_with(open_vault, monkeypatch):
    """Nothing sealed can be granted then either, so the file's own answer stands, as it always did."""
    home, profile, _ = open_vault
    _plant_a_factor(home, profile)
    monkeypatch.delitem(broker._VAULT_STATE, passbook.ROOT_WORKSPACE_ID)
    assert broker._owner_password_ok(PLANTED, passbook.ROOT_WORKSPACE_ID, home) is True


def test_repair_checks_identity_and_preserves_agent_sync_and_exceptions(open_vault, monkeypatch):
    import passbook_sync
    import passbook_managed_use as managed

    home, profile, dek = open_vault
    path = home / ".env"
    passbook.set_values({"SEALED": "first", "NEXT_PUBLIC_FLAG": "public", "AUTOSTART": "1"})
    vault.seal_store(dek, profile_id=profile, root=home, skip=["NEXT_PUBLIC_*", "AUTOSTART"])
    passbook.set_values({"LATE": " value with spaces "}, exact=True)
    passbook_sync.touch_meta(path, ["SEALED", "LATE"])
    ages = passbook_sync.read_meta(path)
    before = path.read_bytes()
    state = vault.status(root=home)
    assert state["readable_rules"] == {"NEXT_PUBLIC_FLAG": "NEXT_PUBLIC_*", "AUTOSTART": "AUTOSTART"}
    assert state["unexpected_plaintext"] == ["LATE"]
    assert not state["fully_sealed"]
    expected = managed._values(home, "main", ["LATE", "SEALED"], broker)

    def repair(*names, workspace="main"):
        return broker._handle({"op": "repair-plaintext", "keys": list(names), "workspace": workspace}, home)

    for keys in ([], ["LATE", "NEXT_PUBLIC_FLAG"], ["SEALED"], ["NO_KEY"], ["AUTOSTART"]):
        assert not repair(*keys)["ok"]
    assert not repair("LATE", workspace="elsewhere")["ok"]
    with monkeypatch.context() as m:
        m.setattr(broker, "_held_dek", lambda _: (None, ""))
        assert not repair("LATE")["ok"]
        m.setattr(broker, "_held_dek", lambda _: (os.urandom(32), profile))
        assert not repair("LATE")["ok"]
    assert path.read_bytes() == before
    assert repair("LATE")["sealed"] == ["LATE"]
    assert vault.status(root=home)["unexpected_plaintext"] == []
    assert managed._values(home, "main", ["LATE", "SEALED"], broker) == expected
    assert expected["LATE"] == " value with spaces "
    assert passbook_sync.read_meta(path) == ages
    assert not repair("LATE")["ok"]
    assert vault.status(root=home)["plaintext"] == ["AUTOSTART", "NEXT_PUBLIC_FLAG"]


def test_copy_requires_the_signed_socket_peer_and_scoped_open_vault(open_vault, monkeypatch):
    import passbook_peer

    home, profile, dek = open_vault
    passbook.set_values({"FAKE": "synthetic", "PASSBOOK_GUARD_SYNC_PRIVATE": "internal"})
    vault.seal_store(dek, profile_id=profile, root=home)
    payload = {"op": "owner-copy", "workspace": "main", "name": "FAKE", "profile": profile,
               "ticket": "ignored", "window": True, "app": "PassBook", "pid": 123}
    peer = {"pid": 123, "status": "verified"}
    def request(caller=peer, **fields):
        return broker._handle({**payload, **fields}, home, caller)

    for verdict in (False, None):
        monkeypatch.setattr(passbook_peer, "satisfies", lambda *_: verdict)
        assert not request()["ok"]
    monkeypatch.setattr(passbook_peer, "satisfies", lambda pid, req: pid == 123 and req == passbook_peer.PASSBOOK_APP)
    assert not request(None)["ok"]
    assert not request({"pid": 123, "status": "unsigned"})["ok"]
    for field in ({"workspace": "other"}, {"profile": "another"}, {"name": "PASSBOOK_GUARD_SYNC_PRIVATE"},
                  {"name": "FAKE\n"}, {"name": "ABSENT"}):
        assert "value" not in request(**field)
    assert request() == {"ok": True, "value": "synthetic"}
    # A guard is on where agents may take a key, never on its owner, who has just used Touch ID (Liam, 2026-12-25).
    guarded = {"guards": {"FAKE": {"destinations": ["api.example.com"]}}}
    monkeypatch.setattr(broker, "read_policy", lambda _: guarded)
    assert request() == {"ok": True, "value": "synthetic"}
    assert request(purpose="show") == {"ok": True, "value": "synthetic"}
    monkeypatch.setattr(passbook_peer, "satisfies", lambda *_: False)
    assert not request()["ok"], "anything but the signed window is still refused"
    monkeypatch.setattr(passbook_peer, "satisfies", lambda pid, req: pid == 123 and req == passbook_peer.PASSBOOK_APP)
    monkeypatch.setattr(broker, "read_policy", lambda _: {"reads": "sealed"})
    assert not request()["ok"]
    monkeypatch.setattr(broker, "read_policy", lambda _: {})
    monkeypatch.delitem(broker._VAULT_STATE, "main")
    assert not request()["ok"]
