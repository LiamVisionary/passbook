# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""A device key the PassBook app keeps, not this machine's keystore.

A device factor's key used to sit where any program running as the owner could ask for it: on a Mac,
`security find-generic-password -w` printed it, and with it and the vault file the whole store opened with no
password. Here the app makes the key and keeps it in a keychain item only the app may read. These tests hold
the half that is Python's: the key is never stored or looked for by this code, it opens the vault only when it
is handed over, and a machine set up the old way moves over without losing its other ways in.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import plistlib
import sys
from pathlib import Path

import pytest

from _platform import broker_marker

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook  # noqa: E402
import passbook_broker  # noqa: E402
import passbook_cli  # noqa: E402
import passbook_harden  # noqa: E402
import passbook_keystore  # noqa: E402
import passbook_service  # noqa: E402
import passbook_vault as vault  # noqa: E402

PASSWORD = "a properly long vault password"
FACTOR = "appFactor1"


def _text(key: bytes) -> str:
    return base64.urlsafe_b64encode(key).decode("ascii").rstrip("=")


@pytest.fixture
def keystore(monkeypatch):
    """This machine's keystore, as a dict, with every call to it written down."""
    held: dict[str, str] = {}
    calls: list[tuple[str, str]] = []

    def store(name, secret):
        calls.append(("store", name))
        held[name] = secret
        return {"ok": True, "backend": "stand-in"}

    def fetch(name):
        calls.append(("fetch", name))
        return held.get(name)

    def forget(name):
        calls.append(("forget", name))
        return {"ok": held.pop(name, None) is not None}

    monkeypatch.setattr(passbook_keystore, "store", store)
    monkeypatch.setattr(passbook_keystore, "fetch", fetch)
    monkeypatch.setattr(passbook_keystore, "forget", forget)
    monkeypatch.setattr(passbook_keystore, "available", lambda: True)
    return held, calls


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "hive"
    monkeypatch.setenv("HIVE_HOME", str(root))
    for leaked in ("HIVE_ENV_FILES", "APP_SANDBOX_CONTAINER_ID", "HIVE_WORKSPACE"):
        monkeypatch.delenv(leaked, raising=False)
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    passbook.ensure(app="test")
    passbook.set_values({"ALPHA": "a-value"})
    profile = vault.create_profile("Owner", password=PASSWORD, root=root)["id"]
    return root, profile, vault.unlock_with_password(profile, PASSWORD, root=root)


# ── the vault ─────────────────────────────────────────────────


def test_the_key_opens_the_vault_and_is_never_put_in_the_keystore(home, keystore):
    root, profile, dek = home
    held, calls = keystore
    key = os.urandom(32)

    made = vault.add_held_device_factor(profile, dek=dek, key=key, factor_id=FACTOR, root=root)

    assert made["holder"] == "app"
    assert vault.unlock_with_device(profile, root=root, factor_id=FACTOR, key=key) == dek
    assert held == {} and not [c for c in calls if c[0] == "store"], "the app's key went into the keystore"
    assert _text(key) not in (root / "vault.json").read_text(encoding="utf-8")


def test_a_different_key_opens_nothing(home, keystore):
    root, profile, dek = home
    vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)

    with pytest.raises(vault.InvalidFactor):
        vault.unlock_with_device(profile, root=root, factor_id=FACTOR, key=os.urandom(32))


def test_with_no_key_in_hand_the_vault_stays_shut_and_says_where_the_key_is(home, keystore):
    """`passbook signin --device` from anything that is not the app: there is nothing for it to fetch."""
    root, profile, dek = home
    _, calls = keystore
    vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)

    with pytest.raises(vault.Locked) as refused:
        vault.unlock_with_device(profile, root=root)

    assert "PassBook app" in str(refused.value)
    assert not [c for c in calls if c[0] == "fetch"], "it went looking in the keystore for the app's key"


def test_the_keystore_copy_it_replaces_is_retired_and_forgotten(home, keystore):
    root, profile, dek = home
    held, _ = keystore
    old = vault.add_device_factor(profile, dek=dek, root=root)
    assert held, "the stand-in keystore should hold the old key"
    old_key = base64.urlsafe_b64decode(next(iter(held.values())) + "==")

    made = vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)

    assert made["retired"] == [old["id"]] and made["forgotten"] == [old["id"]]
    assert held == {}, "the old key is still in the keystore"
    saved = json.loads((root / "vault.json").read_text(encoding="utf-8"))
    factors = saved["profiles"][0]["factors"]
    assert [f["id"] for f in factors if f["kind"] == "device"] == [FACTOR]
    # The copy somebody may already have taken opens nothing in the file as it now stands.
    with pytest.raises(vault.VaultError):
        vault.unlock_with_device(profile, root=root, factor_id=FACTOR, key=old_key)
    assert vault.unlock_with_password(profile, PASSWORD, root=root) == dek


def test_a_connected_apps_background_access_is_left_alone(home, keystore):
    root, profile, dek = home
    background = vault.add_device_factor(profile, dek=dek, label="HivemindOS background access", root=root)

    made = vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)

    assert made["retired"] == []
    assert vault.unlock_with_device(profile, root=root, factor_id=background["id"]) == dek


def test_turning_it_on_again_replaces_the_apps_earlier_key(home, keystore):
    root, profile, dek = home
    first = os.urandom(32)
    vault.add_held_device_factor(profile, dek=dek, key=first, factor_id=FACTOR, root=root)

    made = vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id="appFactor2", root=root)

    assert made["retired"] == [FACTOR] and made["forgotten"] == []
    with pytest.raises(vault.VaultError):
        vault.unlock_with_device(profile, root=root, key=first)


@pytest.mark.parametrize("key,name", [(b"short", FACTOR), (b"k" * 32, "no"), (b"k" * 32, "../../x"),
                                      (b"k" * 32, "has space")])
def test_a_malformed_key_or_name_is_refused(home, keystore, key, name):
    root, profile, dek = home
    with pytest.raises(vault.VaultError):
        vault.add_held_device_factor(profile, dek=dek, key=key, factor_id=name, root=root)


def test_a_name_already_taken_is_refused(home, keystore):
    root, profile, dek = home
    vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)
    with pytest.raises(vault.VaultError):
        vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)


def test_removing_it_does_not_reach_into_the_keystore(home, keystore):
    root, profile, dek = home
    _, calls = keystore
    vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)

    vault.remove_factor(profile, FACTOR, root=root)

    assert calls == []
    assert vault.device_factors(profile, root=root) == []


def test_the_listing_says_who_holds_the_key_and_carries_no_key(home, keystore):
    root, profile, dek = home
    key = os.urandom(32)
    vault.add_device_factor(profile, dek=dek, label="HivemindOS background access", root=root)
    vault.add_held_device_factor(profile, dek=dek, key=key, factor_id=FACTOR, root=root)

    rows = vault.device_factors(profile, root=root)

    assert sorted(row["holder"] for row in rows) == ["app", "keystore"]
    assert all(set(row) == {"id", "label", "holder"} for row in rows)
    described = vault.profiles(root=root)[0]["factors"]
    assert {f["holder"] for f in described if f["kind"] == "device"} == {"app", "keystore"}
    assert all("holder" not in f for f in described if f["kind"] != "device")


# ── the service ───────────────────────────────────────────────


def test_the_key_is_a_secret_the_app_sends_only_to_its_own_service():
    assert "device_key" in passbook_service.SECRET_FIELDS
    assert passbook_service.carries_secret({"op": "signin", "device": True, "device_key": "x"})


@pytest.fixture
def service(home, keystore, monkeypatch):
    root, profile, dek = home
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", "2")
    vault.seal_store(dek, profile_id=profile, root=root)
    key = os.urandom(32)
    vault.add_held_device_factor(profile, dek=dek, key=key, factor_id=FACTOR, root=root)
    started = passbook_broker.start()
    if not started.get("ok"):
        pytest.skip(f"the broker would not start here: {started.get('detail')}")
    try:
        yield root, profile, key
    finally:
        passbook_broker.stop()


@broker_marker()
def test_the_service_opens_with_the_key_the_app_hands_it(service):
    _, profile, key = service
    assert passbook.request(["ALPHA"], app="test") == {}

    opened = passbook_broker.signin(profile=profile, device=True, device_factor=FACTOR, device_key=_text(key))

    assert opened["ok"], opened
    assert opened["factor"] == "device"
    assert "ticket" not in opened, "a device sign-in is not proof of the owner"
    assert passbook.request(["ALPHA"], app="test") == {"ALPHA": "a-value"}


@broker_marker()
def test_the_service_cannot_open_it_by_itself(service):
    """What `passbook signin --device` did for any program running as the owner."""
    _, profile, _ = service

    refused = passbook_broker.signin(profile=profile, device=True)

    assert not refused["ok"]
    assert "PassBook app" in refused["error"]
    assert passbook.request(["ALPHA"], app="test") == {}


@broker_marker()
@pytest.mark.parametrize("handed", ["", "not base64 !!", _text(b"w" * 32), _text(b"short")])
def test_the_service_refuses_any_other_key(service, handed):
    _, profile, _ = service

    refused = passbook_broker.signin(profile=profile, device=True, device_factor=FACTOR, device_key=handed)

    assert not refused["ok"], refused
    assert passbook.request(["ALPHA"], app="test") == {}


# ── the command line the app runs ─────────────────────────────


def _stdin(monkeypatch, text: str) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(text))


def _trust(**extra) -> argparse.Namespace:
    return argparse.Namespace(**{"profile": "", "workspace": "", "yes": True, "password_stdin": False,
                                 "app_key": True, "from_device": False, **extra})


def test_turning_touch_id_on_takes_the_password_then_the_key_on_stdin(home, keystore, monkeypatch, capsys):
    root, profile, dek = home
    held, _ = keystore
    key = os.urandom(32)
    _stdin(monkeypatch, f"{PASSWORD}\n{FACTOR} {_text(key)}\n")

    code = passbook_cli.cmd_profile_device(_trust(password_stdin=True))

    out = capsys.readouterr().out
    assert code == 0, out
    assert json.loads(out)["factor"] == FACTOR
    assert _text(key) not in out and PASSWORD not in out
    assert vault.unlock_with_device(profile, root=root, key=key) == dek
    assert held == {}


def test_a_wrong_password_adds_nothing(home, keystore, monkeypatch, capsys):
    root, profile, _ = home
    _stdin(monkeypatch, f"not the password at all\n{FACTOR} {_text(os.urandom(32))}\n")

    assert passbook_cli.cmd_profile_device(_trust(password_stdin=True)) != 0
    assert vault.device_factors(profile, root=root) == []


def test_a_mac_set_up_before_moves_over_without_a_password(home, keystore, monkeypatch, capsys):
    """The keystore copy opens the vault one last time, to wrap it under the app's key, and is then forgotten."""
    root, profile, dek = home
    held, _ = keystore
    old = vault.add_device_factor(profile, dek=dek, root=root)
    key = os.urandom(32)
    _stdin(monkeypatch, f"{FACTOR} {_text(key)}\n")

    code = passbook_cli.cmd_profile_device(_trust(from_device=True))

    answer = json.loads(capsys.readouterr().out)
    assert code == 0 and answer["retired"] == [old["id"]]
    assert held == {}
    assert vault.device_factors(profile, root=root) == [{"id": FACTOR, "label": "this device", "holder": "app"}]
    assert vault.unlock_with_device(profile, root=root, key=key) == dek


def test_moving_over_needs_a_keystore_copy_to_move_from(home, keystore, monkeypatch, capsys):
    root, profile, _ = home
    _stdin(monkeypatch, f"{FACTOR} {_text(os.urandom(32))}\n")

    assert passbook_cli.cmd_profile_device(_trust(from_device=True)) != 0
    assert vault.device_factors(profile, root=root) == []


@pytest.mark.parametrize("line", ["", "onlyaname", f"{FACTOR} tooshort", f"{FACTOR} ***"])
def test_no_key_on_stdin_adds_nothing(home, keystore, monkeypatch, capsys, line):
    root, profile, _ = home
    _stdin(monkeypatch, f"{PASSWORD}\n{line}\n")

    assert passbook_cli.cmd_profile_device(_trust(password_stdin=True)) != 0
    assert vault.device_factors(profile, root=root) == []


def test_the_app_key_never_comes_from_an_argument():
    parser_source = Path(passbook_cli.__file__).read_text(encoding="utf-8")
    assert '"--app-key", dest="app_key", action="store_true"' in parser_source
    assert '"--device-key-stdin", dest="device_key_stdin", action="store_true"' in parser_source


def test_signing_in_hands_the_key_from_stdin_to_the_service(home, keystore, monkeypatch, capsys):
    root, profile, dek = home
    key = os.urandom(32)
    vault.add_held_device_factor(profile, dek=dek, key=key, factor_id=FACTOR, root=root)
    sent: dict = {}
    monkeypatch.setattr(passbook_broker, "running", lambda **kw: True)
    monkeypatch.setattr(passbook_broker, "vault_status", lambda **kw: {"ok": True, "supported": True,
                                                                         "unlocked": False})
    monkeypatch.setattr(passbook_broker, "signin",
                        lambda **kw: sent.update(kw) or {"ok": True, "detail": "Signed in.", "factor": "device"})
    _stdin(monkeypatch, f"{FACTOR} {_text(key)}\n")

    code = passbook_cli.cmd_signin(argparse.Namespace(
        profile="", workspace="", duration="", passkey="", device=False, recovery=False,
        password_stdin=False, device_key_stdin=True, ask=None, by="", wait=1.0))

    printed = capsys.readouterr()
    assert code == 0, printed.err
    assert sent["device"] is True and sent["device_factor"] == FACTOR and sent["device_key"] == _text(key)
    assert _text(key) not in printed.out + printed.err


def test_the_listing_the_app_reads_has_no_key_in_it(home, keystore, capsys):
    root, profile, dek = home
    key = os.urandom(32)
    vault.add_held_device_factor(profile, dek=dek, key=key, factor_id=FACTOR, root=root)

    code = passbook_cli.cmd_profile_device_factors(argparse.Namespace(profile="", workspace="", json=True))

    out = capsys.readouterr().out
    assert code == 0
    assert json.loads(out) == {"workspace": "main", "profile": profile,
                               "factors": [{"id": FACTOR, "label": "this device", "holder": "app"}]}
    assert _text(key) not in out and "wrapped" not in out


def test_one_factor_can_be_dropped_by_name(home, keystore, capsys):
    """The app, when the keychain item for a factor is gone: the dead factor goes, the others stay."""
    root, profile, dek = home
    background = vault.add_device_factor(profile, dek=dek, label="HivemindOS background access", root=root)
    vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)

    code = passbook_cli.cmd_profile_untrust_device(argparse.Namespace(profile="", workspace="", yes=True,
                                                                      factor=FACTOR))

    assert code == 0
    assert [row["id"] for row in vault.device_factors(profile, root=root)] == [background["id"]]
    assert passbook_cli.cmd_profile_untrust_device(argparse.Namespace(
        profile="", workspace="", yes=True, factor="nosuchfactor")) != 0


def test_the_window_is_told_who_holds_a_workspaces_key(home, keystore):
    root, profile, dek = home
    assert passbook_cli._workspace_factors("main")["device_holder"] == ""
    vault.add_device_factor(profile, dek=dek, root=root)
    assert passbook_cli._workspace_factors("main")["device_holder"] == "keystore"
    vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)
    answer = passbook_cli._workspace_factors("main")
    assert answer["has_device"] is True and answer["device_holder"] == "app"


# ── opening at login ──────────────────────────────────────────


def test_the_login_agent_starts_the_app_and_keeps_nothing_running():
    program = Path("/Applications/PassBook.app/Contents/MacOS/passbook-app")
    plist = passbook_harden.app_vault_agent_plist(program)
    # `str(program)`, not the text above: this suite also runs on Windows, where the same path prints with backslashes.
    assert plist["ProgramArguments"] == [str(program), "--open-vault"]
    assert plist["RunAtLoad"] is True and "KeepAlive" not in plist


def _agent(path: Path, plist: dict) -> Path:
    with path.open("wb") as handle:
        plistlib.dump(plist, handle)
    return path


def test_stay_open_is_on_only_when_the_agent_and_the_key_are_the_same_kind(home, keystore, tmp_path):
    root, profile, dek = home
    app_agent = _agent(tmp_path / "app.plist", passbook_harden.app_vault_agent_plist(Path("/x/PassBook")))
    service_agent = _agent(tmp_path / "service.plist", passbook_harden.vault_agent_plist(Path("/x/passbook")))

    vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)
    state = passbook_harden.stay_open_state(plist=app_agent)
    assert state["on"] is True and state["agent"] == "app"
    assert state["key_in_app"] is True and state["key_in_keystore"] is False
    assert "only the PassBook app may read" in state["why"]
    # The service's own agent has nothing to open this vault with: the key is not where it looks.
    assert passbook_harden.stay_open_state(plist=service_agent)["on"] is False
    # Touch ID alone is not staying open.
    alone = passbook_harden.stay_open_state(plist=tmp_path / "absent.plist")
    assert alone["on"] is False and "Touch ID" in alone["why"]


def test_a_keystore_key_is_still_reported_as_one(home, keystore, tmp_path):
    root, profile, dek = home
    vault.add_device_factor(profile, dek=dek, root=root)
    service_agent = _agent(tmp_path / "service.plist", passbook_harden.vault_agent_plist(Path("/x/passbook")))

    state = passbook_harden.stay_open_state(plist=service_agent)

    assert state["on"] is True and state["key_in_keystore"] is True and state["agent"] == "service"
    assert "anything running as you can fetch" in state["why"]


def test_turning_stay_open_off_leaves_touch_id_and_removes_the_keystore_key(home, keystore, monkeypatch,
                                                                            tmp_path, capsys):
    root, profile, dek = home
    held, _ = keystore
    vault.add_device_factor(profile, dek=dek, label="older key", root=root)
    vault.add_held_device_factor(profile, dek=dek, key=os.urandom(32), factor_id=FACTOR, root=root)
    monkeypatch.setattr(passbook_harden, "USER_VAULT_AGENT", tmp_path / "absent.plist")

    code = passbook_cli.cmd_stay_open(argparse.Namespace(stay_open="off", yes=True, password_stdin=False,
                                                         app_agent=""))

    assert code == 0, capsys.readouterr().err
    assert vault.device_factors(profile, root=root) == [{"id": FACTOR, "label": "this device", "holder": "app"}]
    assert held == {}


def test_the_app_agent_is_refused_until_the_app_holds_a_key(home, keystore, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(passbook_harden, "USER_VAULT_AGENT", tmp_path / "agent.plist")
    program = tmp_path / "PassBook"
    program.write_text("", encoding="utf-8")

    code = passbook_cli.cmd_stay_open(argparse.Namespace(stay_open="on", yes=True, password_stdin=False,
                                                         app_agent=str(program)))

    assert code != 0
    assert not (tmp_path / "agent.plist").exists()
    assert "Touch ID" in capsys.readouterr().err
