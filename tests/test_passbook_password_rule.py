# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""What a new vault password has to be, and how one is changed.

The floor was eight characters and nothing else, so `password` was a vault
password, and no command or screen could change one once it was chosen
(`vault.change_password` existed and nothing called it). A review on 2026-11-29
listed the floor; the missing way to change one was found while raising it.

  * Twelve characters, and not one of the handful anybody tries first.
  * No rule about capitals, digits or symbols.
  * It applies to a password being chosen. A vault made under the old floor
    still opens, and signing in says once that it would not be accepted today.
  * `passbook password` changes it by typing the one it has. Values, the data
    key and every other way in stay as they were.
"""
from __future__ import annotations

import io
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

import passbook  # noqa: E402
import passbook_backup as backup  # noqa: E402
import passbook_cli  # noqa: E402
import passbook_vault as vault  # noqa: E402

GOOD = "maple orbit cactus"
BETTER = "lantern-walrus-quartz"


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "hive"
    monkeypatch.setenv("HIVE_HOME", str(root))
    for leaked in ("HIVE_ENV_FILES", "HIVE_WORKSPACE", "APP_SANDBOX_CONTAINER_ID"):
        monkeypatch.delenv(leaked, raising=False)
    monkeypatch.setenv("PASSBOOK_NO_BRIEF", "1")
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    passbook.ensure(app="test")
    return root


# ── the rule ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("password", [
    "short", "elevenchars", "password", "passwordpassword", "P@ssw0rd2026!", "Password1234",
    "letmein123456", "iloveyou2026!!", "qwertyuiopas", "1qaz2wsx3edc4rfv", "123456789012",
    "aaaaaaaaaaaa", "abcabcabcabc", "abcdefabcdef", "passbook-vault-keys", "summer2026summer",
])
def test_what_is_tried_first_is_refused(password):
    assert vault.password_problem(password), password
    with pytest.raises(vault.VaultError):
        vault.check_new_password(password)


@pytest.mark.parametrize("password", [
    GOOD, BETTER, "correct horse battery staple", "MyDogIsNamedRex", "Tk9#mQ2vLx8p", "все хорошо у нас",
    "a properly long vault password",
])
def test_length_is_what_is_asked_for_and_nothing_about_its_characters(password):
    assert vault.password_problem(password) == "", password


def test_the_refusal_says_what_to_do_instead():
    said = vault.password_problem("short")
    assert f"at least {vault.MIN_PASSWORD} characters" in said and "unrelated words" in said
    assert vault.MIN_PASSWORD == 12


def test_every_place_a_password_is_chosen_keeps_the_rule(home):
    with pytest.raises(vault.VaultError, match="at least 12"):
        vault.create_profile("Owner", password="elevenchars", root=home)
    made = vault.create_profile("Owner", password=GOOD, root=home)
    dek = vault.unlock_with_password(made["id"], GOOD, root=home)
    for refused in ("elevenchars", "passwordpassword"):
        with pytest.raises(vault.VaultError):
            vault.add_password_factor(made["id"], refused, dek=dek, root=home)
        with pytest.raises(vault.VaultError):
            vault.change_password(made["id"], dek=dek, new_password=refused, root=home)
        with pytest.raises(vault.VaultError):
            vault.replace_password(made["id"], GOOD, refused, root=home)
    assert vault.unlock_with_password(made["id"], GOOD, root=home) == dek


def test_an_export_passphrase_has_the_same_floor():
    assert backup.MIN_PASSPHRASE == vault.MIN_PASSWORD
    with pytest.raises(backup.BackupError, match="at least 12"):
        backup.encrypt({"A": "1"}, "elevenchars")
    assert backup.encrypt({"A": "1"}, GOOD)


def test_the_window_says_the_same_number():
    """Its length check is a courtesy before a command starts; the rule is the vault's. They must not disagree."""
    source = (REPO / "app/src-tauri/src/main.rs").read_text(encoding="utf-8")
    assert re.search(r"const MIN_PASSWORD: usize = (\d+);", source).group(1) == str(vault.MIN_PASSWORD)
    assert "at least 8 characters" not in source
    page = (REPO / "app/ui/index.html").read_text(encoding="utf-8")
    assert f"{vault.MIN_PASSWORD} characters or more" in page
    assert f'minlength="{vault.MIN_PASSWORD}"' in (REPO / "app/ui/authorize.js").read_text(encoding="utf-8")


# ── a vault made under the old floor ───────────────────────────────────────


def _old_vault(home, monkeypatch, password="hunter22"):
    """A profile whose password the rule of the day it was made allowed."""
    monkeypatch.setattr(vault, "check_new_password", lambda password: None)
    made = vault.create_profile("Owner", password=password, root=home)
    monkeypatch.undo()
    monkeypatch.setenv("HIVE_HOME", str(home))
    monkeypatch.setenv("PASSBOOK_NO_BRIEF", "1")
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    return made["id"]


def test_a_short_password_a_vault_already_has_still_opens_it(home, monkeypatch):
    profile = _old_vault(home, monkeypatch)
    assert len(vault.unlock_with_password(profile, "hunter22", root=home)) == 32


# ── changing it ────────────────────────────────────────────────────────────


def test_changing_it_keeps_the_key_and_every_other_way_in(home):
    made = vault.create_profile("Owner", password=GOOD, root=home)
    dek = vault.unlock_with_password(made["id"], GOOD, root=home)
    second = vault.add_password_factor(made["id"], "a shared team password", dek=dek, root=home)

    vault.replace_password(made["id"], GOOD, BETTER, root=home)

    assert vault.unlock_with_password(made["id"], BETTER, root=home) == dek
    assert vault.unlock_with_password(made["id"], "a shared team password", root=home) == dek
    with pytest.raises(vault.VaultError):
        vault.unlock_with_password(made["id"], GOOD, root=home)
    kinds = [f["id"] for f in vault.profiles(root=home)[0]["factors"]]
    assert second["id"] in kinds and len(kinds) == 2


def test_it_takes_the_password_it_has(home):
    made = vault.create_profile("Owner", password=GOOD, root=home)
    with pytest.raises(vault.VaultError, match="Wrong password"):
        vault.replace_password(made["id"], "not the password at all", BETTER, root=home)
    with pytest.raises(vault.VaultError, match="already has"):
        vault.replace_password(made["id"], GOOD, GOOD, root=home)
    assert vault.unlock_with_password(made["id"], GOOD, root=home)


def _cli(home, *args, stdin=""):
    import os

    env = {name: value for name, value in os.environ.items() if not name.startswith(("HIVE_", "PASSBOOK_"))}
    env.update({"HIVE_HOME": str(home), "PASSBOOK_NO_BRIEF": "1"})
    return subprocess.run([sys.executable, str(REPO / "src/passbook_cli.py"), *args], input=stdin,
                          capture_output=True, text=True, env=env, timeout=120)


def test_the_command_changes_it_from_two_lines_on_stdin(home, monkeypatch):
    profile = _old_vault(home, monkeypatch)

    refused = _cli(home, "password", "--password-stdin", stdin="hunter22\nelevenchars\n")
    assert refused.returncode != 0 and "at least 12" in refused.stderr and "unchanged" in refused.stderr
    wrong = _cli(home, "password", "--password-stdin", stdin=f"not-the-one\n{BETTER}\n")
    assert wrong.returncode != 0 and "Wrong password" in wrong.stderr

    done = _cli(home, "password", "--password-stdin", stdin=f"hunter22\n{BETTER}\n")
    assert done.returncode == 0, done.stderr
    assert "changed" in done.stdout
    assert BETTER not in done.stdout + done.stderr and "hunter22" not in done.stdout + done.stderr
    assert vault.unlock_with_password(profile, BETTER, root=home)


def test_a_password_being_chosen_is_refused_after_one_typing_not_two(monkeypatch):
    typed = iter(["elevenchars", "elevenchars"])
    asked = []
    monkeypatch.setattr(passbook_cli, "hidden_input", lambda prompt: (asked.append(prompt), next(typed))[1])
    with pytest.raises(ValueError, match="at least 12"):
        passbook_cli._ask_password(passbook_cli.NEW_PASSWORD_PROMPT, confirm=True, new=True)
    assert asked == [passbook_cli.NEW_PASSWORD_PROMPT]
    assert "12 characters" in passbook_cli.NEW_PASSWORD_PROMPT

    monkeypatch.setattr(passbook_cli.sys, "stdin", io.StringIO("elevenchars\n"))
    with pytest.raises(ValueError, match="at least 12"):
        passbook_cli._ask_password(from_stdin=True, new=True)


# ── what signing in says about a password from before ──────────────────────

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _platform import broker_marker  # noqa: E402

import passbook_broker  # noqa: E402


@broker_marker()
@pytest.mark.parametrize("password, told", [("hunter22", True), (GOOD, False)])
def test_signing_in_says_when_the_password_would_not_be_accepted_today(home, monkeypatch, password, told):
    """Only the moment of signing in knows what the password is like, so that is when it is said."""
    profile = _old_vault(home, monkeypatch, password)
    passbook.set_values({"ALPHA": "a-value"})
    vault.seal_store(vault.unlock_with_password(profile, password, root=home), profile_id=profile, root=home)
    started = passbook_broker.start()
    if not started.get("ok"):
        pytest.skip(f"the broker would not start here: {started.get('detail')}")
    try:
        done = _cli(home, "signin", "--password-stdin", stdin=f"{password}\n")
        assert done.returncode == 0, done.stderr
        assert ("passbook password" in done.stderr) is told, done.stderr
        assert password not in done.stdout + done.stderr
    finally:
        passbook_broker.stop()
