"""The first command on a second machine must finish the setup it needs."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from _platform import broker_marker

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import passbook
import passbook_broker as broker
import passbook_cli as cli
import passbook_fleet as fleet
import passbook_sync as sync
import passbook_vault as vault

PASSWORD = "a synthetic onboarding password"
REPO = Path(__file__).resolve().parents[1]
pytestmark = broker_marker()


@pytest.fixture
def machine(tmp_path, monkeypatch):
    for name in ("HIVE_ENV_FILES", "HIVE_WORKSPACE", "APP_SANDBOX_CONTAINER_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HIVE_HOME", str(tmp_path))
    monkeypatch.setattr(fleet, "reachable", lambda: [])
    yield tmp_path
    broker.stop(root=tmp_path)


def run_cli(machine, *args, stdin=""):
    return subprocess.run(
        [sys.executable, str(REPO / "bin/passbook"), *args],
        input=stdin, capture_output=True, text=True, timeout=20,
        env={**os.environ, "HIVE_HOME": str(machine)},
    )


def orphan(machine):
    # Real ciphertext, sealed under a profile this second machine never had.
    source = machine / "source"
    profile = vault.create_profile("Source", password=PASSWORD, root=source)
    dek = vault.unlock_with_password(profile["id"], PASSWORD, root=source)
    blob = vault.seal_value("EXISTING_KEY", "synthetic-original", dek,
                            profile_id=profile["id"])
    passbook.set_values({"EXISTING_KEY": blob})
    return (machine / ".env").read_bytes()


def test_first_signin_sets_up_and_opens_a_local_vault(machine):
    passbook.set_values({"EXISTING_KEY": "synthetic-original"})
    result = run_cli(machine, "signin", "--password-stdin", stdin=PASSWORD + "\n")
    assert result.returncode == 0, result.stderr
    assert vault.profiles()
    assert broker.vault_status()["unlocked"]
    assert vault.is_sealed(passbook.parse_env_text((machine / ".env").read_text())["EXISTING_KEY"])
    assert "synthetic-original" not in result.stdout + result.stderr


def test_missing_profile_is_diagnosed_before_asking_for_password(machine, monkeypatch, capsys):
    original = orphan(machine)
    monkeypatch.setattr(cli, "_ask_password", lambda *a, **k: pytest.fail("useless password prompt"))
    assert cli.main(["signin"]) == 1
    said = capsys.readouterr()
    assert "no vault to open them" in said.err
    assert "passbook backup restore" in said.err and "EXISTING_KEY" in said.err
    assert (machine / ".env").read_bytes() == original
    assert not vault.profiles()
    assert not broker.running()


def test_orphaned_ciphertext_is_never_filled_from_whatever_answers_on_the_network(machine, monkeypatch, capsys):
    """This used to ask every machine on the tailnet that answered a collector port for the values, in plaintext
    over http, and start the new vault on whatever came back. Anything on the tailnet could answer, so a vault
    could be started on values somebody else chose (2026-11-29). Nothing is asked now and nothing is taken."""
    original = orphan(machine)
    monkeypatch.setattr(fleet, "reachable", lambda: pytest.fail("the network was asked who is there"))
    monkeypatch.setattr(sync, "fetch", lambda *a, **k: pytest.fail("a machine was asked for values"))
    monkeypatch.setattr(cli, "_ask_password", lambda *a, **k: pytest.fail("useless password prompt"))
    assert cli.main(["signin"]) == 1
    assert (machine / ".env").read_bytes() == original
    assert not vault.profiles()
    said = capsys.readouterr()
    assert "synthetic-original" not in said.out + said.err


def test_interactive_add_signs_in_and_keeps_the_entered_value(machine, monkeypatch):
    profile = vault.create_profile("Owner", password=PASSWORD)
    dek = vault.unlock_with_password(profile["id"], PASSWORD)
    passbook.set_values({"EXISTING_KEY": vault.seal_value("EXISTING_KEY", "synthetic-original", dek,
                                                       profile_id=profile["id"])})
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    prompts = []
    def password(*args, **kwargs):
        prompts.append(args)
        return PASSWORD
    monkeypatch.setattr(cli, "_ask_password", password)
    assert cli.main(["add", "NEW_KEY=synthetic-new"]) == 0
    raw = passbook.parse_env_text((machine / ".env").read_text())
    assert vault.unseal_value("NEW_KEY", raw["NEW_KEY"], dek, profile_id=profile["id"]) == "synthetic-new"
    assert len(prompts) == 1


def test_existing_open_session_does_not_ask_again(machine, monkeypatch):
    vault.create_profile("Owner", password=PASSWORD)
    broker.start()
    assert broker.signin(password=PASSWORD)["ok"]
    monkeypatch.setattr(cli, "_ask_password", lambda *a, **k: pytest.fail("already signed in"))
    assert cli.main(["signin"]) == 0


def test_signin_recovers_if_service_exits_during_password_prompt(machine, monkeypatch, capsys):
    profile = vault.create_profile("Owner", password=PASSWORD)
    assert broker.start()["ok"]
    def password(*args, **kwargs):
        assert broker.stop()["ok"]
        return PASSWORD
    monkeypatch.setattr(cli, "_ask_password", password)
    assert cli.main(["signin"]) == 0
    state = broker.vault_status()
    assert state["unlocked"] and state["profile"] == profile["id"]
    output = capsys.readouterr()
    assert PASSWORD not in output.out + output.err


def test_invalid_profile_never_prompts_or_starts_service(machine, monkeypatch, capsys):
    vault.create_profile("Owner", password=PASSWORD)
    monkeypatch.setattr(cli, "_ask_password", lambda *a, **k: pytest.fail("unknown profile"))
    assert cli.main(["signin", "--profile", "does-not-exist"]) == 1
    assert "No such profile" in capsys.readouterr().err
    assert not broker.running()


def test_piped_add_never_consumes_input_as_a_vault_password(machine):
    original = orphan(machine)
    result = run_cli(machine, "add", "--stdin", stdin="NEW_KEY=synthetic-new\n")
    assert result.returncode == 1
    assert "passbook signin" in result.stderr
    assert "Vault password:" not in result.stderr
    assert "synthetic-new" not in result.stdout + result.stderr
    assert (machine / ".env").read_bytes() == original


def test_workspace_bootstrap_uses_its_own_store(machine):
    (machine / "workspaces.json").write_text(json.dumps({"activeWorkspaceId": "client", "workspaces": []}))
    passbook.set_values({"CLIENT_KEY": "synthetic-client"})
    result = run_cli(machine, "signin", "--password-stdin", stdin=PASSWORD + "\n")
    assert result.returncode == 0, result.stderr
    assert vault.profiles(root=machine / "workspaces/client")
    assert not vault.profiles(root=machine)
    assert vault.status(root=machine / "workspaces/client")["fully_sealed"]


def test_invalid_duration_does_not_initialize_a_vault(machine, monkeypatch):
    monkeypatch.setattr(cli, "_ask_password", lambda *a, **k: pytest.fail("invalid session length"))
    assert cli.main(["signin", "--for", "bad-duration"]) == 1
    assert not vault.profiles()
    assert not broker.running()


def test_add_keeps_existing_encrypted_value_without_replace(machine, monkeypatch):
    profile = vault.create_profile("Owner", password=PASSWORD)
    dek = vault.unlock_with_password(profile["id"], PASSWORD)
    original = vault.seal_value("EXISTING_KEY", "synthetic-original", dek, profile_id=profile["id"])
    passbook.set_values({"EXISTING_KEY": original})
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_ask_password", lambda *a, **k: pytest.fail("nothing to replace"))
    assert cli.main(["add", "EXISTING_KEY=synthetic-replacement"]) == 0
    assert passbook.parse_env_text((machine / ".env").read_text())["EXISTING_KEY"] == original


def test_add_to_initialized_workspace_stays_encrypted(machine, monkeypatch):
    (machine / "workspaces.json").write_text(json.dumps({"activeWorkspaceId": "client", "workspaces": []}))
    passbook.set_values({"CLIENT_KEY": "synthetic-client"})
    assert run_cli(machine, "signin", "--password-stdin", stdin=PASSWORD + "\n").returncode == 0
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_ask_password", lambda *a, **k: PASSWORD)
    assert cli.main(["add", "NEW_KEY=synthetic-new"]) == 0
    raw = passbook.parse_env_text(passbook.target_path().read_text())
    assert vault.is_sealed(raw["NEW_KEY"])


def test_main_workspace_can_have_an_explicit_store_path(machine):
    target = machine / "custom/.env"
    (machine / "workspaces.json").write_text(json.dumps({"activeWorkspaceId": "main", "workspaces": [
        {"id": "main", "envPath": str(target)},
    ]}))
    passbook.set_values({"CLIENT_KEY": "synthetic-client"})
    result = run_cli(machine, "signin", "--password-stdin", stdin=PASSWORD + "\n")
    assert result.returncode == 0, result.stderr
    assert vault.profiles(root=target.parent)


@pytest.mark.parametrize("profiles", [None, [None], "invalid"])
def test_malformed_profile_list_has_no_traceback_or_prompt(machine, monkeypatch, capsys, profiles):
    original = json.dumps({"version": 2, "profiles": profiles, "active": ""})
    (machine / "vault.json").write_text(original)
    monkeypatch.setattr(cli, "_ask_password", lambda *a, **k: pytest.fail("malformed vault"))
    assert cli.main(["signin"]) == 1
    assert "Traceback" not in capsys.readouterr().err
    assert (machine / "vault.json").read_text() == original
    assert not broker.running()


def test_signin_to_empty_store_encrypts_the_first_add(machine, monkeypatch):
    result = run_cli(machine, "signin", "--password-stdin", stdin=PASSWORD + "\n")
    assert result.returncode == 0, result.stderr
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli.main(["add", "FIRST_KEY=synthetic-first"]) == 0
    assert vault.is_sealed(passbook.parse_env_text((machine / ".env").read_text())["FIRST_KEY"])


def test_first_secret_is_encrypted_when_setup_only_had_public_settings(machine, monkeypatch):
    passbook.set_values({"NEXT_PUBLIC_SITE_URL": "https://example.test"})
    result = run_cli(machine, "signin", "--password-stdin", stdin=PASSWORD + "\n")
    assert result.returncode == 0, result.stderr
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli.main(["add", "FIRST_KEY=synthetic-first"]) == 0
    raw = passbook.parse_env_text((machine / ".env").read_text())
    assert vault.is_sealed(raw["FIRST_KEY"])
    assert raw["NEXT_PUBLIC_SITE_URL"] == "https://example.test"


def test_full_unseal_still_leaves_later_writes_readable(machine):
    passbook.set_values({"EXISTING_KEY": "synthetic-original"})
    assert run_cli(machine, "signin", "--password-stdin", stdin=PASSWORD + "\n").returncode == 0
    assert run_cli(machine, "unseal", "--password-stdin", stdin=PASSWORD + "\n").returncode == 0
    result = run_cli(machine, "add", "NEW_KEY=synthetic-new")
    assert result.returncode == 0, result.stderr
    assert passbook.parse_env_text((machine / ".env").read_text())["NEW_KEY"] == "synthetic-new"


def test_pinned_shell_add_uses_its_open_workspace_key(machine, monkeypatch):
    passbook.set_values({"MAIN_KEY": "synthetic-main"})
    assert run_cli(machine, "signin", "--password-stdin", stdin=PASSWORD + "\n").returncode == 0
    passbook.set_values({"CLIENT_KEY": "synthetic-client"}, workspace_id="client")
    result = run_cli(machine, "signin", "--workspace", "client", "--password-stdin", stdin=PASSWORD + "\n")
    assert result.returncode == 0, result.stderr
    monkeypatch.setenv("HIVE_WORKSPACE", "client")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    prompts = []
    def password(*a, **k):
        prompts.append(True)
        return PASSWORD
    monkeypatch.setattr(cli, "_ask_password", password)
    assert cli.main(["add", "NEW_KEY=synthetic-new"]) == 0
    root = machine / "workspaces/client"
    profile = vault.active_profile_id(root=root)
    dek = vault.unlock_with_password(profile, PASSWORD, root=root)
    raw = passbook.parse_env_text((root / ".env").read_text())
    assert vault.unseal_value("NEW_KEY", raw["NEW_KEY"], dek, profile_id=profile) == "synthetic-new"
    assert not prompts
