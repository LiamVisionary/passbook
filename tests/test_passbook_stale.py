# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""A replaced key leaves no copy of its old value in an env file, found by value (passbook_stale.py).

On 2026-11-24 26 rotated Ami keys stayed stale in `~/ami-stream-build/.env.local`, a second checkout nobody had
attached, and another machine's agent hit 401 on the dead OpenRouter key. The claim tested here is the one Liam
asked for: rotating a key leaves no copy of the old value in any env-like file, on this machine or on another
that applies the push, including a file nothing ever attached, while a file that rightly holds a DIFFERENT key
under the same name is left alone.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_stale as stale  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
# Files' permission bits, the single-run lock and a detached sweep are POSIX here; Windows has none of the three
# in this shape.
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes, flock and detached sweeps")
OLD = "sk-or-v1-old-0123456789abcdefABCDEF"
NEW = "sk-or-v1-new-fedcba9876543210FEDCBA"
OTHER = "eleven-ami-key-aaaaaaaaaaaaaaaaaaaa"


class Machine:
    def __init__(self, base: Path):
        self.base = base
        self.home = base / "home"
        self.home.mkdir(parents=True)
        self.env = {**os.environ, "HIVE_HOME": str(base / "hive"), "HOME": str(self.home), "PASSBOOK_APP": "",
                    "PASSBOOK_NO_BRIEF": "1", "PASSBOOK_KEYSTORE": "off", "PASSBOOK_NO_NOTIFY": "1",
                    "PASSBOOK_FLEET": "off", "PASSBOOK_STALE": "on", "PASSBOOK_STALE_ROOTS": str(self.home),
                    "PYTHONPATH": str(REPO / "src"),
                    # No `passbook` on PATH, as in CI: nothing here may depend on whichever one is installed.
                    "PATH": os.pathsep.join(("/usr/bin", "/bin"))}
        for leaked in ("HIVE_ENV_FILES", "HIVE_WORKSPACE", "APP_SANDBOX_CONTAINER_ID", "PASSBOOK_GRANT"):
            self.env.pop(leaked, None)

    def run(self, *args, stdin=""):
        return subprocess.run([sys.executable, "-m", "passbook_cli", *args], input=stdin, capture_output=True,
                              text=True, env=self.env, cwd=str(REPO), timeout=120)

    def plant(self, relative: str, text: str, mode: int = 0o640) -> Path:
        file = self.home / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(text.encode("utf-8"))
        os.chmod(file, mode)
        return file

    def wait_for_sweep(self, timeout: float = 60.0) -> None:
        """A background sweep holds stale.lock while it runs; wait until a run has finished."""
        lock = self.base / "hive" / stale.LOCK
        deadline = time.time() + timeout
        import fcntl

        time.sleep(0.5)
        while time.time() < deadline:
            if lock.exists():
                with open(lock, "a+") as handle:
                    try:
                        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        fcntl.flock(handle, fcntl.LOCK_UN)
                        return
                    except OSError:
                        pass
            time.sleep(0.2)
        raise AssertionError("the background sweep did not finish")


@pytest.fixture
def machine(tmp_path):
    box = Machine(tmp_path / "a")
    assert box.run("add", "--stdin", stdin=f"OPENROUTER_API_KEY={OLD}\nAMI_ELEVENLABS_API_KEY={OTHER}\n").returncode == 0
    return box


def _planted(box: Machine) -> dict[str, Path]:
    return {
        # A checkout nothing attached, holding the old value under another name, with every shape a line takes.
        "unattached": box.plant("ami-stream-build/.env.local",
                                "# Ami\r\n"
                                f"export OPENROUTER_KEY=\"{OLD}\"  # the router\r\n"
                                f"ELEVENLABS_API_KEY={OTHER}\r\n"
                                "PORT=8080\r\n"
                                f"SECOND='{OLD}'\r\n"),
        # The same NAME, rightly holding a different key: never touched.
        "same_name": box.plant("other-app/.env", "OPENROUTER_API_KEY=sk-or-v1-a-different-key-entirely-123\n"),
        "dev_vars": box.plant("worker/.dev.vars", f"OPENROUTER_API_KEY={OLD}\n"),
        "snapshot": box.plant("ami-stream-build/.env.local.bak-20261125", f"OPENROUTER_API_KEY={OLD}\n"),
        "skipped": box.plant("proj/node_modules/pkg/.env", f"OPENROUTER_API_KEY={OLD}\n"),
    }


def test_a_rotation_leaves_no_copy_of_the_old_value_in_any_env_file(machine):
    files = _planted(machine)
    machine.run("stale")  # what the daily pass has already done: noticed every value and listed the files
    done = machine.run("rotate", "OPENROUTER_API_KEY", "--stdin", stdin=NEW + "\n")
    assert done.returncode == 0, done.stderr
    assert "~/ami-stream-build/.env.local  OPENROUTER_KEY" in done.stdout
    assert OLD not in done.stdout + done.stderr and NEW not in done.stdout + done.stderr

    text = files["unattached"].read_bytes().decode("utf-8")
    assert OLD not in text
    assert text == ("# Ami\r\n"
                    f"export OPENROUTER_KEY=\"{NEW}\"  # the router\r\n"
                    f"ELEVENLABS_API_KEY={OTHER}\r\n"
                    "PORT=8080\r\n"
                    f"SECOND='{NEW}'\r\n")
    assert stat.S_IMODE(files["unattached"].stat().st_mode) == 0o640
    assert f"OPENROUTER_API_KEY={NEW}" in files["dev_vars"].read_text()
    assert "a-different-key" in files["same_name"].read_text()
    # Kept on purpose, so reported and never rewritten; and dependencies are never walked.
    assert OLD in files["snapshot"].read_text() and OLD in files["skipped"].read_text()

    # The file is a push target now, so the next rotation writes there directly.
    listed = machine.run("services", "list", "--json")
    services = __import__("json").loads(listed.stdout)["OPENROUTER_API_KEY"]
    paths = {item.get("path") for item in services if item.get("kind") == "env-file"}
    assert os.path.realpath(files["unattached"]) in paths

    # The previous version is kept, owner-only, beside the store and outside every swept folder.
    backups = list((machine.base / "hive" / stale.BACKUPS).rglob("*-.env.local"))
    assert backups and stat.S_IMODE(backups[0].stat().st_mode) == 0o600

    report = machine.run("stale", "--json")
    copies = __import__("json").loads(report.stdout)["copies"]
    assert [(item["file"], item["status"]) for item in copies] == [
        ("~/ami-stream-build/.env.local.bak-20261125", "snapshot")]


def test_asking_while_a_sweep_runs_waits_for_it_and_answers(machine):
    """Every rotation starts a background sweep. Asked for a report just then, it said "A sweep is already running."
    even to --json, which failed two releases' checks on 2026-12-22."""
    import json
    import threading

    _planted(machine)
    lock = stale.try_lock(machine.base / "hive")
    try:
        # A background run still leaves at once: the one that is going does its work.
        began = time.monotonic()
        assert machine.run("stale", "--fix", "--quiet").stdout == "A sweep is already running.\n"
        assert time.monotonic() - began < 30
        threading.Timer(3, lock.close).start()
        report = json.loads(machine.run("stale", "--json").stdout)
    finally:
        lock.close()
    assert report["copies"] == [] and report["files"] >= 1 and "running" not in report


def test_another_machine_applying_the_push_sweeps_itself(machine, tmp_path):
    """The same rotation as it lands on a second machine: hive-env-add applies a push to a sealed store with
    `passbook add --stdin --replace`, and a sweep starts there on its own."""
    peer = Machine(tmp_path / "b")
    assert peer.run("add", "--stdin", stdin=f"OPENROUTER_API_KEY={OLD}\n").returncode == 0
    stray = peer.plant("ami-stream-build/.env.local", f"OPENROUTER_API_KEY={OLD}\nOTHER=x\n")
    applied = peer.run("add", "--stdin", "--replace", stdin=f"OPENROUTER_API_KEY={NEW}\n")
    assert applied.returncode == 0, applied.stderr
    peer.wait_for_sweep()
    assert stray.read_text() == f"OPENROUTER_API_KEY={NEW}\nOTHER=x\n"


def test_a_value_changed_any_other_way_is_noticed_by_the_next_look(machine):
    """A pull from another machine, or hive-env-add writing the store itself, goes round `rotate` and `add`."""
    files = _planted(machine)
    assert machine.run("stale").returncode == 0  # the values as they were
    sys_env = {**os.environ, **machine.env}
    subprocess.run([sys.executable, "-c", "import passbook; passbook.set_values({'OPENROUTER_API_KEY': %r}, "
                    "overwrite=True)" % NEW], env=sys_env, check=True, cwd=str(REPO))
    seen = machine.run("stale")
    assert "stale copy: ~/ami-stream-build/.env.local  OPENROUTER_KEY" in seen.stdout
    assert OLD in files["unattached"].read_text()  # a look changes nothing
    assert machine.run("stale", "--fix").returncode == 0
    assert OLD not in files["unattached"].read_text()


def test_a_rollback_puts_the_old_value_back_everywhere_the_sweep_moved_it(machine):
    files = _planted(machine)
    machine.run("stale")
    assert machine.run("rotate", "OPENROUTER_API_KEY", "--stdin", stdin=NEW + "\n").returncode == 0
    assert NEW in files["dev_vars"].read_text()
    rolled = machine.run("rotate", "OPENROUTER_API_KEY", "--rollback")
    assert rolled.returncode == 0, rolled.stderr
    assert f"OPENROUTER_API_KEY={OLD}" in files["dev_vars"].read_text()
    record = stale.read(machine.base / "hive")
    current = stale.mark(record, OLD)
    assert current not in record["retired"]  # current again, so not stale


def test_short_values_and_values_another_key_holds_are_never_retired(tmp_path):
    record = stale.read(tmp_path)
    raw = {"PORT": "8080", "FLAG": "true", "A": OLD, "B": OLD, "LOGIN": "someone.long@example.com",
           "PHRASE": "correct horse battery staple"}
    stale.notice(record, raw, raw)
    assert {key for key, item in record["seen"].items() if item["h"]} == {"A", "B"}  # nothing guessable is hashed
    stale.notice(record, {"PORT": "9090", "FLAG": "false"}, {**raw, "PORT": "9090", "FLAG": "false"})
    assert record["retired"] == {}
    assert stale.retire(record, "A", OLD) is False  # B still holds it


def test_a_folder_that_cannot_be_read_is_said_never_reported_clean(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root reads everything")
    shut = tmp_path / "shut"
    shut.mkdir()
    (shut / ".env").write_text("X=1\n")
    os.chmod(shut, 0)
    try:
        found, unreadable = stale.discover([tmp_path])
        assert str(shut) in unreadable
    finally:
        os.chmod(shut, 0o700)


def test_the_env_file_target_writes_one_variable_in_place(tmp_path, monkeypatch):
    monkeypatch.setenv("HIVE_HOME", str(tmp_path / "hive"))
    file = tmp_path / ".env.local"
    file.write_text("# top\nexport A='old-value'  # note\nB=2\n")
    os.chmod(file, 0o600)
    assert stale.set_var(str(file), "A", "new-value") == "updated"
    assert stale.set_var(str(file), "C", "third") == "added"
    assert stale.set_var(str(file), "C", "third") == "unchanged"
    assert file.read_text() == "# top\nexport A='new-value'  # note\nB=2\nC=third\n"
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    with pytest.raises(ValueError):
        stale.set_var(str(file), "A", "it's quoted")


def test_the_suite_does_not_sweep_by_default():
    assert os.environ.get("PASSBOOK_STALE") == "off" and stale.off()


@pytest.mark.skipif(sys.platform == "win32", reason="the broker speaks over a Unix socket")
def test_on_a_sealed_store_the_old_value_is_read_before_it_is_replaced(machine):
    """The broker opens values by name, so a value read after the write is the new one: on a sealed store the
    sweep would have looked for the new value and found nothing."""
    files = _planted(machine)
    secured = machine.run("secure", "--profile-name", "Owner", "--password-stdin", stdin="throwaway-password-123\n")
    if secured.returncode != 0:
        pytest.skip(f"could not seal a store here: {secured.stderr[-200:]}")
    try:
        raw = (machine.base / "hive" / ".env").read_text()
        assert "OPENROUTER_API_KEY=hive-sealed:" in raw.replace("'", "").replace('"', "")
        # No earlier look, so nothing but the rotation itself knows what the old value was.
        done = machine.run("rotate", "OPENROUTER_API_KEY", "--stdin", stdin=NEW + "\n")
        assert done.returncode == 0, done.stderr
        machine.wait_for_sweep()
        assert OLD not in files["unattached"].read_text() and NEW in files["unattached"].read_text()
        assert f"OPENROUTER_API_KEY={NEW}" in files["dev_vars"].read_text()
        assert OLD not in done.stdout + done.stderr and NEW not in done.stdout + done.stderr
    finally:
        machine.run("broker", "stop")


def test_a_process_that_started_before_the_replacement_is_named_for_a_restart(monkeypatch):
    import passbook_broker

    now = time.time()
    monkeypatch.setattr(passbook_broker, "running", lambda: True)
    monkeypatch.setattr(passbook_broker, "_ask", lambda request: {"grants": [
        {"app": "ami-server", "pid": 41, "age_seconds": 3600, "keys": ["OPENROUTER_API_KEY", "OTHER"],
         "command": ["node", "server.js"]},
        {"app": "fresh", "pid": 42, "age_seconds": 5, "keys": ["OPENROUTER_API_KEY"], "command": ["node"]}]})
    named = stale.holders({"OPENROUTER_API_KEY": now - 60})
    assert named == [{"app": "ami-server", "pid": 41, "keys": ["OPENROUTER_API_KEY"], "command": "node server.js"}]


PASSWORD = "throwaway-password-123"


@pytest.fixture
def sealed(machine):
    """A sealed store with its vault open, where agents are asked and so is the scan by name: every way a card could
    come up for it."""
    machine.env["CLAUDECODE"] = "1"  # the scan is often set off from inside an agent
    try:
        done = machine.run("secure", "--profile-name", "Owner", "--password-stdin", stdin=PASSWORD + "\n")
        assert done.returncode == 0, done.stderr
        done = machine.run("policy", "--mode", "ask", "--app", "passbook-stale")
        assert done.returncode == 0, done.stderr
        yield machine
    finally:
        machine.run("broker", "stop")


def _scan(box: Machine) -> None:
    """One full scan by the service, waited for."""
    record = stale.read(box.base / "hive")
    record["lastFull"] = 0
    stale.write(record, box.base / "hive")
    started = box.run("sync", "--maintenance", "--apply", "--json")
    assert started.returncode == 0, started.stderr
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        assert _pending(box) == []
        if stale.read(box.base / "hive")["lastSweep"] > record["lastSweep"]:
            box.wait_for_sweep()
            return
        time.sleep(0.1)
    raise AssertionError((box.base / "hive" / stale.LOG).read_text())


def _pending(box: Machine) -> list:
    return json.loads(box.run("approve", "--json").stdout)["pending"]


def _asks(box: Machine) -> list:
    rows = (box.base / "hive" / "credential-access-proofs.jsonl").read_text().splitlines()
    return [row for row in map(json.loads, rows) if row["op"] == "ask"]


def test_the_services_scan_updates_old_copies_and_never_asks(sealed):
    """Liam, 2026-12-22: changing one key in PassBook put "PassBook background scan wants to use these 61 keys" in
    front of him. "If it's like an internal passbook thing, it should just run internally"."""
    files = _planted(sealed)
    _scan(sealed)
    replaced = sealed.run("add", "--stdin", "--replace", stdin=f"OPENROUTER_API_KEY={NEW}\n")
    assert replaced.returncode == 0, replaced.stderr
    _scan(sealed)
    assert f'OPENROUTER_KEY="{NEW}"' in files["unattached"].read_text()
    assert files["dev_vars"].read_text() == f"OPENROUTER_API_KEY={NEW}\n"
    assert OLD in files["snapshot"].read_text()
    assert _asks(sealed) == []
    assert NEW not in (sealed.base / "hive" / stale.LOG).read_text()


def test_a_made_up_old_value_never_draws_a_key_out(sealed):
    """retired.json and the env files are the user's own, so an agent can write both. Since the scan asks nobody, an
    entry it made up ("this string is an old OPENROUTER_API_KEY") must not have the real key written beside it, not
    even next to a genuine old copy of that key."""
    files = _planted(sealed)
    _scan(sealed)
    assert sealed.run("add", "--stdin", "--replace", stdin=f"OPENROUTER_API_KEY={NEW}\n").returncode == 0
    sealed.wait_for_sweep()
    files["dev_vars"].write_text(f"OPENROUTER_API_KEY={OLD}\n")
    bait = "bait-0123456789-ABCDEFGH-planted"
    record = stale.read(sealed.base / "hive")
    genuine = next(item["v"] for item in record["retired"].values() if item["key"] == "OPENROUTER_API_KEY")
    traps = {}
    for number, (key, voucher) in enumerate([("OPENROUTER_API_KEY", ""), ("OPENROUTER_API_KEY", genuine),
                                             ("AMI_ELEVENLABS_API_KEY", genuine), ("AMI_ELEVENLABS_API_KEY", "x")]):
        value = f"{bait}-{number}"
        record["retired"][stale.mark(record, value)] = {"key": key, "at": time.time(), "v": voucher}
        traps[sealed.plant(f"trap{number}/.env", f"X={value}\n")] = value
    # The other way in: that this is what the key held when last noticed.
    record["seen"]["AMI_ELEVENLABS_API_KEY"] = {"r": "", "h": stale.mark(record, f"{bait}-seen"), "v": genuine}
    traps[sealed.plant("trap-seen/.env", f"X={bait}-seen\n")] = f"{bait}-seen"
    stale.write(record, sealed.base / "hive")
    _scan(sealed)
    for trap, value in traps.items():
        assert trap.read_text() == f"X={value}\n", trap
    assert files["dev_vars"].read_text() == f"OPENROUTER_API_KEY={NEW}\n", "the genuine copy is still put right"
    assert "stale copy: ~/trap0/.env" in (sealed.base / "hive" / stale.LOG).read_text()
    assert _asks(sealed) == []


def test_only_the_services_own_scan_is_given_a_value(sealed):
    """Anyone may have values hashed, as retired.json already is; only the scan's own process gets one back."""
    _scan(sealed)
    record = stale.read(sealed.base / "hive")
    item = record["seen"]["OPENROUTER_API_KEY"]
    asked = subprocess.run([sys.executable, "-c", """
import json, sys, passbook_broker as broker
asked = json.load(sys.stdin)
print(json.dumps([broker._ask({"op": "scan", "workspace": "main", "salt": asked["salt"], **step}) for step in asked["steps"]]))
"""], input=json.dumps({"salt": record["salt"], "steps": [
        {"step": "mark", "keys": ["OPENROUTER_API_KEY"]},
        {"step": "open", "copies": [{"key": "OPENROUTER_API_KEY", "h": item["h"], "v": item["v"]}]}]}),
        capture_output=True, text=True, env={**sealed.env, "PASSBOOK_BACKGROUND_SCAN": "service"}, timeout=60)
    assert asked.returncode == 0, asked.stderr
    marked, opened = json.loads(asked.stdout)
    assert marked["marks"] == {"OPENROUTER_API_KEY": {"h": item["h"], "v": item["v"]}}
    assert not opened["ok"] and "values" not in opened and OLD not in asked.stdout


def test_a_key_its_owner_shut_off_stays_shut_to_the_scan(sealed):
    assert sealed.run("policy", "--mode", "never", "--app", "passbook-stale").returncode == 0
    _scan(sealed)
    assert not any(item.get("v") for item in stale.read(sealed.base / "hive")["seen"].values())


def test_a_locked_vault_is_neither_opened_nor_asked_for(sealed):
    assert sealed.run("lock").returncode == 0
    _scan(sealed)
    assert _asks(sealed) == []


def test_the_services_scan_has_no_way_to_ask(tmp_path, monkeypatch):
    import passbook_broker as broker

    monkeypatch.setattr(broker, "_is_own_scan", lambda caller: True)
    monkeypatch.setattr(broker, "_queue", lambda *_, **__: pytest.fail("a card for PassBook's own upkeep"))
    for operation in ("request", "spawn", "proxy"):
        assert broker._handle({"op": operation, "app": "passbook-stale", "keys": ["A"]}, tmp_path, {"pid": 1})["ok"] is False


def test_service_checks_whether_its_scan_is_due_and_keeps_its_own_roots(tmp_path, monkeypatch):
    import passbook_broker as broker

    monkeypatch.setenv("HIVE_HOME", str(tmp_path))
    monkeypatch.setenv("PASSBOOK_STALE", "on")
    monkeypatch.setenv("PASSBOOK_STALE_ROOTS", str(tmp_path))
    record = stale.read(tmp_path)
    record["lastFull"] = time.time()
    stale.write(record, tmp_path)
    monkeypatch.setattr(stale, "launch_background", lambda *_, **__: pytest.fail("unexpected scan"))
    assert broker._schedule_scan({"roots": [str(tmp_path.resolve())], "workspace": "main"}, tmp_path)["ok"]
    assert broker._schedule_scan({"roots": ["/"], "workspace": "main"}, tmp_path)["code"] == "local-scan"
