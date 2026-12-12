# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""The app's copy sends a secret only to the service the app runs (passbook_service.py).

Signing in used to type the vault's password into whatever listened on the
service's socket, a file any program running as you can replace. A review found
it (2026-11-29). These cover what is checked, that nothing is sent when the
check fails, and, where an interpreter has been staged, the real thing: a
genuine service signed in to, and two impostors refused.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

import passbook_broker  # noqa: E402
import passbook_service as service  # noqa: E402

POSIX = pytest.mark.skipif(not (sys.platform == "darwin" or sys.platform.startswith("linux")),
                           reason="the check reads the process table of macOS and Linux")


def _genuine(store: Path, runtime: dict) -> dict:
    return {"exe": str(runtime["python"]),
            "argv": [str(runtime["python"]), "-m", "passbook_broker", "--serve", f"--root={store}"],
            "env": {"PYTHONPATH": str(runtime["cli"]), "PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1",
                    "PYTHONDONTWRITEBYTECODE": "1"}}


@pytest.fixture
def layout(tmp_path):
    python = tmp_path / "Resources/runtime/bin/python3"
    python.parent.mkdir(parents=True)
    python.write_bytes(b"")
    cli = tmp_path / "Resources/cli"
    cli.mkdir()
    return {"python": python, "cli": cli}, tmp_path / "hive"


def test_the_apps_own_service_passes(layout):
    runtime, store = layout
    assert service.check(4242, store=store, runtime=runtime, looked=_genuine(store, runtime)) == ""


@pytest.mark.parametrize("change, said", [
    (lambda seen: seen.update(exe="/usr/bin/python3"), "not the app's interpreter"),
    (lambda seen: seen["argv"].__setitem__(2, "evil"), "not started as this store's service"),
    (lambda seen: seen["argv"].__setitem__(4, "--root=/somewhere/else"), "not started as this store's service"),
    (lambda seen: seen["argv"].append("--extra"), "not started as this store's service"),
    (lambda seen: seen["env"].update(PYTHONPATH="/tmp/mine"), "modules somewhere besides the app"),
    (lambda seen: seen["env"].update(PYTHONPATH=seen["env"]["PYTHONPATH"] + os.pathsep + "/tmp/mine"),
     "modules somewhere besides the app"),
    (lambda seen: seen["env"].pop("PYTHONSAFEPATH"), "PYTHONSAFEPATH"),
    (lambda seen: seen["env"].pop("PYTHONDONTWRITEBYTECODE"), "PYTHONDONTWRITEBYTECODE"),
    (lambda seen: seen["env"].update(PYTHONPYCACHEPREFIX="/tmp/cache"), "PYTHONPYCACHEPREFIX"),
    (lambda seen: seen["env"].update(PYTHONSTARTUP="/tmp/start.py"), "PYTHONSTARTUP"),
    (lambda seen: seen["env"].update(DYLD_INSERT_LIBRARIES="/tmp/x.dylib"), "DYLD_INSERT_LIBRARIES"),
    (lambda seen: seen["env"].update(LD_PRELOAD="/tmp/x.so"), "LD_PRELOAD"),
    (lambda seen: seen["env"].update(PASSBOOK_RULES_CHECK="off"), "PASSBOOK_RULES_CHECK"),
    (lambda seen: seen["env"].update(PASSBOOK_OWNER_CHECK="off"), "PASSBOOK_OWNER_CHECK"),
    (lambda seen: seen["env"].update(HIVE_ENV_FILES="/tmp/other.env"), "HIVE_ENV_FILES"),
])
def test_anything_else_is_refused_and_says_why(layout, change, said):
    runtime, store = layout
    seen = _genuine(store, runtime)
    change(seen)
    why = service.check(4242, store=store, runtime=runtime, looked=seen)
    assert why and said in why, why


def test_a_process_that_cannot_be_named_or_read_is_refused(layout):
    runtime, store = layout
    assert "would not say" in service.check(None, store=store, runtime=runtime)
    assert "could not be examined" in service.check(4242, store=store, runtime=runtime, looked={})


def test_the_environment_the_app_seals_is_one_the_check_accepts(layout):
    runtime, store = layout
    hostile = {"PATH": "/usr/bin", "HOME": "/Users/me", "PYTHONSTARTUP": "/tmp/s.py", "PYTHONPATH": "/tmp/mine",
               "PYTHONPYCACHEPREFIX": "/tmp/cache", "DYLD_INSERT_LIBRARIES": "/tmp/x.dylib", "LD_PRELOAD": "/x.so",
               "PASSBOOK_RULES_CHECK": "off", "HIVE_ENV_FILES": "/tmp/e", "__PYVENV_LAUNCHER__": "/x"}
    sealed = service.sealed_environment(hostile, runtime["cli"])
    assert sealed["PATH"] == "/usr/bin" and sealed["HOME"] == "/Users/me"
    seen = _genuine(store, runtime)
    seen["env"] = {name: value for name, value in sealed.items() if service._looked_at(name)}
    assert service.check(4242, store=store, runtime=runtime, looked=seen) == ""


def test_what_counts_as_a_secret_on_its_way_to_the_service():
    assert service.carries_secret({"op": "signin", "password": "x"})
    assert service.carries_secret({"op": "signin", "prf_secret": "x"})
    assert service.carries_secret({"op": "seal_values", "values": {"A": "1"}})
    assert service.carries_secret({"op": "managed", "action": "authorize-decide", "body": {"password": "x"}})
    assert service.carries_secret({"op": "managed", "action": "authorize-decide", "body": {"touchId": True}})
    assert not service.carries_secret({"op": "ping"})
    assert not service.carries_secret({"op": "signin", "password": ""})


def test_the_refusal_is_worded_as_the_window_looks_for_it():
    page = (REPO / "app/ui/index.html").read_text(encoding="utf-8")
    marker = page.split('const SERVICE_REFUSED = "', 1)[1].split('"', 1)[0]
    assert service.REFUSAL.startswith(marker)


# ── nothing is sent to a service that fails ────────────────────────────────


class _Listener:
    """Something listening where the service should be, keeping every byte it is sent."""

    # Answers like a real service whose vault is shut, as an impostor would: anything less is refused sooner,
    # by checks that are not the one under test.
    ANSWER = b'{"ok": true, "supported": true, "unlocked": false, "running": true}\n'

    def __init__(self, path: Path):
        self.got = b""
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen(4)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(1.0)
                try:
                    chunk = connection.recv(65536)
                except OSError:
                    chunk = b""
                self.got += chunk
                if chunk:
                    connection.sendall(self.ANSWER)

    def close(self):
        self.server.close()


@POSIX
def test_a_password_is_not_sent_to_a_listener_in_the_services_place(monkeypatch, layout):
    runtime, _ = layout
    root = Path(tempfile.mkdtemp(prefix="pbsvc", dir="/tmp"))
    try:
        listener = _Listener(passbook_broker.socket_path(root))
        monkeypatch.setattr(service, "own_runtime", lambda: runtime)

        answer = passbook_broker._ask({"op": "signin", "password": "correct horse battery"}, root=root, timeout=2.0)

        assert answer["ok"] is False and answer["code"] == "service-unverified"
        assert answer["error"].startswith(service.REFUSAL)
        assert "not the app's interpreter" in answer["why"]
        time.sleep(0.2)
        assert listener.got == b"", "something was sent before the check"

        # A request with nothing secret in it still goes: a status read is not what an impostor is after.
        assert passbook_broker._ask({"op": "ping"}, root=root, timeout=2.0)["ok"] is True
        assert b"ping" in listener.got and b"correct horse" not in listener.got
        listener.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


@POSIX
def test_any_other_copy_is_not_checked(monkeypatch):
    """The command in a terminal has no sealed interpreter to compare a service with, so it is not stopped here."""
    root = Path(tempfile.mkdtemp(prefix="pbsvc", dir="/tmp"))
    try:
        listener = _Listener(passbook_broker.socket_path(root))
        monkeypatch.setattr(service, "own_runtime", lambda: None)
        assert passbook_broker._ask({"op": "signin", "password": "pw"}, root=root, timeout=2.0)["ok"] is True
        listener.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ── where the service is started from ──────────────────────────────────────


def test_the_apps_copy_starts_the_service_sealed(monkeypatch, layout):
    runtime, _ = layout
    monkeypatch.setattr(service, "own_runtime", lambda: runtime)
    monkeypatch.setenv("PYTHONSTARTUP", "/tmp/s.py")
    monkeypatch.setenv("PASSBOOK_OWNER_CHECK", "off")
    if sys.platform.startswith("win"):
        pytest.skip("Windows starts the service as before")
    python, environment, modules = passbook_broker._service_program(Path("/anything"))
    assert python == runtime["python"] and modules == runtime["cli"]
    assert environment["PYTHONPATH"] == str(runtime["cli"]) and environment["PYTHONDONTWRITEBYTECODE"] == "1"
    assert "PYTHONSTARTUP" not in environment and "PASSBOOK_OWNER_CHECK" not in environment


def test_a_checkout_starts_its_own_service(monkeypatch, layout):
    """Tests and development runs use the code in front of them, never an installed app's."""
    runtime, _ = layout
    monkeypatch.setattr(service, "own_runtime", lambda: None)
    monkeypatch.setattr(service, "installed_app", lambda: {**runtime, "version": "999.0.0"})
    python, environment, _ = passbook_broker._service_program(REPO / "src")
    assert python == Path(sys.executable)


def test_an_installed_terminal_copy_starts_the_apps_service_when_it_is_new_enough(monkeypatch, layout, tmp_path):
    runtime, _ = layout
    installed = tmp_path / "lib/python3.12/site-packages/passbook_broker.py"
    installed.parent.mkdir(parents=True)
    installed.write_text("")
    monkeypatch.setattr(passbook_broker, "__file__", str(installed))
    monkeypatch.setattr(passbook_broker, "_package_version", lambda: "1.10.37")
    monkeypatch.setattr(service, "own_runtime", lambda: None)
    for name in [name for name in os.environ if name.upper().startswith(("PASSBOOK_", "HIVE_ENV_"))]:
        monkeypatch.delenv(name)
    if sys.platform.startswith("win"):
        pytest.skip("Windows starts the service as before")

    monkeypatch.setattr(service, "installed_app", lambda: {**runtime, "version": "1.10.37"})
    assert passbook_broker._service_program(installed.parent)[0] == runtime["python"]

    monkeypatch.setattr(service, "installed_app", lambda: {**runtime, "version": "1.10.36"})
    assert passbook_broker._service_program(installed.parent)[0] == Path(sys.executable), "an older app"

    monkeypatch.setattr(service, "installed_app", lambda: {**runtime, "version": "1.10.37"})
    monkeypatch.setenv("PASSBOOK_OWNER_CHECK", "off")
    assert passbook_broker._service_program(installed.parent)[0] == Path(sys.executable), \
        "a switch the app's service would drop"


# ── the real thing, where an interpreter has been staged ───────────────────

STAGED = REPO / "app/src-tauri/runtime/bin/python3"
PASSWORD = "maple orbit cactus"


@POSIX
@pytest.mark.skipif(not STAGED.is_file(), reason="no interpreter staged here (scripts/stage-runtime.py --runtime)")
def test_signing_in_reaches_the_apps_service_and_never_an_impostor():
    base = Path(tempfile.mkdtemp(prefix="pbapp", dir="/tmp"))
    try:
        resources = base / "R"
        (resources / "runtime").parent.mkdir(parents=True)
        os.symlink(STAGED.parent.parent, resources / "runtime")
        shutil.copytree(REPO / "src", resources / "cli", ignore=shutil.ignore_patterns("__pycache__"))
        hive, home = base / "h", base / "home"
        home.mkdir()
        python = resources / "runtime/bin/python3"
        # How the window starts its copy: no PASSBOOK_* (a release drops them), a home of its own so nothing of the
        # owner's is touched, and the app's seal.
        env = service.sealed_environment({"PATH": "/usr/bin:/bin", "HOME": str(home), "HIVE_HOME": str(hive)},
                                         resources / "cli")

        def cli(*args, stdin=""):
            return subprocess.run([str(python), str(resources / "cli/passbook_cli.py"), *args], input=stdin,
                                  capture_output=True, text=True, env=env, timeout=120)

        try:
            (hive).mkdir()
            (hive / ".env").write_text("ALPHA=a-value\n")
            made = cli("secure", "--password-stdin", stdin=PASSWORD + "\n")
            assert made.returncode == 0, made.stderr[-600:]
            assert cli("signout").returncode == 0
            genuine = cli("signin", "--password-stdin", stdin=PASSWORD + "\n")
            assert genuine.returncode == 0, genuine.stderr[-600:]
            assert service.REFUSAL not in genuine.stderr
        finally:
            cli("broker", "stop")

        # A listener in the service's place.
        sock = passbook_broker.socket_path(hive)
        sock.unlink(missing_ok=True)
        listener = _Listener(sock)
        refused = cli("signin", "--password-stdin", stdin=PASSWORD + "\n")
        listener.close()
        assert refused.returncode != 0 and service.REFUSAL in refused.stderr, refused.stderr[-600:]
        assert PASSWORD.encode() not in listener.got
        sock.unlink(missing_ok=True)

        # The app's own interpreter, started as the service, but with a bytecode folder anyone could fill.
        impostor = subprocess.Popen([str(python), "-m", "passbook_broker", "--serve", f"--root={hive}"],
                                    cwd=str(resources / "cli"), env={**env, "PYTHONPYCACHEPREFIX": str(base / "pyc")},
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if sock.exists():
                    break
                time.sleep(0.1)
            again = cli("signin", "--password-stdin", stdin=PASSWORD + "\n")
            assert again.returncode != 0 and "PYTHONPYCACHEPREFIX" in again.stderr, again.stderr[-600:]
        finally:
            impostor.terminate()
            impostor.wait(timeout=10)
    finally:
        shutil.rmtree(base, ignore_errors=True)
