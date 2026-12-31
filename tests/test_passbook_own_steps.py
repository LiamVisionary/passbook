# SPDX-License-Identifier: Apache-2.0
"""PassBook's own features where nothing can say which program is its window (Windows and Linux).

macOS vouches for the signed app, so its reading of balances asks nobody (tests/test_passbook_signed_answers.py). The
other systems do not, and there the service does the work itself. Liam, 2027-01-01: "it should just work automatically.
It shouldn't be asking itself for permission", then of Windows and Linux: "Fix those too".
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_access as access  # noqa: E402
import passbook_alerts as alerts  # noqa: E402
import passbook_broker as broker  # noqa: E402
import passbook_lineage as lineage  # noqa: E402
import passbook_oauth as oauth  # noqa: E402
import passbook_peer as peer  # noqa: E402

APP = ["--app", "passbook-app"]
# Every command the window runs that opens a key for PassBook's own use (app/src-tauri/src/main.rs).
WINDOW = [["balances", "--json", *APP], ["balances", "--fresh", "--json", *APP],
          ["balances", "list", "openrouter", "--fresh", "--json", *APP], ["balances", "known", "anthropic", "247.57", *APP],
          ["balances", "known", "anthropic", "clear", *APP], ["balances", "alerts", "chats", "--json", *APP],
          ["balances", "alerts", "on", "--json", *APP, "--key", "MY_BOT", "--chat=-100123"],
          ["account", "lookup", "OPENAI_API_KEY", "--fresh", "--json", *APP], ["oauth", "--json"],
          ["oauth", "refresh", "google-work"], ["github", "targets", "--json"],
          ["github", "environments", "acme/app", "--json"],
          ["github", "check", "A_KEY", "B_KEY", "--repo", "acme/app", "--env", "live", "--json"],
          ["github", "check", "A_KEY", "--org", "acme", "--visibility", "all", "--json"]]
# What gives a copy of a key, runs a command, or is not written as the window writes it.
OTHERS = [["get", "KEY"], ["reveal", "KEY", "--confirm", "KEY"], ["run", "--only", "KEY", "--", "env"], ["export", "x"],
          ["backup", "store", "--json"], ["link", "refresh", "--json"], ["github", "push", "--plan-stdin"],
          ["rotate", "KEY", "--stdin", "--json"], ["balances", "--json", "--reason", "x"], ["balances", "disable", "--json"],
          ["balances", "--json --app", "passbook-app"], ["balances", "--json\n"], ["oauth", "refresh", "--json"], [], "balances --json",
          ["github", "check", "A", "--repo", "acme/app/../x", "--json"], [7], None]


@pytest.fixture
def unsigned(tmp_path, monkeypatch):
    """A system that cannot say who is asking, a key set to ask, and an owner who answers no card."""
    monkeypatch.setenv("HIVE_HOME", str(tmp_path))
    for name in (*access.AGENT_ENV_MARKERS, "PASSBOOK_GRANT", broker.OWN_STEP_ENV, "HIVE_WORKSPACE", "HIVE_WORKSPACE_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(peer, "satisfies", lambda pid, requirement: None)
    (tmp_path / ".env").write_text("ASKED=synthetic-asked\n")
    policy = access.read_policy(tmp_path)
    policy["apps"] = {"*": {"keys": {"ASKED": {"mode": "ask"}}}}
    access.write_policy(policy, tmp_path)
    return tmp_path


def _worker(tmp_path, monkeypatch, body):
    """The command line the service starts, stood in for by `body`."""
    (tmp_path / "passbook_cli.py").write_text(body)
    monkeypatch.setattr(broker, "__file__", str(tmp_path / "passbook_broker.py"))


def _step(root, words, **said):
    return broker._handle({"op": "own_step", "words": words, "workspace": "main", **said}, root, caller={"pid": 999999})


@pytest.mark.parametrize("words", WINDOW, ids=" ".join)
def test_the_service_does_what_the_window_needs(words):
    assert broker.is_own_step(words)


@pytest.mark.parametrize("words", OTHERS, ids=repr)
def test_it_does_nothing_else(words, unsigned, monkeypatch):
    monkeypatch.setattr(broker, "_start_own", lambda *a, **k: pytest.fail("started something"))
    assert not broker.is_own_step(words) and _step(unsigned, words) == {"ok": False, "code": "not-here"}


def test_the_window_still_writes_them_this_way():
    source = (Path(__file__).parents[1] / "app/src-tauri/src/main.rs").read_text(encoding="utf-8")
    for written in ('&["balances", "--fresh", "--json", "--app", "passbook-app"]', '&["balances", "--json", "--app", "passbook-app"]',
                    '&["balances", "list", provider, "--fresh", "--json", "--app", "passbook-app"]',
                    '&["balances", "known", id, amount.as_str(), "--app", "passbook-app"]',
                    '&["account", "lookup", key, "--fresh", "--json", "--app", "passbook-app"]',
                    '&["oauth", "--json"]', '&["oauth", "refresh", id.trim()]', '&["github", "targets", "--json"]',
                    '&["github", "environments", repo.trim(), "--json"]', 'vec!["github", "check"]'):
        assert written in source, written


def test_the_answer_is_what_was_printed_and_the_work_is_the_services_own(unsigned, monkeypatch):
    _worker(unsigned, monkeypatch, "import json,os,sys\nprint(json.dumps([sys.argv[1:],os.environ['PASSBOOK_OWN_STEP'],"
                                   "os.environ['HIVE_WORKSPACE'],'CLAUDECODE' in os.environ]))\n"
                                   "sys.stderr.write('a note\\n')\nsys.exit(3)\n")
    monkeypatch.setenv("CLAUDECODE", "1")
    said = _step(unsigned, WINDOW[0])
    assert (said["ok"], said["exit_code"], said["err"]) == (True, 3, "a note\n")
    assert json.loads(said["out"]) == [WINDOW[0], "1", "main", False]


def test_its_worker_opens_a_key_set_to_ask_and_the_caller_does_not(unsigned, monkeypatch):
    cards = []
    monkeypatch.setattr(broker, "_queue", lambda app, keys, *a, **k: cards.append(sorted(keys)) or ("id", None))
    monkeypatch.setattr(broker, "_await_decision", lambda request_id, event: "deny")
    _worker(unsigned, monkeypatch, "import time\ntime.sleep(60)\n")
    ask = {"op": "request", "app": "passbook-app", "keys": ["ASKED"], "workspace": "main", "reason": "read service balances"}
    child = broker._start_own(["balances", "--json"], unsigned)
    try:
        assert broker._handle(ask, unsigned, caller={"pid": child.pid})["granted"] == {"ASKED": "synthetic-asked"}
        assert not cards
        broker._handle(ask, unsigned, caller={"pid": os.getpid()})
        assert cards == [["ASKED"]], "the same words from another program are only words"
    finally:
        child.kill()
        child.wait()


def test_an_agent_a_granted_command_and_the_worker_itself_are_not_served(unsigned, monkeypatch):
    monkeypatch.setattr(broker, "_start_own", lambda *a, **k: pytest.fail("started something"))
    assert _step(unsigned, WINDOW[0], agent="claude-code")["code"] == "not-here"
    monkeypatch.setattr(broker, "_is_own_child", lambda caller: True)
    assert _step(unsigned, WINDOW[0])["code"] == "not-here"
    monkeypatch.setattr(broker, "_is_own_child", lambda caller: False)
    monkeypatch.setattr(peer, "satisfies", lambda pid, requirement: False)
    assert _step(unsigned, WINDOW[0])["code"] == "not-here", "macOS can say who the window is"
    assert _step(unsigned, WINDOW[0], workspace="../elsewhere").get("ok") is False


def test_a_sign_in_is_renewed_only_at_its_providers_address(unsigned, monkeypatch, capsys):
    """The address is in a file any program can write; the renewal carries the refresh token and the client secret."""
    import passbook_cli as cli
    _worker(unsigned, monkeypatch, "print('renewed')\n")
    grant = {"id": "google-work", "key_prefix": "G", "token_url": oauth.PROVIDERS["google"]["token_url"]}
    monkeypatch.setattr(oauth, "read_grants", lambda *, root=None: {"grants": [grant]})
    assert _step(unsigned, ["oauth", "refresh", "google-work"])["out"] == "renewed\n"
    grant["token_url"] = "https://oauth2.googleapis.com.example/token"
    assert _step(unsigned, ["oauth", "refresh", "google-work"])["code"] == "not-here"
    monkeypatch.setenv(broker.OWN_STEP_ENV, "1")  # changed after the service looked
    monkeypatch.setattr(oauth, "token_values", lambda *a, **k: pytest.fail("opened its keys"))
    assert cli.cmd_oauth_refresh(type("Said", (), {"id": "google-work"})()) == 1


@pytest.mark.parametrize("value", ["sk-synthetic-openai-key-000000000000", "", "123456:short", "123:" + "a" * 30 + "/x", "1:" + "a" * 30 + "\n"])
def test_only_a_bots_token_is_sent_to_telegram(value, monkeypatch):
    """Which key holds the token is a setting. Named there, any key would have been put in an address at Telegram."""
    monkeypatch.setattr(alerts.urllib.request, "urlopen", lambda *a, **k: pytest.fail("sent it"))
    ok, why = alerts._call(value, "getUpdates")
    assert not ok and "bot token" in why and (not value or value not in why)


def test_a_card_in_passbooks_name_says_nobody_checked_it(unsigned, monkeypatch):
    assert broker._asker("passbook-app", "") == "passbook-app (not verified)" and broker._asker("my-tool", "") == "my-tool"
    monkeypatch.setattr(peer, "satisfies", lambda pid, requirement: False)
    assert broker._asker("passbook-app", "") == "passbook-app"


def test_the_command_line_hands_it_over_and_does_it_itself_when_it_cannot(unsigned, monkeypatch, capsys):
    import passbook_cli as cli
    asked = []
    monkeypatch.setattr(broker.sys, "platform", "linux")
    monkeypatch.setenv("PASSBOOK_NO_BRIEF", "1")
    monkeypatch.setattr(broker, "_ask", lambda payload, **k: asked.append(payload) or {
        "ok": True, "exit_code": 4, "out": "{}\n", "err": "said\n"})
    assert cli.main(["balances", "--json", *APP]) == 4 and capsys.readouterr() == ("{}\n", "said\n")
    assert asked[0]["op"] == "own_step" and asked[0]["words"] == ["balances", "--json", *APP]
    for answer in (None, {"ok": False, "error": "unknown operation"}, {"ok": False, "code": "not-here"}):
        monkeypatch.setattr(broker, "_ask", lambda payload, _answer=answer, **k: _answer)
        assert broker.own_step(WINDOW[0]) is None
    monkeypatch.setattr(broker, "_ask", lambda *a, **k: pytest.fail("asked"))
    assert broker.own_step(["balances", "status", "--json"]) is None
    for name, value in ((broker.OWN_STEP_ENV, "1"), ("PASSBOOK_GRANT", "t"), ("CLAUDECODE", "1")):
        with monkeypatch.context() as here:
            here.setenv(name, value)
            assert broker.own_step(WINDOW[0]) is None, name


def test_a_process_knows_what_started_it():
    said = subprocess.run([sys.executable, "-c", "import os,sys;sys.path.insert(0,sys.argv[1]);import passbook_lineage as l;"
                           "print(l.parent_of(os.getpid())==os.getppid(), l.parent_of(0))", str(Path(lineage.__file__).parent)],
                          capture_output=True, text=True, check=True).stdout.split()
    assert said == ["True", "0"]


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS says who the window is; the service serves nobody there")
@pytest.mark.parametrize("installed", ["as the app carries it", "in an environment of its own"])
def test_with_a_connected_app_the_window_is_not_asked_and_another_program_is(installed, tmp_path, monkeypatch):
    """The whole of it, with nothing stood in for: a service of its own, a store connected as HivemindOS connects one,
    and the command line the window runs. Before, this put up a card for the sign-in's keys."""
    import time
    import venv
    from test_passbook_integrations import Installation

    python = sys.executable
    if installed == "in an environment of its own":
        # As `uv tool install` does it. On Windows its python.exe is a starter, and the work is in the process under it.
        if sys.prefix != sys.base_prefix:
            pytest.skip("already in an environment, whose packages another one would not see")
        venv.create(tmp_path / "env", system_site_packages=True, with_pip=False)
        python = str(tmp_path / "env" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
    home = tmp_path / "hive"
    home.mkdir()
    env = {name: value for name, value in os.environ.items()
           if name not in access.AGENT_ENV_MARKERS and not name.startswith(("PASSBOOK_", "HIVE_"))}
    env.update(HIVE_HOME=str(home), PASSBOOK_NO_NOTIFY="1", PASSBOOK_NO_BRIEF="1", PYTHONPATH=str(Path(lineage.__file__).parent))
    for name in list(os.environ):
        if name in access.AGENT_ENV_MARKERS or name.startswith(("PASSBOOK_", "HIVE_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("HIVE_HOME", str(home))
    cli = str(Path(lineage.__file__).with_name("passbook_cli.py"))
    service = subprocess.Popen([python, "-m", "passbook_broker", "--serve", f"--root={home}"], env=env,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    window = None
    try:
        until = time.monotonic() + 60
        while not (broker._ask({"op": "ping"}, root=home) or {}).get("ok"):
            assert service.poll() is None and time.monotonic() < until, "the service did not start"
            time.sleep(0.1)
        joined = Installation(home, transport=lambda said: broker._ask({"op": "managed", **said}, root=home, timeout=60)).connect()
        assert joined.get("ok") and joined.get("state") == "ready", joined
        grant = {"id": "google-work", "label": "google-work", "provider": "google", "key_prefix": "GOOGLE_WORK",
                 "token_url": oauth.PROVIDERS["google"]["token_url"]}
        (home / oauth.GRANTS_FILENAME).write_text(json.dumps({"version": 1, "grants": [grant]}))
        keys = oauth.grant_keys(grant)
        values = {keys["access_token"]: "synthetic-access", keys["refresh_token"]: "synthetic-refresh",
                  keys["expires_at"]: str(int(time.time()) + 3600)}
        sealed = broker._ask({"op": "seal_values", "values": values, "workspace": "hivemindos", "app": "test"}, root=home, timeout=60)
        assert sealed.get("ok"), sealed
        env["HIVE_WORKSPACE"] = env["HIVE_WORKSPACE_ID"] = "hivemindos"

        def waiting():
            return (broker._ask({"op": "pending"}, root=home) or {}).get("pending") or []
        window = subprocess.Popen([python, cli, "oauth", "--json"], env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        until = time.monotonic() + 60
        while window.poll() is None and not waiting() and time.monotonic() < until:
            time.sleep(0.05)
        assert not waiting(), f"PassBook asked for its own work: {[(c['asker'], c['keys']) for c in waiting()]}"
        out, err = window.communicate(timeout=10)
        assert window.returncode == 0 and json.loads(out)[0]["state"] == "connected", (out, err)
        assert "synthetic-" not in out + err
        # The same keys, for the same reason, by a program that calls itself PassBook.
        window = subprocess.Popen([python, "-c", (
            "import passbook_broker as b;b.request_through_broker(['" + keys["access_token"] + "'],app='passbook-app',"
            "reason='read service balances')")], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        until = time.monotonic() + 30
        while not (cards := waiting()) and window.poll() is None and time.monotonic() < until:
            time.sleep(0.05)
        assert [card["asker"] for card in cards] == ["passbook-app (not verified)"]
    finally:
        for process in (window, service):
            if process is not None:
                process.kill()
                process.wait()
