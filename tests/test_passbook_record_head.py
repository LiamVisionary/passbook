# SPDX-License-Identifier: Apache-2.0
"""The access record's head: what notices a record that was cut short or rewritten."""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_stamp as stamp  # noqa: E402
from _platform import broker_marker  # noqa: E402

KEY = b"a key only the signed-in service holds"


def _sign(proof_hash: str) -> str:
    return hmac.new(KEY, proof_hash.encode("utf-8"), hashlib.sha256).hexdigest()


@pytest.fixture
def record(tmp_path, monkeypatch):
    monkeypatch.setenv("HIVE_HOME", str(tmp_path))
    stamp.set_head_signer(_sign)
    try:
        for app in ("deploy-tool", "the-read-to-hide", "something-else"):
            stamp.stamp(op="read", keys=["DEMO_KEY"], app=app, granted=True, reason="demo", root=tmp_path)
        yield tmp_path, stamp.proof_path(tmp_path)
    finally:
        stamp.set_head_signer(None)


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _rechained(rows: list[dict]) -> str:
    """The rows written out again with every hash recomputed: what somebody hiding a row would write."""
    out, previous = [], None
    for row in rows:
        row = {key: value for key, value in row.items() if key not in ("proofHash", "previousProofHash")}
        if previous:
            row["previousProofHash"] = previous
        row["proofHash"] = previous = stamp.proof_sha256(stamp.canonical_json(row))
        out.append(json.dumps(row, separators=(",", ":")))
    return "\n".join(out) + "\n"


def test_an_untouched_record_passes_both_checks(record):
    root, _path = record
    assert stamp.verify_chain(root=root)["ok"]
    assert stamp.verify_head(root=root)["state"] == "ok"


def test_dropping_the_newest_row_is_noticed(record):
    """Measured on 2026-11-29 before the head existed: `verify_chain` passed with the last row gone, because
    every row left still chained onto the one before it."""
    root, path = record
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    assert stamp.verify_chain(root=root)["ok"], "the hashes alone still agree"
    found = stamp.verify_head(root=root)
    assert found["ok"] is False and found["state"] == "altered" and "cut or rewritten" in found["detail"]


def test_removing_a_row_and_redoing_every_hash_is_noticed(record):
    """The other half of that measurement: one row removed from the middle and every hash after it recomputed
    passed too. The hashes are plain SHA-256; the head is a MAC under a key the rewriter does not have."""
    root, path = record
    rows = _rows(path)
    del rows[1]
    path.write_text(_rechained(rows), encoding="utf-8")
    assert stamp.verify_chain(root=root)["ok"]
    assert [row["app"] for row in _rows(path)] == ["deploy-tool", "something-else"]
    assert stamp.verify_head(root=root)["state"] == "altered"


def test_a_head_made_without_the_key_is_not_believed(record):
    root, path = record
    rows = _rows(path)
    del rows[1]
    path.write_text(_rechained(rows), encoding="utf-8")
    forged = {"v": 1, "last": _rows(path)[-1]["proofHash"], "at": "2026-11-29T00:00:00Z",
              "mac": hmac.new(b"a guess", _rows(path)[-1]["proofHash"].encode(), hashlib.sha256).hexdigest()}
    stamp.head_path(root).write_text(json.dumps(forged), encoding="utf-8")
    found = stamp.verify_head(root=root)
    assert found["state"] == "altered" and "not written by PassBook" in found["detail"]


def test_an_older_record_put_back_with_its_own_head_is_noticed_while_the_service_runs(record):
    """Both files were genuine once, so the MAC verifies. The service remembers the newest head it wrote."""
    root, path = record
    old_record, old_head = path.read_bytes(), stamp.head_path(root).read_bytes()
    stamp.stamp(op="read", keys=["DEMO_KEY"], app="after-the-copy", granted=True, root=root)
    path.write_bytes(old_record)
    stamp.head_path(root).write_bytes(old_head)
    found = stamp.verify_head(root=root)
    assert found["state"] == "altered" and "earlier copy" in found["detail"]


def test_rows_other_programs_append_afterwards_do_not_fail_the_check(record):
    root, _path = record
    stamp.set_head_signer(None)
    stamp.stamp(op="read", keys=["DEMO_KEY"], app="a-program-with-no-key", granted=True, root=root)
    stamp.set_head_signer(_sign)
    assert stamp.verify_head(root=root)["state"] == "ok"


def test_without_the_key_it_says_it_did_not_check(record):
    root, _path = record
    stamp.set_head_signer(None)
    found = stamp.verify_head(root=root)
    assert found["state"] == "unchecked" and found["ok"] is True


@broker_marker()
def test_the_signed_in_service_vouches_and_the_command_reports_a_cut_record(tmp_path, monkeypatch, capsys):
    """End to end, with a real vault and a real service: its rows carry the head, `passbook access --verify`
    asks it, and a record cut behind its back fails with the reason."""
    import passbook
    import passbook_broker
    import passbook_cli
    import passbook_vault as vault

    for leaked in ("HIVE_ENV_FILES", "APP_SANDBOX_CONTAINER_ID", "HIVE_WORKSPACE", "HIVE_WORKSPACE_ID"):
        monkeypatch.delenv(leaked, raising=False)
    monkeypatch.setenv("HIVE_HOME", str(tmp_path))
    monkeypatch.setenv("PASSBOOK_NO_NOTIFY", "1")
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    passbook.ensure(app="test")
    passbook.set_values({"ALPHA": "a-value"})
    profile = vault.create_profile("Owner", password="a properly long vault password", root=tmp_path)["id"]
    dek = vault.unlock_with_password(profile, "a properly long vault password", root=tmp_path)
    vault.seal_store(dek, profile_id=profile, root=tmp_path)
    started = passbook_broker.start()
    if not started.get("ok"):
        pytest.skip(f"the broker would not start here: {started.get('detail')}")
    try:
        assert (passbook_broker._ask({"op": "ledger"}) or {}).get("state") == "unchecked", "locked: no key, no claim"
        assert passbook_broker.signin(password="a properly long vault password", root=tmp_path).get("ok")
        assert (passbook_broker.request_through_broker(["ALPHA"], app="reader") or {}).get("ALPHA") == "a-value"
        assert (passbook_broker._ask({"op": "ledger"}) or {}).get("state") == "ok"
        assert stamp.head_path(tmp_path).exists()

        path = stamp.proof_path(tmp_path)
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")   # hide the read
        capsys.readouterr()
        assert passbook_cli.main(["access", "--verify"]) != 0
        said = capsys.readouterr()
        assert "cut or rewritten" in said.out + said.err
    finally:
        passbook_broker.stop()


# ── a record changed while the service is running ──────────────────────────
#
# The head was checked at sign-in and on request, and nowhere else: the service's next row chained onto
# whatever the file had become and signed a new head over it, so a record rewritten while the vault was open
# then checked as intact (review, 2026-12-02).


def test_a_row_hidden_while_the_service_runs_is_written_into_the_record(record):
    root, path = record
    path.write_text(_rechained([row for row in _rows(path) if row["app"] != "the-read-to-hide"]), encoding="utf-8")

    stamp.stamp(op="read", keys=["DEMO_KEY"], app="the-next-use", granted=True, reason="demo", root=root)

    rows = _rows(path)
    assert [row["app"] for row in rows[-2:]] == ["passbook-record", "the-next-use"]
    assert rows[-2]["granted"] is False and "changed outside PassBook" in rows[-2]["reason"]
    # The head is over the row that was asked for, and the chain to it holds: what was found is in the record.
    assert stamp.verify_head(root=root)["state"] == "ok"
    assert stamp.verify_chain(root=root)["ok"]


def test_rows_another_program_adds_are_not_an_alarm(record):
    """Commands write rows of their own, with no key to vouch with. The record moving on is ordinary."""
    root, path = record
    kept = dict(stamp._HEAD_WRITTEN), dict(stamp._HEAD_AT)
    assert kept[0] and kept[1], "the service remembers the row it vouched for, and where"
    stamp.set_head_signer(None)                 # another process: it holds no key
    stamp.stamp(op="use", keys=["DEMO_KEY"], app="a-command", granted=True, reason="demo", root=root)
    stamp.set_head_signer(_sign)                # back in the service
    stamp._HEAD_WRITTEN.update(kept[0]); stamp._HEAD_AT.update(kept[1])

    stamp.stamp(op="read", keys=["DEMO_KEY"], app="the-next-use", granted=True, reason="demo", root=root)

    assert [row["app"] for row in _rows(path)[-2:]] == ["a-command", "the-next-use"]
    assert "passbook-record" not in [row["app"] for row in _rows(path)]


def test_a_row_edited_after_the_services_last_one_is_noticed(record):
    root, path = record
    kept = dict(stamp._HEAD_WRITTEN), dict(stamp._HEAD_AT)
    stamp.set_head_signer(None)
    stamp.stamp(op="use", keys=["DEMO_KEY"], app="a-command", granted=True, reason="demo", root=root)
    stamp.set_head_signer(_sign)
    stamp._HEAD_WRITTEN.update(kept[0]); stamp._HEAD_AT.update(kept[1])
    rows = _rows(path)
    rows[-1]["app"] = "somebody-else"           # edited in place, its hash left as it was
    path.write_text("\n".join(json.dumps(row, separators=(",", ":")) for row in rows) + "\n", encoding="utf-8")

    stamp.stamp(op="read", keys=["DEMO_KEY"], app="the-next-use", granted=True, reason="demo", root=root)

    assert _rows(path)[-2]["app"] == "passbook-record"


def test_every_rewrite_is_noticed_not_only_the_first(record):
    root, path = record
    for round_ in range(2):
        path.write_text(_rechained([row for row in _rows(path) if row["app"] != "passbook-record"][:-1]),
                        encoding="utf-8")
        stamp.stamp(op="read", keys=["DEMO_KEY"], app=f"use-{round_}", granted=True, reason="demo", root=root)
        assert _rows(path)[-2]["app"] == "passbook-record", round_


def test_unlock_returns_while_audit_checks_the_previous_signed_row(tmp_path, monkeypatch):
    """Re-signing a large store must neither wait on the archive nor verify the new head in place of the old."""
    import threading
    import passbook_broker as broker
    import passbook_vault as vault

    for name in ("HIVE_ENV_FILES", "APP_SANDBOX_CONTAINER_ID", "HIVE_WORKSPACE", "HIVE_WORKSPACE_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HIVE_HOME", str(tmp_path))
    monkeypatch.setattr(vault, "SCRYPT_N", 1 << 12)
    password = "synthetic unlock test password"
    profile = vault.create_profile("Owner", password=password, root=tmp_path)["id"]
    payload = {"op": "signin", "workspace": "main", "profile": profile, "password": password}
    broker._forget_dek()
    assert broker._handle(payload, tmp_path)["ok"]
    broker._forget_dek()
    path = stamp.proof_path(tmp_path)
    # A missing signed row looks like an intact shorter record once a new sign-in has been appended.
    path.write_bytes(b"")
    entered, release, reported = threading.Event(), threading.Event(), threading.Event()
    original, record = stamp.recompute_proof_hash, broker._record
    stamp.stamp(op="read", keys=["DEMO"], app="demo", root=tmp_path)

    def paused(row):
        if row.get("app") == "demo":
            entered.set()
            release.wait(5)
        return original(row)

    def observe(*args, **kwargs):
        record(*args, **kwargs)
        if kwargs.get("app") == "passbook-record":
            reported.set()

    monkeypatch.setattr(stamp, "recompute_proof_hash", paused)
    monkeypatch.setattr(broker, "_record", observe)
    answers = []
    attempt = threading.Thread(target=lambda: answers.append(broker._handle(payload, tmp_path)))
    attempt.start()
    try:
        assert entered.wait(3)
        attempt.join(1)
        assert not attempt.is_alive(), "the window is still waiting for the history scan"
        assert answers[0]["ok"]
        assert broker._handle({"op": "vault", "workspace": "main"}, tmp_path)["unlocked"]
        assert _rows(path)[-1]["op"] == "signin"
        release.set()
        assert reported.wait(3)
        assert "cut or rewritten" in _rows(path)[-1]["reason"]
    finally:
        release.set()
        attempt.join(5)
        broker._forget_dek()
