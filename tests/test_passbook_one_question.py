# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""One reading of the balances is one question to the owner, whatever they answer.

Liam, 2026-12-25, declined a card for 43 keys and it was back two seconds later. The reading asked for its keys as
a plain read, which can never be handed a guarded one; then it ran itself again as a process the broker starts, and
that run asked for all of them a second time. Allow would have brought the same second card. A real broker over an
encrypted store here, and the cards are counted from the broker's own queue.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_passbook_push_sealed import machine  # noqa: E402,F401
import passbook  # noqa: E402
import passbook_access as access  # noqa: E402
import passbook_broker  # noqa: E402
import passbook_cli  # noqa: E402
import passbook_vault as vault  # noqa: E402

from _platform import broker_marker, needs_a_posix_shell  # noqa: E402

pytestmark = [broker_marker(), needs_a_posix_shell]

APP = "balance-reader"
KEYS = ["API_KEY", "STRIPE_MANAGEMENT_API_KEY"]
# The run stands in for `passbook balances`: it says which keys it was handed, and asks no provider.
CHILD = "import os; print('handed', *[k for k in ('API_KEY', 'STRIPE_MANAGEMENT_API_KEY') if os.environ.get(k)])"


@pytest.fixture
def reader(machine, monkeypatch):  # noqa: F811
    home, run, _ = machine
    added = run(["add", "STRIPE_MANAGEMENT_API_KEY=made-up-stripe-value"])
    assert added.returncode == 0, added.stdout + added.stderr
    assert all(value.startswith("hive-sealed:")
               for name, value in passbook.parse_env_text((home / ".env").read_text()).items() if name in KEYS)
    policy = passbook_broker.read_policy()
    policy.setdefault("apps", {})[APP] = {"default": {"mode": "ask"}}
    passbook_broker.write_policy(policy)
    monkeypatch.setattr(passbook_cli, "_self_command", lambda: [sys.executable, "-c", CHILD])
    monkeypatch.setattr(sys, "argv", ["passbook"])
    yield home
    passbook.set_unsealer(None)
    passbook_broker.forget_owner_said()


def _set(reads: str, guarded: bool) -> None:
    policy = passbook_broker.read_policy()
    policy["reads"] = reads
    if guarded:
        access.set_guard("STRIPE_MANAGEMENT_API_KEY", policy, commands=["*"])
    passbook_broker.write_policy(policy)


def _read_with(answer: bool | None) -> tuple[list[list[str]], object]:
    """Read the balances' keys, answering every card with `answer`: the cards that came up, and the outcome."""
    box: dict = {}
    thread = threading.Thread(target=lambda: box.update(got=passbook_cli._balance_values(APP, KEYS)), daemon=True)
    thread.start()
    cards: dict[str, list[str]] = {}
    until = time.monotonic() + 30
    while thread.is_alive() and time.monotonic() < until:
        for item in (passbook_broker._ask({"op": "pending"}) or {}).get("pending", []):
            if item["id"] not in cards:
                cards[item["id"]] = sorted(item["keys"])
                if answer is not None:
                    passbook_broker._ask({"op": "resolve", "id": item["id"], "approve": answer})
        time.sleep(0.03)
    assert not thread.is_alive(), "the reading never finished"
    return list(cards.values()), box["got"]


@pytest.mark.parametrize("answer", [False, True, None], ids=["declined", "allowed", "unanswered"])
@pytest.mark.parametrize("reads,guarded", [("open", True), ("sealed", False), ("open", False)],
                         ids=["a guarded key", "sealed reads", "plain reads"])
def test_one_reading_puts_up_one_card(reader, capsys, reads, guarded, answer):
    _set(reads, guarded)
    cards, got = _read_with(answer)
    assert cards == [KEYS], "one card, naming every key it wants"
    handed = capsys.readouterr().out
    if isinstance(got, int):
        assert got == 0 and handed.split()[1:] == (KEYS if answer else [])
    else:
        values, _ = got
        opened = [name for name in KEYS if values.get(name) and not values[name].startswith("hive-sealed:")]
        assert opened == (KEYS if answer else [])


def test_a_no_is_for_that_reading_and_the_next_one_asks_again(reader, capsys):
    _set("open", False)
    assert _read_with(False)[0] == [KEYS]
    cards, got = _read_with(True)
    assert cards == [KEYS] and got[0]["API_KEY"] and not got[0]["API_KEY"].startswith("hive-sealed:")
