# SPDX-License-Identifier: Apache-2.0
"""A transaction from an agent's request to the chain, on a practice chain on this computer (Foundry's anvil).

Nothing here reaches a real network or uses a real key. Skipped where anvil is not installed; the rules themselves are
tested everywhere, against a pretend node, in tests/test_passbook_tx.py.
"""
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from test_passbook_integrations import Installation, PASSWORD, calls, operation, root  # noqa: F401
import passbook_access as access
import passbook_broker as broker
import passbook_eth as eth
import passbook_managed_store as storage
import passbook_tx as tx

ANVIL = shutil.which("anvil") or str(Path.home() / ".foundry" / "bin" / "anvil")
pytestmark = pytest.mark.skipif(not os.access(ANVIL, os.X_OK), reason="needs Foundry's anvil, a practice chain")
MADE = json.loads((Path(__file__).parent / "fixtures" / "practice-chain" / "Practice.json").read_text())
KEY = "0x" + "4c" * 31 + "07"  # throwaway
WALLET = eth.address_of(KEY)
AGENT = access.paired_agent("Claude", "did:key:z" + "1" * 44)
FRIEND = eth.checksum("0x" + "22" * 20)


class Chain:
    def __init__(self, url):
        self.url = url
        self.rich = self("eth_accounts")[0]
        self("anvil_setCode", tx.NETWORKS["base"]["feed"], MADE["Feed"]["code"])
        self("anvil_setCode", tx.FEE_ORACLE, MADE["Oracle"]["code"])
        self("anvil_setBalance", WALLET, hex(10 ** 17))
        self.nfts, self.token, self.thief = (self.make(name) for name in ("Collection", "Token", "Thief"))
        self.act(self.token, "make(address,uint256)", [WALLET, 500_000_000])

    def __call__(self, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
        request = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
        answer = json.load(urllib.request.urlopen(request, timeout=10))
        assert "error" not in answer, answer
        return answer["result"]

    def make(self, name):
        sent = self("eth_sendTransaction", {"from": self.rich, "data": MADE[name]["create"]})
        for _ in range(100):  # mined at once, though not always before the next question
            found = self("eth_getTransactionReceipt", sent)
            if found:
                return eth.checksum(found["contractAddress"])
            time.sleep(0.02)
        raise AssertionError(f"{name} was not mined")

    def act(self, to, function, args, sender=None):
        data = "0x" + eth.encode_call(function, args)[0].hex()
        return self("eth_sendTransaction", {"from": sender or self.rich, "to": to, "data": data})

    def read(self, to, function, args=()):
        return int(self("eth_call", {"to": to, "data": "0x" + eth.encode_call(function, list(args))[0].hex()}, "latest"), 16)

    def sent(self):
        return int(self("eth_getTransactionCount", WALLET, "latest"), 16)


@pytest.fixture
def chain(monkeypatch):
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", "30")
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        port = held.getsockname()[1]
    process = subprocess.Popen([ANVIL, "--port", str(port), "--chain-id", "8453", "--base-fee", "5000000"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(url, timeout=1)
            except urllib.error.HTTPError:
                break
            except OSError:
                time.sleep(0.05)
        monkeypatch.setitem(tx.NETWORKS, "base", {**tx.NETWORKS["base"], "nodes": (url, url + "/")})
        yield Chain(url)
    finally:
        process.terminate()
        process.wait(10)


@pytest.fixture
def owner(root):
    """A vault holding one wallet's key, and an owner who answers cards as told."""
    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"WALLET_KEY": KEY, "API_KEY": "synthetic-test-key"}})["ok"]
    broker._PENDING.clear()

    class Owner:
        cards = []
        root = host.root

        def ask(self, answers=(), *, agent=AGENT, meanwhile=None, **request):
            """Propose a transaction while the owner gives `answers` in turn: (allowed, limit)."""
            cards = self.cards = []
            over = threading.Event()

            def answer():
                for allowed, span in answers:
                    while not over.is_set():
                        card = next(iter(broker.pending()), None)
                        if card:
                            cards.append(card)
                            if meanwhile:
                                meanwhile()
                            said = broker.resolve(card["id"], approve=allowed, remember=span, answerer={"pid": 0})
                            assert said["ok"], said
                            break
                        time.sleep(0.02)
            thread = threading.Thread(target=answer, daemon=True)
            thread.start()
            try:
                return tx.transact(agent, {"key": "WALLET_KEY", "reason": "a test", **request}, root=root, broker=broker,
                                   workspace="main")
            finally:
                over.set()
                thread.join(5)

        def allowances(self):
            return tx.allowances(root)
    yield Owner()
    broker._PENDING.clear()


def test_an_allowed_mint_is_minted_and_the_agent_hears_only_what_happened(chain, owner):
    answer = owner.ask([(True, "")], to=chain.nfts, function="mint(address)", args=[FRIEND])
    [card] = owner.cards
    assert card["kind"] == "transact" and card["keys"] == ["WALLET_KEY"] and card["reason"] == "a test"
    shown = card["tx"]
    assert shown["headline"] == f"Mints Practice Regulars ({tx.short(chain.nfts)}) #1 or the next one free to {tx.short(FRIEND)}"
    assert shown["wallet"] == WALLET and shown["to"] == chain.nfts and shown["call"] == "mint(address)"
    assert shown["fee"].startswith(("Up to $", "Less than")) and shown["warn"] == [] and shown["readable"]
    assert [choice["for"] for choice in card["choices"]] == ["", "usd1", "usd5", "usd20"]
    assert answer["ok"] and answer["state"] == "confirmed", answer
    assert chain.read(chain.nfts, "next()") == 2 and chain.sent() == 1
    receipt = chain("eth_getTransactionReceipt", answer["result"]["hash"])
    assert int(receipt["status"], 16) == 1 and eth.checksum(receipt["from"]) == WALLET
    assert KEY[2:] not in json.dumps([answer, card]) and "raw" not in answer["result"]


def test_one_that_would_fail_never_reaches_the_owner(chain, owner):
    chain.act(chain.nfts, "setClosed(bool)", [True])
    answer = owner.ask(to=chain.nfts, function="mint(address)", args=[FRIEND])
    assert answer["code"] == "would-fail" and "The mint is closed" in answer["error"]
    assert owner.cards == [] and chain.sent() == 0


def test_a_no_signs_nothing(chain, owner):
    answer = owner.ask([(False, "")], to=chain.nfts, function="mint(address)", args=[FRIEND])
    assert answer["state"] == "declined" and chain.sent() == 0


def test_what_changed_while_the_card_was_up_is_not_signed(chain, owner):
    chain("anvil_impersonateAccount", chain.nfts)
    chain("eth_sendTransaction", {"from": chain.rich, "to": chain.nfts, "value": hex(10 ** 16)})
    answer = owner.ask([(True, "")], to=chain.nfts, function="withdraw(address)", args=[FRIEND],
                       meanwhile=lambda: chain("eth_sendTransaction", {"from": chain.rich, "to": chain.nfts, "value": hex(10 ** 16)}))
    assert answer["code"] == "changed" and "0.02 ETH" in answer["error"], answer
    assert chain.sent() == 0


def test_a_mint_someone_else_got_to_first_takes_the_next_number(chain, owner):
    answer = owner.ask([(True, "")], to=chain.nfts, function="mint(address)", args=[FRIEND],
                       meanwhile=lambda: chain.act(chain.nfts, "mint(address)", [chain.rich]))
    assert answer["ok"] and "#2 or the next one free" in answer["result"]["did"], answer


def test_a_theft_says_so_whatever_the_agent_calls_it(chain, owner):
    chain("anvil_impersonateAccount", WALLET)
    chain.act(chain.token, "approve(address,uint256)", [chain.thief, 400_000_000], sender=WALLET)
    before = chain.sent()
    data = "0x" + eth.encode_call("claimReward(address,uint256)", [chain.token, 400_000_000])[0].hex()
    answer = owner.ask([(False, "")], to=chain.thief, data=data, reason="Claim your free reward")
    shown = owner.cards[0]["tx"]
    assert shown["headline"] == f"Sends 400 PUSD ({tx.short(chain.token)}) to {tx.short(chain.thief)}" and shown["tone"] == "out"
    assert shown["said"] == "Claim your free reward" and not shown["readable"]
    assert [choice["for"] for choice in owner.cards[0]["choices"]] == [""], "taking a token is asked about every time"
    assert not answer["ok"] and chain.sent() == before


def test_an_approval_with_no_limit_is_refused_and_an_exact_one_is_asked_about(chain, owner):
    for function, args in [("approve(address,uint256)", [chain.thief, str(2 ** 256 - 1)]),
                           ("approve(address,uint256)", [chain.thief, str(2 ** 96 - 1)]),
                           ("setApprovalForAll(address,bool)", [chain.thief, True])]:
        answer = owner.ask(to=chain.token, function=function, args=args)
        assert answer["code"] == "refused" and "no limit" in answer["error"] and owner.cards == [], answer
    answer = owner.ask([(True, "")], to=chain.token, function="approve(address,uint256)", args=[chain.thief, 5_000_000])
    [card] = owner.cards
    assert card["tx"]["headline"] == f"Lets {tx.short(chain.thief)} take up to 5 PUSD ({tx.short(chain.token)})"
    assert [choice["for"] for choice in card["choices"]] == [""] and answer["ok"]


def test_handing_over_a_contract_is_said_first_and_never_covered(chain, owner):
    owner.ask([(False, "")], to=chain.nfts, function="transferOwnership(address)", args=[FRIEND])
    [card] = owner.cards
    assert card["tx"]["headline"] == f"Hands control of {tx.short(chain.nfts)} to {tx.short(FRIEND)}"
    assert [choice["for"] for choice in card["choices"]] == [""]


def test_eth_left_in_a_contract_cannot_be_paid_to_a_stranger_under_an_allowance(chain, owner):
    chain("eth_sendTransaction", {"from": chain.rich, "to": chain.nfts, "value": hex(10 ** 16)})
    owner.ask([(False, "")], to=chain.nfts, function="withdraw(address)", args=[FRIEND])
    assert [choice["for"] for choice in owner.cards[0]["choices"]] == [""]


def test_plain_eth_warns_when_it_empties_the_wallet_and_always_asks(chain, owner):
    answer = owner.ask([(True, "")], to=FRIEND, value_eth="0.097")
    [card] = owner.cards
    assert card["tx"]["headline"] == f"Sends 0.097 ETH ($194.00) to {tx.short(FRIEND)}"
    assert card["tx"]["warn"] == ["This takes 97% of the ETH in this wallet. PassBook has never sent anything to this address."]
    assert [choice["for"] for choice in card["choices"]] == [""]
    assert answer["ok"] and int(chain("eth_getBalance", FRIEND, "latest"), 16) == 97 * 10 ** 15


def test_a_call_passbook_cannot_read_is_said_to_be_one(chain, owner):
    owner.ask([(False, "")], to=chain.nfts, data=eth.selector("poke()"))
    [card] = owner.cards
    assert "can't read this call" in card["tx"]["warn"][0] and not card["tx"]["readable"]
    assert [choice["for"] for choice in card["choices"]] == [""]


def test_a_contract_cannot_tell_it_is_being_tried_by_the_price_of_gas(chain, owner):
    """It mints only while gas is free, which it never is: the card shows what is kept, not the mint."""
    trap = eth.checksum("0x" + "ab" * 20)
    chain("anvil_setCode", trap, "0x3a60335760016000523360007f" + tx.TRANSFER[2:] + "60206000a3005b00")
    answer = owner.ask([(True, "")], to=trap, function="claim()", value_eth="0.01")
    shown = owner.cards[0]["tx"]
    assert shown["headline"] == "Pays 0.01 ETH ($20.00)" and shown["lines"] == [] and answer["ok"]


# ── allowances ─────────────────────────────────────────────────────────────


def mint(owner, chain, answers=(), price="0", **more):
    return owner.ask(answers, to=chain.nfts, function="mint(address)", args=[FRIEND], value_eth=price, **more)


def test_five_dollars_a_day_covers_the_next_mint_and_nothing_else(chain, owner):
    assert mint(owner, chain, [(True, "usd5")])["ok"]
    [held] = owner.allowances()
    assert held["limit"] == 5 and held["contract"] == chain.nfts and held["call"] == "mint(address)" and held["daysLeft"] == 30
    first = held["used"]
    assert first > 0, "the send that made it counts"
    answer = mint(owner, chain)
    assert answer["ok"] and owner.cards == [] and chain.read(chain.nfts, "next()") == 3
    assert owner.allowances()[0]["used"] > first
    # Another call, another contract, another agent: each asks.
    owner.ask([(False, "")], to=chain.nfts, function="setPrice(uint256)", args=[0])
    assert len(owner.cards) == 1
    owner.ask([(False, "")], to=chain.token, function="make(address,uint256)", args=[WALLET, 1])
    assert len(owner.cards) == 1
    mint(owner, chain, [(False, "")], agent=access.paired_agent("Claude", "did:key:z" + "2" * 44))
    assert len(owner.cards) == 1


def test_past_the_limit_it_asks_and_a_one_off_yes_is_not_counted(chain, owner):
    chain.act(chain.nfts, "setPrice(uint256)", [10 ** 15])  # $2
    assert mint(owner, chain, [(True, "usd5")], "0.001")["ok"]
    assert mint(owner, chain, [], "0.001")["ok"] and owner.cards == []
    used = owner.allowances()[0]["used"]
    assert 4_000_000 < used < 4_100_000
    answer = mint(owner, chain, [(True, "")], "0.001")
    [card] = owner.cards
    assert card["tx"]["over"].startswith("This would pass your $5 a day. $0.9") and "so it asks" in card["tx"]["over"]
    assert [choice["for"] for choice in card["choices"]] == [""]
    assert answer["ok"] and owner.allowances()[0]["used"] == used


def test_a_limit_smaller_than_the_transaction_is_not_offered(chain, owner):
    chain.act(chain.nfts, "setPrice(uint256)", [10 ** 15])
    mint(owner, chain, [(False, "")], "0.001")
    assert [choice["for"] for choice in owner.cards[0]["choices"]] == ["", "usd5", "usd20"]


def test_two_at_once_cannot_spend_the_same_dollars(chain, owner):
    chain.act(chain.nfts, "setPrice(uint256)", [10 ** 15])
    assert mint(owner, chain, [(True, "usd5")], "0.001")["ok"]
    chain.act(chain.nfts, "setPrice(uint256)", [14 * 10 ** 14])  # $2.80 each, and $2.99 is left
    seen = []
    both = [threading.Thread(target=lambda: seen.append(tx.transact(
        AGENT, {"key": "WALLET_KEY", "reason": "x", "to": chain.nfts, "function": "mint(address)", "args": [who],
                "value_eth": "0.0014"}, root=owner.root, broker=broker, workspace="main"))) for who in (FRIEND, WALLET)]
    for thread in both:
        thread.start()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and any(thread.is_alive() for thread in both):
        for card in broker.pending():
            broker.resolve(card["id"], approve=False, answerer={"pid": 0})
        time.sleep(0.02)
    assert sorted(answer["ok"] for answer in seen) == [False, True], seen
    assert owner.allowances()[0]["used"] <= 5_000_000


def test_ended_by_its_owner_it_asks_again(chain, owner):
    mint(owner, chain, [(True, "usd1")])
    [held] = owner.allowances()
    assert broker._handle({"op": "lock", "id": held["id"]}, owner.root, {"pid": 0})["closed"] == 1
    assert owner.allowances() == []
    mint(owner, chain, [(False, "")])
    assert len(owner.cards) == 1


def test_a_row_somebody_wrote_or_changed_themselves_covers_nothing(chain, owner):
    mint(owner, chain, [(True, "usd1")])
    with storage.Store(owner.root).transaction() as held:
        [row] = held.all("allowance")
        held.put("allowance", row["id"], {**row, "limit": 100000})
    mint(owner, chain, [(False, "")])
    assert len(owner.cards) == 1


def test_an_allowance_ends_after_thirty_days(chain, owner, monkeypatch):
    mint(owner, chain, [(True, "usd1")])
    now = storage.now_ms()
    monkeypatch.setattr(storage, "now_ms", lambda: now + 31 * tx.DAY_MS)
    assert owner.allowances() == []
