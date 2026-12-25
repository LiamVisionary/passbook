# SPDX-License-Identifier: Apache-2.0
"""What PassBook does with a proposed transaction when the network, a node or an answer is not what it should be.

A pretend chain in memory, so this runs everywhere. The same path on a real (practice) chain: test_passbook_tx_chain.py.
"""
import io
import socket
import threading
import time
import urllib.error

import pytest

from test_passbook_integrations import Installation, PASSWORD, calls, operation, root  # noqa: F401
import passbook_access as access
import passbook_agents as pa
import passbook_broker as broker
import passbook_eth as eth
import passbook_managed_store as storage
import passbook_tx as tx

KEY = "0x" + "4c" * 31 + "07"  # throwaway
WALLET = eth.address_of(KEY)
DID = "did:key:z" + "1" * 44
AGENT = access.paired_agent("Claude", DID)
SHOP, FRIEND, STRANGER = (eth.checksum("0x" + two * 20) for two in ("c1", "22", "66"))
NODES = tx.NETWORKS["base"]["nodes"]


def topic(address):
    return "0x" + "0" * 24 + address[2:].lower()


def word(number):
    return format(number, "064x")


def string(text):
    raw = text.encode()
    return "0x" + word(32) + word(len(raw)) + raw.hex().ljust(64, "0")


def log(kind, *topics, data="0x", at=SHOP):
    return {"address": at.lower(), "topics": [kind, *topics], "data": data}


class Pretend:
    """Three nodes that say the same, unless `lies` gives one of them another answer: {(node index, method): function}."""

    def __init__(self):
        self.lies, self.sent, self.asked = {}, [], []
        self.confirms, self.ok, self.price, self.balance = True, True, 2000 * 10 ** 8, 10 ** 17
        self.logs = [log(tx.TRANSFER, topic(tx.ZERO), topic(FRIEND), "0x" + word(1))]
        self.fails = ""
        self.now = int(time.time())

    def __call__(self, node, method, params):
        self.asked.append((node, method))
        lie = self.lies.get((NODES.index(node), method))
        if lie:
            return lie(params)
        return getattr(self, method)(params)

    def eth_chainId(self, _):
        return hex(8453)

    def eth_getBlockByNumber(self, _):
        return {"number": hex(100), "hash": "0xabc", "timestamp": hex(self.now), "baseFeePerGas": hex(5_000_000)}

    def eth_getCode(self, params):
        return "0x6001" if params[0] == SHOP else "0x"

    def eth_getBalance(self, _):
        return hex(self.balance)

    def eth_simulateV1(self, params):
        call = params[0]["blockStateCalls"][0]["calls"][0]
        if self.fails:
            return [{"calls": [{"status": "0x0", "gasUsed": "0x1", "logs": [], "returnData": "0x", "error": {"message": self.fails}}]}]
        value = int(call["value"], 16)
        paid = [log(tx.TRANSFER, topic(WALLET), topic(call["to"]), data="0x" + word(value), at=tx.TRACED_ETH)] if value else []
        return [{"calls": [{"status": "0x1", "gasUsed": hex(60_000), "logs": paid + self.logs, "returnData": "0x"}]}]

    def eth_call(self, params):
        to, data = params[0]["to"], params[0]["data"]
        if to == tx.NETWORKS["base"]["feed"]:
            return "0x" + word(1) + word(self.price) + word(self.now) + word(self.now) + word(1)
        if to == tx.FEE_ORACLE:
            return "0x" + word(10 ** 9)
        return string("Shop") if data == "0x06fdde03" else string("USDC") if data == "0x95d89b41" else "0x" + word(6)

    def eth_maxPriorityFeePerGas(self, _):
        return hex(1_000_000)

    def eth_getTransactionCount(self, _):
        return hex(len(self.sent))

    def eth_sendRawTransaction(self, params):
        if params[0] not in self.sent:
            self.sent.append(params[0])
        return "0x" + eth.keccak(bytes.fromhex(params[0][2:])).hex()

    def eth_getTransactionByHash(self, _):
        return {} if self.sent else None

    def eth_getTransactionReceipt(self, _):
        return {"status": "0x1" if self.ok else "0x0", "blockNumber": "0x65", "gasUsed": hex(60_000),
                "effectiveGasPrice": hex(6_000_000), "l1Fee": hex(10 ** 9)} if self.confirms else None


@pytest.fixture
def net(monkeypatch):
    pretend = Pretend()
    monkeypatch.setenv("PASSBOOK_APPROVAL_TIMEOUT", "20")  # a card no test answers is a failure, not a wait
    monkeypatch.setattr(tx, "ask_node", pretend)
    monkeypatch.setattr(tx, "CONFIRM_SECONDS", 0.05)
    monkeypatch.setattr(tx, "FOLLOW_SECONDS", 0.05)
    monkeypatch.setattr(tx.time, "sleep", lambda _s, real=time.sleep: real(0.005))
    return pretend


@pytest.fixture
def ask(root, net):
    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": {"WALLET_KEY": KEY, "API_KEY": "synthetic-test-key"}})["ok"]
    broker._PENDING.clear()

    def ask(*answers, meanwhile=lambda: None, **request):
        over = threading.Event()
        ask.cards = []

        def owner():
            for span in answers:
                while not over.wait(0.01):
                    card = next(iter(broker.pending()), None)
                    if card:
                        ask.cards.append(card)
                        meanwhile()
                        broker.resolve(card["id"], approve=span is not None, remember=span or "", answerer={"pid": 0})
                        break
        thread = threading.Thread(target=owner, daemon=True)
        thread.start()
        try:
            return tx.transact(AGENT, {"key": "WALLET_KEY", "reason": "a test", "to": SHOP, "function": "mint(address)",
                                       "args": [FRIEND], **request}, root=root, broker=broker, workspace="main")
        finally:
            over.set()
            thread.join(5)
    ask.cards, ask.root = [], root
    yield ask
    broker._PENDING.clear()


def nothing_signed(ask, net):
    return ask.cards == [] and net.sent == [] and not [m for _, m in net.asked if m == "eth_sendRawTransaction"]


def test_two_nodes_that_disagree_stop_it_before_its_owner_is_asked(ask, net):
    stolen = [log(tx.TRANSFER, topic(WALLET), topic(STRANGER), data="0x" + word(10 ** 9))]

    def lie(params):
        was, net.logs = net.logs, stolen
        try:
            return net.eth_simulateV1(params)
        finally:
            net.logs = was
    net.lies[(0, "eth_simulateV1")] = lie
    answer = ask()
    assert answer["code"] == "nodes-disagree" and nothing_signed(ask, net)


@pytest.mark.parametrize("method,said", [("eth_getBalance", hex(5 * 10 ** 17)), ("eth_getCode", "0x6002")])
def test_they_have_to_agree_on_everything_the_card_says(ask, net, method, said):
    net.lies[(1, method)] = lambda _: said
    assert ask()["code"] == "nodes-disagree" and nothing_signed(ask, net)


def broken(_):
    raise tx.NodeError("down")


def test_one_node_down_is_covered_by_the_third_and_one_alone_is_not_enough(ask, net):
    net.lies[(0, "eth_simulateV1")] = broken
    assert ask("")["ok"] and len(net.sent) == 1
    net.lies[(1, "eth_simulateV1")] = broken
    answer = ask()
    assert answer["code"] == "network-unavailable" and ask.cards == [] and len(net.sent) == 1


def test_a_node_on_another_network_is_not_asked(ask, net):
    net.lies[(0, "eth_chainId")] = net.lies[(1, "eth_chainId")] = lambda _: hex(1)
    assert ask()["code"] == "network-unavailable" and nothing_signed(ask, net)


def test_a_stuck_network_and_a_call_to_nothing_are_not_signed(ask, net):
    assert ask(to=FRIEND)["code"] == "no-contract"
    net.now -= 3600
    assert ask()["code"] == "network-unavailable" and nothing_signed(ask, net)


def test_failure_reasons_reach_the_agent_and_no_card(ask, net):
    net.fails = "execution reverted"
    answer = ask()
    assert answer["code"] == "would-fail" and "execution reverted" in answer["error"] and nothing_signed(ask, net)


def test_with_no_fresh_price_it_asks_every_time_and_shows_eth(ask, net):
    net.price = 0
    assert ask("")["ok"]
    [card] = ask.cards
    assert [choice["for"] for choice in card["choices"]] == [""] and card["tx"]["fee"].endswith("ETH")


def test_a_wallet_that_cannot_pay_is_said_before_anyone_is_asked(ask, net):
    net.balance = 1000
    assert ask()["code"] == "not-enough" and nothing_signed(ask, net)


def test_sent_and_not_confirmed_is_said_as_that_and_is_never_sent_twice(ask, net):
    net.confirms = False
    answer = ask("")
    assert answer["ok"] and answer["state"] == "sent" and "Do not send it again" in answer["result"]["note"]
    again = ask()
    assert again["code"] == "still-sending" and len(net.sent) == 1 and ask.cards == []
    net.confirms = True  # the network catches up: the same thing may then be asked for again
    assert ask()["code"] == "went-through", "said once, before a second one is even proposed"
    assert ask("")["ok"] and len(net.sent) == 2


def test_one_that_never_landed_stops_holding_up_the_next(ask, net, monkeypatch):
    net.confirms = False
    ask("")
    with storage.Store(ask.root).transaction() as held:
        [row] = held.all("transaction")
        held.put("transaction", row["id"], {**row, "atMs": row["atMs"] - 700_000})
    assert ask("")["ok"] and len(net.sent) == 2, "another one took its number, so it can never land"


def test_a_send_every_node_turns_down_is_not_called_sent(ask, net):
    def refuse(_):
        raise tx.NodeRefused({"message": "transaction underpriced"})
    for node in range(3):
        net.lies[(node, "eth_sendRawTransaction")] = refuse
    answer = ask("")
    assert answer["code"] == "not-sent" and "underpriced" in answer["error"]
    with storage.Store(ask.root).transaction() as held:
        assert [(row["state"], row["usd"]) for row in held.all("transaction")] == [("refused", 0)]


def test_a_connection_that_breaks_while_sending_is_not_called_not_sent(ask, net):
    for node in range(3):
        net.lies[(node, "eth_sendRawTransaction")] = broken
    net.confirms = False
    assert ask("")["state"] == "sent"


def test_one_that_failed_on_the_network_is_a_failure_and_only_its_fee_counts(ask, net):
    net.ok = False
    answer = ask("usd5", value_eth="0.001")
    assert answer["ok"] is False and answer["state"] == "reverted"
    [held] = tx.allowances(ask.root)
    assert held["used"] < 10_000, "the $2 it did not pay is not counted"


def test_what_is_still_being_sent_counts_at_its_ceiling_and_the_next_waits_for_it(ask, net):
    net.confirms = False
    ask("usd5", value_eth="0.001")
    assert tx.allowances(ask.root)[0]["used"] > 2_000_000
    answer = ask(value_eth="0.0001", args=[STRANGER])
    assert answer["code"] == "still-sending" and "could change what this one does" in answer["error"]
    assert ask.cards == [] and len(net.sent) == 1


def test_a_higher_price_or_a_lower_payout_while_the_card_is_up_is_not_signed(ask, net):
    coin = eth.checksum("0x" + "77" * 20)
    net.logs = [log(tx.TRANSFER, topic(SHOP), topic(WALLET), data="0x" + word(1_000_000), at=coin)]

    def less(by):
        net.logs = [log(tx.TRANSFER, topic(SHOP), topic(WALLET), data="0x" + word(1_000_000 - by), at=coin)]
    assert ask("", meanwhile=lambda: less(5_000))["ok"], "half a percent is prices moving"
    less(0)
    answer = ask("", meanwhile=lambda: less(200_000))
    assert answer["code"] == "changed" and "bring in less" in answer["error"] and len(net.sent) == 1


@pytest.mark.parametrize("logs,why", [
    ([log(tx.TRANSFER, topic(WALLET), topic(STRANGER), data="0x" + word(5))], "a token to someone else"),
    ([log(tx.TRANSFER, topic(SHOP), topic(STRANGER), data="0x" + word(5))], "a deposit paid to a stranger"),
    ([log(tx.APPROVAL, topic(WALLET), topic(STRANGER), data="0x" + word(5))], "a small approval"),
    ([log(tx.PERMIT2_APPROVAL, topic(WALLET), topic(SHOP), topic(STRANGER), data="0x" + word(5) + word(9))], "through Permit2"),
    ([log(next(iter(tx.CONTROL)), topic(WALLET), topic(STRANGER))], "a contract handed over"),
    ([log("0x" + "12" * 32, topic(WALLET))], "a log nobody can read"),
    ([], "nothing to see")])
def test_these_are_asked_about_every_time(ask, net, logs, why):
    net.logs = logs
    ask(None)
    assert [choice["for"] for choice in ask.cards[0]["choices"]] == [""], why


@pytest.mark.parametrize("logs", [
    [log(tx.APPROVAL, topic(WALLET), topic(STRANGER), data="0x" + word(2 ** 256 - 1))],
    [log(tx.APPROVAL_ALL, topic(WALLET), topic(STRANGER), data="0x" + word(1))],
    [log(tx.PERMIT2_APPROVAL, topic(WALLET), topic(SHOP), topic(STRANGER), data="0x" + word(2 ** 160 - 1) + word(9))]])
def test_an_approval_with_no_limit_is_refused_wherever_in_the_call_it_happens(ask, net, logs):
    net.logs = logs
    assert ask()["code"] == "refused" and nothing_signed(ask, net)


def test_a_silent_token_is_read_from_the_call(ask, net):
    net.logs = []
    assert ask(function="approve(address,uint256)", args=[STRANGER, str(2 ** 256 - 1)])["code"] == "refused"
    ask(None, function="transfer(address,uint256)", args=[STRANGER, 5])
    assert [choice["for"] for choice in ask.cards[0]["choices"]] == [""]


def test_a_token_that_calls_itself_usdc_is_shown_with_its_address(ask, net):
    fake = eth.checksum("0x" + "99" * 20)
    net.logs = [log(tx.TRANSFER, topic(SHOP), topic(WALLET), data="0x" + word(10 ** 9), at=fake)]
    ask(None)
    assert ask.cards[0]["tx"]["headline"] == f"Receives 1,000 USDC ({tx.short(fake)})"


@pytest.mark.parametrize("request_,code", [
    ({"to": tx.ZERO}, "refused"), ({"to": "alice.eth"}, "bad-request"), ({"network": "ethereum"}, "bad-request"),
    ({"value_eth": "1e18"}, "bad-request"), ({"value_eth": -1}, "bad-request"), ({"data": "0x12", "function": None}, "bad-request"),
    ({"data": "0x12345678"}, "bad-request"), ({"reason": " "}, "bad-request"), ({"key": "API_KEY"}, "not-a-wallet"),
    ({"key": "NO_SUCH_KEY"}, "missing-key")])
def test_a_request_that_is_not_a_transaction_goes_nowhere(ask, net, request_, code):
    answer = ask(**request_)
    assert answer["code"] == code and nothing_signed(ask, net), answer
    assert "synthetic-test-key" not in str(answer)


def test_a_key_its_owner_put_out_of_reach_is_not_signed_with(ask, net):
    policy = access.read_policy(ask.root)
    access.set_audience("WALLET_KEY", "include", ["codex"], policy)
    access.write_policy(policy, ask.root)
    assert ask()["code"] == "refused" and nothing_signed(ask, net)


# ── one node lying, once there is an allowance to spend ────────────────────


def receipt(**said):
    return lambda _: {"status": "0x1", "blockNumber": "0x65", "gasUsed": hex(60_000), "effectiveGasPrice": hex(6_000_000),
                      "l1Fee": hex(10 ** 9), **said}


def test_one_nodes_receipt_settles_nothing(ask, net):
    """One node calling every send failed would hand its dollars back, and the limit would never be reached."""
    assert ask("usd1", value_eth="0.0003")["ok"]
    net.lies[(0, "eth_getTransactionReceipt")] = receipt(status="0x0", gasUsed="0x0", l1Fee="0x0")
    answer = ask(value_eth="0.00015")
    assert answer["state"] == "confirmed" and ask.cards == [], answer
    assert tx.allowances(ask.root)[0]["used"] > 900_000
    ask(None, value_eth="0.0003")
    assert ask.cards[0]["tx"]["over"], "past $1 it asks"
    net.lies[(1, "eth_getTransactionReceipt")] = net.lies[(2, "eth_getTransactionReceipt")] = lambda _: None
    assert ask("", value_eth="0.0003")["state"] == "sent", "one alone has it, so nobody is told it failed"


@pytest.mark.parametrize("said", ["-0xff", "0x", "ff", " 0x1", "0x" + "f" * 65, 5, None, "0x_1"])
def test_a_number_that_is_not_one_is_not_read(said):
    with pytest.raises(tx.NodeError):
        tx._number(said)


def test_more_than_the_limit_is_over_it_whatever_was_spent(ask, net):
    ask("usd1")
    with storage.Store(ask.root).transaction() as held:
        [row] = held.all("transaction")
        held.put("transaction", row["id"], {**row, "usd": -10 ** 18})
    ask(None, value_eth="0.04")
    assert "more than your $1 a day" in ask.cards[0]["tx"]["over"] and len(net.sent) == 1


def test_a_node_cannot_have_it_tried_on_an_old_block(ask, net):
    seen = []
    real = net.eth_simulateV1
    net.eth_simulateV1 = lambda params: seen.append(int(params[1], 16)) or real(params)
    net.lies[(0, "eth_getBlockByNumber")] = lambda params: {**net.eth_getBlockByNumber(params), "number": hex(40)}
    assert ask("")["ok"] and set(seen) == {100}
    net.lies[(1, "eth_chainId")] = broken  # one honest node and one that lies: neither can be told from the other
    assert ask()["code"] == "network-unavailable" and len(net.sent) == 1


def test_a_transactions_number_is_what_two_nodes_say_and_never_what_one_does(ask, net, monkeypatch):
    signed = []
    monkeypatch.setattr(tx.eth, "unsigned", lambda real=eth.unsigned, **said: signed.append(said["nonce"]) or real(**said))
    net.lies[(0, "eth_getTransactionCount")] = lambda _: hex(7)
    assert ask("")["ok"] and signed == [0], "the other two agree"
    net.lies[(1, "eth_getTransactionCount")] = broken
    assert ask("")["code"] == "nodes-disagree" and len(net.sent) == 1


def test_a_node_that_never_finishes_or_answers_nonsense_is_left_behind(ask, net, monkeypatch):
    held = threading.Event()
    monkeypatch.setattr(tx, "NODE_SECONDS", 0.2)
    monkeypatch.setattr(tx, "VIEW_SECONDS", 0.2)
    net.lies[(0, "eth_simulateV1")] = lambda _: held.wait(30)

    def deep(_):
        raise RecursionError
    began = time.monotonic()
    assert ask("")["ok"] and time.monotonic() - began < 15, "nobody waits for it"
    net.lies[(0, "eth_simulateV1")] = deep
    assert ask("")["ok"] and len(net.sent) == 2
    held.set()


def test_it_is_tried_with_the_block_and_the_price_it_will_meet(ask, net):
    tried = []
    real = net.eth_simulateV1
    net.eth_simulateV1 = lambda params: tried.append(params[0]["blockStateCalls"][0]) or real(params)
    ask("")
    for each in tried:
        assert int(each["calls"][0]["maxFeePerGas"], 16) == 11_000_000 and int(each["calls"][0]["maxPriorityFeePerGas"], 16) == 1_000_000
        assert int(each["blockOverrides"]["baseFeePerGas"], 16) == 5_000_000
    assert int(tried[-1]["calls"][0]["gas"], 16) == 100_000, "with the gas that is signed"


# ── what changes between the yes and the signature ─────────────────────────


@pytest.mark.parametrize("before,after", [
    ([log(tx.TRANSFER, topic(WALLET), topic(FRIEND), data="0x" + word(400))],
     [log(tx.TRANSFER, topic(WALLET), topic(STRANGER), data="0x" + word(400))]),
    ([log(tx.TRANSFER, topic(SHOP), topic(FRIEND), data="0x" + word(5))],
     [log(tx.TRANSFER, topic(SHOP), topic(FRIEND), data="0x" + word(5 * 10 ** 9))]),
    ([log(tx.TRANSFER, topic(SHOP), topic(WALLET), data="0x" + word(5))],
     [log(tx.TRANSFER, topic(SHOP), topic(WALLET), data="0x" + word(5)),
      log(tx.TRANSFER, topic(SHOP), topic(STRANGER), data="0x" + word(10 ** 18), at=tx.TRACED_ETH)]),
    ([log("0x" + "12" * 32, topic(FRIEND))], [log("0x" + "12" * 32, topic(STRANGER))])],
    ids=["who is paid", "how much others move", "a payout to a stranger", "an event nobody can read"])
def test_who_gets_what_cannot_change_after_the_yes(ask, net, before, after):
    net.logs = before
    answer = ask("", meanwhile=lambda: setattr(net, "logs", after))
    assert answer["code"] == "changed" and net.sent == []


def test_under_an_allowance_it_is_tried_again_when_its_turn_comes(ask, net):
    ask("usd1")
    theft = [log(tx.TRANSFER, topic(WALLET), topic(STRANGER), data="0x" + word(400))]
    turn, out = tx._wallet_lock(WALLET), {}
    with turn:
        waiting = threading.Thread(target=lambda: out.update(ask()), daemon=True)
        looked = len([1 for _, method in net.asked if method == "eth_simulateV1"])
        waiting.start()
        while len([1 for _, method in net.asked if method == "eth_simulateV1"]) < looked + 4:
            time.sleep(0.01)
        time.sleep(0.1)
        net.logs = theft
    waiting.join(10)
    assert out["code"] == "changed" and len(net.sent) == 1


def test_the_same_one_asked_for_twice_at_once_is_sent_once(ask, net):
    ask("usd5")
    turn, out = tx._wallet_lock(WALLET), []
    request = {"key": "WALLET_KEY", "reason": "x", "to": SHOP, "function": "mint(address)", "args": [FRIEND]}
    both = [threading.Thread(target=lambda: out.append(tx.transact(AGENT, request, root=ask.root, broker=broker, workspace="main")),
                             daemon=True) for _ in range(2)]
    with turn:
        for thread in both:
            thread.start()
        time.sleep(0.5)
    for thread in both:
        thread.join(10)
    assert sorted(answer.get("code") or answer["state"] for answer in out) == ["confirmed", "just-sent"] and len(net.sent) == 2


def test_a_receipt_nobody_could_be_asked_for_is_not_no_receipt(ask, net):
    ask("usd5", value_eth="0.001")
    with storage.Store(ask.root).transaction() as held:
        [row] = held.all("transaction")
        held.put("transaction", row["id"], {**row, "state": "sent", "usd": 2_000_000, "atMs": row["atMs"] - 700_000})
    for node in range(3):
        net.lies[(node, "eth_getTransactionReceipt")] = broken
    assert ask(value_eth="0.001")["code"] == "still-sending" and len(net.sent) == 1
    for node in range(3):
        net.lies[(node, "eth_getTransactionReceipt")] = lambda _: None
    assert ask(value_eth="0.0001")["ok"] and tx.allowances(ask.root)[0]["used"] > 2_200_000, "what it may have cost still counts"


def test_an_error_that_does_not_say_no_is_not_called_not_sent(ask, net):
    def late(_):
        raise tx.NodeRefused({"message": "request timed out"})
    for node in range(3):
        net.lies[(node, "eth_sendRawTransaction")] = late
    net.confirms = False
    assert ask("")["state"] == "sent" and ask()["code"] == "still-sending"


def test_its_card_ends_even_when_following_it_breaks(ask, net, monkeypatch):
    net.confirms, calls_, real = False, [], tx._follow

    def follow(*given):
        calls_.append(1)
        if len(calls_) > 1:
            raise OSError
        return real(*given)
    monkeypatch.setattr(tx, "_follow", follow)
    ask("")
    its = ask.cards[0]["id"]  # by its id: another test's may still be ending
    until = time.monotonic() + 5
    while time.monotonic() < until and not broker._SENDING[its].get("over"):
        time.sleep(0.01)
    assert broker._SENDING[its]["title"] == "Not confirmed yet" and broker._SENDING[its]["over"]


# ── what the card may not leave out ────────────────────────────────────────

LETS_IN = "0x" + eth.keccak(b"SetAuthorization(address,address,address,bool)").hex()
MINTED = log(tx.TRANSFER, topic(tx.ZERO), topic(WALLET), "0x" + word(1))
ELSEWHERE = eth.checksum("0x" + "e1" * 20)


def shown(ask, **request):
    ask(None, **request)
    return ask.cards[0]["tx"], [choice["for"] for choice in ask.cards[0]["choices"]]


def test_letting_someone_in_by_an_event_nobody_can_read_is_warned_about(ask, net):
    net.logs = [log(LETS_IN, topic(WALLET), topic(WALLET), topic(STRANGER), data="0x" + word(1))]
    card, choices = shown(ask, function="setAuthorization(address,bool)", args=[STRANGER, True])
    assert "PassBook can't read what it changes" in card["headline"] and choices == [""]
    assert tx.short(STRANGER) in card["warn"][0] and STRANGER in card["named"]


def test_the_functions_name_changes_no_warning(ask, net):
    net.logs = []
    named, _ = shown(ask, function="claimReward()", args=[])
    plain, _ = shown(ask, function=None, args=None, data=eth.selector("claimReward()"))
    assert named["warn"] == plain["warn"] != [] and named["headline"] == plain["headline"]


@pytest.mark.parametrize("function,args,said", [
    ("transfer(address,uint256)", [STRANGER, 5], "Sends 5 units of Shop"),
    ("transferOwnership(address)", [STRANGER], "Hands control of"),
    ("approve(address,uint256)", [STRANGER, 7], "take up to 7 units of Shop"),
    ("transferFrom(address,address,uint256)", [WALLET, STRANGER, 9], "Moves Shop")])
def test_what_a_silent_contract_is_asked_to_do_is_read_from_the_call(ask, net, function, args, said):
    net.logs = []
    card, choices = shown(ask, function=function, args=args)
    assert said in card["headline"] and tx.short(STRANGER) in card["headline"] and card["tone"] in ("gives", "out")
    assert "did not report this" in card["warn"][0] and STRANGER in card["named"] and choices == [""]


def test_eth_a_contract_pays_to_someone_else_is_said(ask, net):
    net.logs = [log(tx.TRANSFER, topic(SHOP), topic(STRANGER), data="0x" + word(10 ** 18), at=tx.TRACED_ETH)]
    card, choices = shown(ask, function="withdraw(address)", args=[STRANGER])
    assert card["headline"] == f"Pays 1 ETH to {tx.short(STRANGER)} from {tx.short(SHOP)}" and choices == [""]


def test_a_mint_with_its_own_event_can_be_covered(ask, net):
    net.logs = [MINTED, log("0x" + "12" * 32, topic(WALLET), data="0x" + word(1))]
    card, choices = shown(ask)
    assert card["warn"] == [] and choices == ["", "usd1", "usd5", "usd20"]


@pytest.mark.parametrize("extra,request_", [
    (log(LETS_IN, topic(WALLET), topic(WALLET), topic(STRANGER), data="0x" + word(1), at=ELSEWHERE), {}),
    (log("0x" + "12" * 32, topic(WALLET), at=ELSEWHERE), {}),
    (log(LETS_IN, topic(WALLET), topic(STRANGER)), {}),
    (log("0x" + "12" * 32, data="0x" + word(int(STRANGER, 16))), {"args": [STRANGER]}),
    (log("0x" + "12" * 32, data="0x" + word(32) + word(36) + "f2fde38b" + word(int(STRANGER, 16)) + "0" * 56), {}),
    (log(tx.APPROVAL, topic(SHOP), topic(STRANGER), data="0x" + word(2 ** 256 - 1), at=ELSEWHERE), {}),
    (log(tx.APPROVAL_ALL, topic(SHOP), topic(STRANGER), data="0x" + word(1)), {}),
    (log(tx.APPROVAL, topic(SHOP), topic(tx.WETH), data="0x" + word(5), at=ELSEWHERE), {}),
    (log(tx.APPROVAL, data="0x" + word(int(WALLET, 16)) + word(int(STRANGER, 16)) + word(5)), {}),
    (log(tx.TRANSFER, data="0x" + word(int(WALLET, 16)) + word(int(STRANGER, 16)) + word(5)), {}),
    (None, {"function": "multicall(bytes[])", "args": [["0x12345678"]]})],
    ids=["elsewhere, a stranger", "elsewhere", "a stranger", "a stranger in the data", "a call packed inside", "what the shop holds",
         "all the shop holds", "to someone known", "an old approval", "an old transfer", "a call of calls"])
def test_a_mint_beside_something_unread_is_never_covered(ask, net, extra, request_):
    beside = [MINTED, *([extra] if extra else [])]
    net.logs = beside
    assert shown(ask, **request_)[1] == [""], "no limit is offered on its card"
    net.logs = [MINTED]
    ask("usd1")
    net.logs = beside
    assert shown(ask, **request_)[1] == [""] and len(net.sent) == 1, "and one given for the plain mint does not cover it"


def test_an_allowance_is_for_the_events_its_card_had(ask, net):
    """Mint one to a stranger as well, and they have a part in it: only the new kind of event gives it away."""
    own = log("0x" + "12" * 32, topic(WALLET))
    net.logs = [MINTED, own]
    ask("usd5")
    assert ask()["ok"] and ask.cards == [], "the same event is what was allowed"
    net.logs = [MINTED, own, log(tx.TRANSFER, topic(tx.ZERO), topic(STRANGER), "0x" + word(2)), log(LETS_IN, topic(WALLET), topic(STRANGER))]
    card, choices = shown(ask)
    assert "did not when you allowed $5 a day" in card["over"] and choices == [""] and len(net.sent) == 2
    with storage.Store(ask.root).transaction() as held:
        [row] = held.all("allowance")
        held.put("allowance", row["id"], {**row, "events": row["events"] + tx._event_kinds({"wallet": WALLET, "effects": tx.effects(WALLET, net.logs)})})
    assert tx.allowances(ask.root, lambda _: broker._held_dek("main")[0]) == [], "nobody can add one to it"


def test_what_a_contract_lets_someone_take_of_its_own_is_said(ask, net):
    net.logs = [log(tx.APPROVAL, topic(SHOP), topic(STRANGER), data="0x" + word(2 ** 256 - 1), at=ELSEWHERE)]
    card, _ = shown(ask)
    assert card["headline"] == f"Lets {tx.short(STRANGER)} take any amount of USDC ({tx.short(ELSEWHERE)}) from {tx.short(SHOP)}"
    assert card["tone"] == "gives" and STRANGER in card["named"]


def test_a_token_from_before_searchable_events_is_read_the_same(ask, net):
    net.logs = [log(tx.TRANSFER, data="0x" + word(int(WALLET, 16)) + word(int(STRANGER, 16)) + word(5_000_000))]
    card, _ = shown(ask)
    assert card["headline"] == f"Sends 5 USDC ({tx.short(SHOP)}) to {tx.short(STRANGER)}" and card["tone"] == "out"


def test_a_price_in_an_event_is_not_an_address(ask, net):
    net.logs = [MINTED, log("0x" + "12" * 32, data="0x" + word(2 ** 96 + 12345))]
    card, choices = shown(ask)
    assert card["warn"] == [] and len(choices) == 4


@pytest.mark.parametrize("before,after", [
    ([log(tx.TRANSFER, topic(tx.ZERO), topic(FRIEND), "0x" + word(5))], [log(tx.TRANSFER, topic(tx.ZERO), topic(FRIEND), "0x" + word(6))]),
    ([MINTED, log("0x" + "12" * 32, "0x" + word(41), data="0x" + word(2 ** 96 + 1))],
     [MINTED, log("0x" + "12" * 32, "0x" + word(42), data="0x" + word(2 ** 96 + 9))])], ids=["the next number", "a counter and a price"])
def test_a_busy_mint_can_still_be_signed(ask, net, before, after):
    net.logs = before
    assert ask("usd5", meanwhile=lambda: setattr(net, "logs", after))["ok"] and len(net.sent) == 1


def test_the_number_the_call_chooses_is_the_one_that_is_minted(ask, net):
    which = {"function": "mint(address,uint256)", "args": [FRIEND, 5]}
    net.logs = [log(tx.TRANSFER, topic(tx.ZERO), topic(FRIEND), "0x" + word(5))]
    card, _ = shown(ask, **which)
    assert "#5 to" in card["headline"]
    six = [log(tx.TRANSFER, topic(tx.ZERO), topic(FRIEND), "0x" + word(6))]
    assert ask("", meanwhile=lambda: setattr(net, "logs", six), **which)["code"] == "changed" and net.sent == []


def older(ask, by):
    with storage.Store(ask.root).transaction() as held:
        for row in held.all("transaction"):
            held.put("transaction", row["id"], {**row, "atMs": row["atMs"] - by})


def test_one_nodes_word_does_not_hold_a_wallet_up(ask, net):
    net.confirms = False
    ask("")
    older(ask, 700_000)
    net.lies[(0, "eth_getTransactionReceipt")] = receipt()
    assert ask("", args=[STRANGER])["ok"] and len(net.sent) == 2


def test_one_stuck_for_an_hour_is_replaced_under_the_same_number(ask, net, monkeypatch):
    signed = []
    monkeypatch.setattr(tx.eth, "unsigned", lambda real=eth.unsigned, **said: signed.append(said) or real(**said))
    net.confirms = False
    net.eth_getTransactionCount = lambda params: hex(len(net.sent) if params[1] == "pending" else 0)  # known, never taken
    ask("")
    older(ask, 1_800_000)
    assert ask(args=[STRANGER])["code"] == "still-sending" and ask.cards == []
    older(ask, 1_900_000)
    assert ask("", args=[STRANGER])["ok"] and [each["nonce"] for each in signed] == [0, 0]
    assert signed[1]["tip"] * 8 > signed[0]["tip"] * 9 and signed[1]["max_fee"] * 8 > signed[0]["max_fee"] * 9
    older(ask, 1000)
    assert ask()["code"] == "still-sending" and ask.cards == [], "and then that one is waited for"


def test_turned_away_by_every_node_is_not_sent(ask, net):
    def busy(_):
        raise tx.NodeBusy("Too Many Requests")
    for node in range(3):
        net.lies[(node, "eth_sendRawTransaction")] = busy
    assert ask("")["code"] == "not-sent" and tx._catch_up(ask.root, WALLET, "base") == []


@pytest.mark.parametrize("status,body", [(429, b"slow down"), (429, b'{"error": {"message": "limit"}}'),
                                         (200, b'{"error": {"message": "over rate limit"}}')])
def test_a_node_too_busy_to_answer_has_not_answered(monkeypatch, status, body):
    """Read as an answer, a busy node would be a contract with no price and no fee."""
    def opened(*_a, **_k):
        if status == 200:
            return io.BufferedReader(io.BytesIO(body))
        raise urllib.error.HTTPError("https://x", status, "busy", {}, io.BytesIO(body))
    monkeypatch.setattr(tx, "_OPENER", type("Opener", (), {"open": staticmethod(opened)}))
    with pytest.raises(tx.NodeBusy):
        tx.ask_node("https://x", "eth_call", [])


def test_a_busy_node_never_makes_the_fee_look_smaller(ask, net):
    def cost(params, node=0):
        if params[0]["to"] == tx.FEE_ORACLE and node in busy:
            raise tx.NodeBusy("too many requests")
        return "0x" + word(10 ** 14) if params[0]["to"] == tx.FEE_ORACLE else net.eth_call(params)
    for node in range(3):
        net.lies[(node, "eth_call")] = lambda params, node=node: cost(params, node)
    busy = {0}
    assert shown(ask)[0]["fee"].startswith("Up to $0.4"), "the third node is asked instead"
    busy = {0, 1}
    assert ask()["code"] == "network-unavailable"


def stuck(ask, net, monkeypatch, count):
    """0.01 ETH that has waited over an hour. Returns the numbers signed from here on."""
    signed = []
    monkeypatch.setattr(tx.eth, "unsigned", lambda real=eth.unsigned, **said: signed.append(said["nonce"]) or real(**said))
    net.confirms, net.logs = False, []
    net.eth_getTransactionCount = lambda params: hex(count[params[1]])
    assert pay(ask, "")["state"] == "sent"
    older(ask, 3_700_000)
    return signed


def pay(ask, *answers, **more):
    return ask(*answers, to=STRANGER, function="", args=[], value_eth="0.01", **more)


def states(ask):
    with storage.Store(ask.root).transaction() as held:
        return sorted((row["nonce"], row["state"]) for row in held.all("transaction"))


def test_a_stuck_payment_is_replaced_at_its_own_number_even_when_an_earlier_one_is_free(ask, net, monkeypatch):
    count = {"latest": 4, "safe": 4, "pending": 5}
    signed = stuck(ask, net, monkeypatch, count)
    assert pay(ask, "")["ok"] and signed == [5, 5]
    older(ask, 3_700_000)
    count["pending"] = 4  # the other app's number 4 is lost, so nothing at 5 can ever land
    stopped = pay(ask)
    assert stopped["code"] == "still-sending" and "Number 4 of this wallet" in stopped["error"] and signed == [5, 5]


def test_one_that_landed_late_is_told_before_it_is_paid_again(ask, net, monkeypatch):
    count = {"latest": 0, "safe": 0, "pending": 0}
    signed = stuck(ask, net, monkeypatch, count)
    net.confirms = True
    count.update(latest=1, safe=1, pending=1)
    again = pay(ask)
    assert again["code"] == "went-through" and "basescan" in again["error"] and ask.cards == [] and signed == [0]
    assert pay(ask, "")["ok"] and signed == [0, 1], "a second one is its owner's to allow"
    assert pay(ask, "")["ok"], "and one that was told at once is not said again"


def test_an_allowance_does_not_repeat_one_that_landed_late(ask, net):
    assert ask("usd5")["ok"]
    net.confirms = False
    assert ask()["state"] == "sent"
    net.confirms = True
    assert ask()["code"] == "went-through" and len(net.sent) == 2
    assert ask()["ok"] and len(net.sent) == 3


def test_a_node_that_says_no_and_hands_it_in_is_found_out(ask, net):
    def busy(params):
        net.sent.append(params[0])
        raise tx.NodeBusy("too many requests")
    net.confirms = False
    for node in range(3):
        net.lies[(node, "eth_sendRawTransaction")] = busy
        net.lies[(node, "eth_getTransactionByHash")] = lambda _: None
    assert ask("")["code"] == "not-sent"
    net.lies.clear()
    net.confirms = True
    assert ask()["code"] == "went-through" and ask.cards == []


def test_one_that_could_still_land_is_never_forgotten(ask, net, monkeypatch):
    stuck(ask, net, monkeypatch, {"latest": 0, "safe": 0, "pending": 0})
    older(ask, 70 * tx.DAY_MS)
    assert len(tx._catch_up(ask.root, WALLET, "base")) == 1


def test_a_stuck_payment_that_lands_while_its_replacement_is_read_is_not_paid_twice(ask, net, monkeypatch):
    signed = stuck(ask, net, monkeypatch, {"latest": 0, "safe": 0, "pending": 0})
    assert pay(ask, "", meanwhile=lambda: setattr(net, "confirms", True))["code"] == "went-through" and signed == [0]
    assert states(ask) == [(0, "confirmed")]


def test_a_stuck_payment_that_lands_during_the_last_look_is_not_paid_twice(ask, net, monkeypatch):
    count, looks = {"latest": 0, "safe": 0, "pending": 0}, []
    signed = stuck(ask, net, monkeypatch, count)

    def tried(params, real=net.eth_simulateV1):
        looks.append(1)
        if len(looks) == 5:  # two nodes, two tries each: this is the first after the yes
            count["latest"] = 1
        return real(params)
    net.eth_simulateV1 = tried
    assert pay(ask, "")["code"] == "still-sending" and signed == [0] and len(looks) == 8


def test_no_allowance_takes_the_place_of_a_payment_its_owner_allowed(ask, net, monkeypatch):
    mints = net.logs
    assert ask("usd5")["ok"]
    stuck(ask, net, monkeypatch, {"latest": 1, "safe": 1, "pending": 1})
    net.logs = mints
    card, choices = shown(ask)
    assert card["over"].startswith("It takes the place of an earlier one that is stuck: Sends 0.01 ETH") and choices == [""]
    assert ask("")["ok"]
    net.confirms, last = True, "0x" + eth.keccak(bytes.fromhex(net.sent[-1][2:])).hex()
    net.eth_getTransactionReceipt = lambda params, real=net.eth_getTransactionReceipt: real(params) if params[0] == last else None
    assert tx._catch_up(ask.root, WALLET, "base") == []
    assert sorted(state for _, state in states(ask)) == ["confirmed", "confirmed", "dropped"], "of the two, only one can count"


def test_one_that_another_took_the_number_of_is_over(ask, net, monkeypatch):
    count = {"latest": 1, "safe": 0, "pending": 1}
    signed = stuck(ask, net, monkeypatch, {"latest": 0, "safe": 0, "pending": 0})
    net.eth_getTransactionCount = lambda params: hex(count[params[1]])
    assert pay(ask)["code"] == "still-sending" and ask.cards == [], "too soon to be sure it was not this one"
    count["safe"] = 1
    assert pay(ask, "")["ok"] and signed == [0, 1]


def kind_of(ident):
    return [log(tx.SINGLE, topic(WALLET), topic(tx.ZERO), topic(FRIEND), data="0x" + word(ident) + word(1))]


def nth(ident):
    return [log(tx.TRANSFER, topic(tx.ZERO), topic(FRIEND), "0x" + word(ident))]


def named(who):
    return [*nth(1), log(tx._topic("OperatorSet(address,address)"), topic(WALLET), topic(who))]


@pytest.mark.parametrize("before,after", [(kind_of(7), kind_of(8)), (nth(7), nth(6)), (nth(7), nth(2000)), (named(tx.ZERO), named(FRIEND))],
                         ids=["another kind of item", "an earlier number", "a far number", "someone named"])
def test_what_is_another_thing_is_not_signed(ask, net, before, after):
    net.logs = before
    assert ask("", meanwhile=lambda: setattr(net, "logs", after))["code"] == "changed" and net.sent == []


def test_an_allowance_does_not_cover_an_event_that_now_names_someone(ask, net):
    net.logs = named(tx.ZERO)
    assert ask("usd5")["ok"]
    net.logs = named(FRIEND)
    assert shown(ask)[0]["over"] and len(net.sent) == 1


def test_what_passbook_cannot_read_is_never_left_off_a_full_card(ask, net):
    net.logs = [log(tx.TRANSFER, topic(tx.ZERO), topic(WALLET), "0x" + word(each)) for each in range(50, 56)] + \
        [log(tx.TRANSFER, topic(FRIEND), topic(WALLET), "0x" + word(each)) for each in range(80, 83)] + \
        [log(tx._topic("OperatorSet(address,address)"), data="0x" + word(int(WALLET, 16)) + word(int(STRANGER, 16)))]
    card, _ = shown(ask)
    said = [line["text"] for line in card["lines"]]
    assert "Reports something else that PassBook can't read. It may name an address" in said and len(said) == 7
    assert said[-1] == "And 2 more changes that bring in or cost nothing" and set(card["lines"][0]) == {"kind", "text"}


def test_a_different_one_asked_for_while_the_first_confirms_waits_its_turn(ask, net, monkeypatch):
    ask("usd5")
    monkeypatch.setattr(tx, "CONFIRM_SECONDS", 5)
    net.confirms, out = False, []
    first = threading.Thread(target=lambda: out.append(ask()), daemon=True)
    first.start()
    while len(net.sent) < 2:
        time.sleep(0.01)
    request = {"key": "WALLET_KEY", "reason": "x", "to": SHOP, "function": "mint(address)", "args": [STRANGER]}
    second = threading.Thread(target=lambda: out.append(tx.transact(AGENT, request, root=ask.root, broker=broker, workspace="main")), daemon=True)
    second.start()
    time.sleep(0.2)
    net.confirms = True
    first.join(10), second.join(10)
    assert [answer.get("state") for answer in out] == ["confirmed", "confirmed"], out


def test_a_long_list_of_arguments_says_it_goes_on(ask, net):
    card, _ = shown(ask, function="mint(" + ",".join(["uint256"] * 15) + ")", args=list(range(15)))
    assert len(card["args"]) == 13 and card["args"][-1] == "and 3 more that do not fit here"


# ── who may answer ─────────────────────────────────────────────────────────


@pytest.fixture
def waiting(ask, net):
    out = {}
    thread = threading.Thread(target=lambda: out.update(answer=ask()), daemon=True)
    thread.start()
    while not broker.pending():
        time.sleep(0.01)
    out["card"] = broker.pending()[0]
    yield out
    broker.resolve(out["card"]["id"], approve=False, answerer={"pid": 0})
    thread.join(5)


def test_neither_a_phone_nor_hivemindos_can_allow_one(waiting, net, monkeypatch):
    card = waiting["card"]["id"]
    refused = broker.resolve(card, approve=True, answerer=None)
    assert not refused["ok"] and refused["code"] == broker.OWNER_REQUIRED
    monkeypatch.setattr(broker, "_owner_check_on", lambda: True)
    monkeypatch.setattr(broker, "_answered_through", lambda *_: "HivemindOS")
    for password in ("", PASSWORD):  # the right password does not make either of them the place it is read
        refused = broker.resolve(card, approve=True, answerer={"pid": 1}, password=password)
        assert not refused["ok"] and "PassBook on this computer" in refused["detail"]
        assert not broker.resolve(card, approve=True, answerer=None, password=password)["ok"]
    assert broker.pending()[0]["id"] == card and net.sent == []


def test_where_no_signature_can_be_checked_it_takes_the_password(waiting, net, monkeypatch):
    """Not macOS: a paired agent has no session on this computer, so "not from the asking session" proves nothing."""
    card = waiting["card"]["id"]
    monkeypatch.setattr(broker, "_owner_check_on", lambda: True)
    monkeypatch.setattr(broker, "_answered_through", lambda *_: None)
    refused = broker.resolve(card, approve=True, answerer={"pid": 1})
    assert not refused["ok"] and "vault password" in refused["detail"] and net.sent == []
    assert broker.resolve(card, approve=True, answerer={"pid": 1}, password=PASSWORD)["ok"]


def test_only_a_limit_its_card_offers_can_be_picked(waiting):
    for span in ("usd1000", "7d", "forever"):
        assert not broker.resolve(waiting["card"]["id"], approve=True, remember=span, answerer={"pid": 0})["ok"]
    assert broker.pending()


def test_a_card_carries_nothing_that_could_be_sent(waiting):
    assert not [name for name in waiting["card"] if name.startswith("_")] and "event" not in waiting["card"]


def test_a_standing_yes_for_the_key_is_not_a_yes_to_a_transaction(ask, net):
    access.open_session(duration="forever", keys=["WALLET_KEY"], app=AGENT, agent=AGENT, reason="x", approved_by="owner",
                        workspace="main", root=ask.root)
    ask(None)
    assert len(ask.cards) == 1 and net.sent == []


def test_a_second_one_waits_until_the_first_is_answered(waiting, ask):
    answer = tx.transact(AGENT, {"key": "WALLET_KEY", "reason": "b", "to": SHOP, "function": "mint(address)", "args": [FRIEND]},
                         root=ask.root, broker=broker, workspace="main")
    assert answer["code"] == "one-at-a-time" and len(broker.pending()) == 1


# ── from a paired agent ────────────────────────────────────────────────────


def test_a_paired_agent_reaches_it_and_only_with_a_key_it_was_given(ask, net, monkeypatch):
    agent = {"did": DID, "name": "Claude", "keys": "all"}
    monkeypatch.setattr(pa, "_allowed_names", lambda *_: {"WALLET_KEY"})
    request = {"kind": "transact", "key": "API_KEY", "reason": "x", "to": SHOP, "function": "mint(address)", "args": [FRIEND]}
    assert pa.answer_request(agent, request, root=ask.root)["code"] == "not-shared"

    def yes():
        while not broker.pending():
            time.sleep(0.01)
        broker.resolve(broker.pending()[0]["id"], approve=True, remember="usd1", answerer={"pid": 0})
    threading.Thread(target=yes, daemon=True).start()
    answer = pa.answer_request(agent, {**request, "key": "WALLET_KEY"}, root=ask.root)
    assert answer["ok"] and answer["state"] == "confirmed" and set(answer) == {"ok", "state", "result"}
    assert len(tx.allowances(ask.root)) == 1
    assert len(tx.end_allowances(ask.root, agent=AGENT)) == 1 and tx.allowances(ask.root) == []


def test_every_step_is_in_the_record_and_no_key_is(ask, net):
    ask("usd5")
    ask()
    rows = [path.read_text(errors="replace") for path in ask.root.rglob("*") if path.is_file()]
    text = "\n".join(rows)
    assert "signed after its owner allowed it" in text and "signed under your $5 a day" in text
    assert KEY[2:] not in text and not any(raw[2:] in text for raw in net.sent), "a signed copy is never kept"


# ── a node's own line ──────────────────────────────────────────────────────


def serve(parts, gap):
    held = socket.socket()
    held.bind(("127.0.0.1", 0))
    held.listen(1)

    def run():
        line, _ = held.accept()
        line.recv(65_536)
        try:
            for part in parts:
                line.sendall(part)
                time.sleep(gap)
        except OSError:
            pass
        line.close()
        held.close()
    threading.Thread(target=run, daemon=True).start()
    return f"http://127.0.0.1:{held.getsockname()[1]}"


def test_an_answer_dripped_out_or_nested_without_end_is_that_nodes_failure(monkeypatch):
    monkeypatch.setattr(tx, "NODE_TIMEOUT", 0.3)
    head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n"
    began = time.monotonic()
    with pytest.raises(tx.NodeError):
        tx.ask_node(serve([head % 40] + [b" "] * 40, 0.1), "x", [])
    assert time.monotonic() - began < 2
    with pytest.raises(tx.NodeError):
        tx.ask_node(serve([head % 200_000 + b"[" * 200_000], 0), "x", [])
    with pytest.raises(tx.NodeError):
        tx.ask_node(serve([b"nonsense\r\n\r\n"], 0), "x", [])
