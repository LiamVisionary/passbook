# SPDX-License-Identifier: Apache-2.0
"""One transaction an agent proposes: tried on the network, read by its owner, signed here and sent once.

An agent names a key, a network, an address and a call. It never gets the key or a signed copy. What happens then:

  1. `propose` reads the request. There is no way to write a message, a permit, a delegation or a deployment.
  2. `look` asks two separate public nodes to try the transaction at one block, with nothing sent. They have to
     agree on everything the card will say. One that would fail is never put to the owner.
  3. `refusal` turns down what a tired owner should not be able to allow: an approval with no limit.
  4. The owner reads what the network says will happen, not what the agent says, and allows it with Touch ID or
     their password (`passbook_broker.ask_transaction`). Or an allowance they gave earlier covers it (below).
  5. When its turn to be signed comes it is tried again, a covered one too. If it would now do something else, nothing
     is signed. One wallet sends one at a time: a send the network has not confirmed could change what the next does.
  6. It is written down, signed, sent and followed until two nodes say the network has it. A request never runs twice.

**An allowance** lets one agent make one kind of call on one contract, from one wallet, without asking, while what
it spends (ETH and network fee together) stays under a daily limit. The limit counts the last 24 hours, and what is
still being sent counts at its ceiling. It ends after 30 days, or when its owner ends it. It is never used for
anything that takes a token or an NFT out of the wallet, lets someone else take one, hands over control, or does
something PassBook cannot read (`always_asks`): those ask every time, whatever was allowed before.

**The limits of this, said plainly.** A contract runs its own code. It is tried with the block, the gas price and the
fee it will really meet, but one written to notice that it is being tried can still act differently once it is sent,
and one that reports nothing can only be shown as that. No one node is believed alone, but the two nodes see the transaction before it is approved. If both were run by
the same attacker they could show a result that will not happen. An allowance is what bounds that, and why a yes past
it takes a person. A phone cannot allow a transaction: the page a phone opens comes from PassBook's relay, and so do
a paired agent's requests, so a relay that was taken over could otherwise both propose one and approve it.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping

import passbook_eth as eth

# Three public nodes each, run by different companies. Any two that answer are asked, and they have to agree.
# `feed` is Chainlink's ETH / USD price on that network, 8 decimals (reference-data-directory.vercel.app).
NETWORKS: dict[str, dict[str, Any]] = {
    "base": {
        "label": "Base", "chain": 8453, "test": False, "explorer": "https://basescan.org/tx/",
        "nodes": ("https://mainnet.base.org", "https://base-rpc.publicnode.com", "https://base.drpc.org"),
        "feed": "0xa4250cE1aA15Ff4cb5E5a8655293b65694e436Ed",
        "tokens": {"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913": "USDC", "0x4200000000000000000000000000000000000006": "WETH"},
    },
    "base-sepolia": {
        "label": "Base Sepolia, a test network", "chain": 84532, "test": True, "explorer": "https://sepolia.basescan.org/tx/",
        "nodes": ("https://sepolia.base.org", "https://base-sepolia-rpc.publicnode.com", "https://base-sepolia.drpc.org"),
        "feed": "0x4aDC67696bA383F43DD60A9e78F2C97Fbbfc7cb1",
        "tokens": {"0x4200000000000000000000000000000000000006": "WETH"},
    },
}
WETH = "0x4200000000000000000000000000000000000006"
FEE_ORACLE = "0x420000000000000000000000000000000000000F"  # what publishing to Ethereum will cost (getL1FeeUpperBound)
ZERO = "0x" + "0" * 40
TRACED_ETH = "0x" + "e" * 40  # where eth_simulateV1 reports ETH moving, when asked to

NODE_TIMEOUT = 12
NODE_SECONDS = 20.0  # for one question to every node, however slowly one of them drips its answer
VIEW_SECONDS = 45.0  # for everything a card says, which is a dozen questions
NODE_ANSWER_BYTES = 2_000_000
FIRST_GAS = 5_000_000
PRICE_MAX_AGE = 2 * 3600
BLOCK_MAX_AGE = 120
HEADS_APART = 15  # blocks, so about 30 seconds: a node further from the others than this is not asked
CONFIRM_SECONDS = 60.0
FOLLOW_SECONDS = 15 * 60.0

DAY_MS = 24 * 3600 * 1000
ALLOWANCE_DAYS = 30
KEPT_DAYS = 60
NUMBERS_ON = 1000  # how far an NFT's number may move on, between the card and signing
STUCK_MS = 3_600_000  # a send the network has not taken in an hour: the next one takes its place
MICRO = 1_000_000  # dollars are counted in millionths, as whole numbers
LIMITS = (1, 5, 20)
NO_LIMIT = 2 ** 128  # an approval this large is one with no limit, whatever the token
MOST_LOSSES = 4  # what a card can say in full; it never leaves one out
WALLET_INFINITY = 2 ** 96 - 1  # what tokens that count in 96 bits use for the same


class Stop(Exception):
    """This transaction goes no further. `str()` is what the agent is told; nothing was signed."""

    def __init__(self, code: str, message: str, *, state: str = ""):
        super().__init__(message)
        self.code, self.state = code, state


# ── what the agent asked for ───────────────────────────────────────────────

_ETH = re.compile(r"^\d{1,9}(?:\.\d{1,18})?$")


def _eth_to_wei(value: Any) -> int:
    text = "0" if value in (None, "") else str(value).strip()
    if isinstance(value, bool) or not _ETH.match(text):
        raise Stop("bad-request", "value_eth is an amount of ETH written out as text, like \"0.01\". Not wei.")
    whole, _, part = text.partition(".")
    return int(whole) * 10 ** 18 + int(part.ljust(18, "0") or 0)


def propose(request: Mapping[str, Any]) -> dict[str, Any]:
    """The transaction a request describes, checked. Raises Stop when it does not describe one."""
    name = str(request.get("network") or "base").strip().lower()
    if name not in NETWORKS:
        raise Stop("bad-request", "PassBook signs on these networks: " + ", ".join(NETWORKS) + ".")
    try:
        to = eth.address(request.get("to"))
        if request.get("function"):
            if request.get("data"):
                raise Stop("bad-request", "Send either function and args, or data, not both.")
            data, signature = eth.encode_call(request.get("function"), request.get("args"))
        else:
            text = str(request.get("data") or "0x")
            if not eth.HEX.match(text) or len(text) > 2 + 2 * eth.MAX_DATA:
                raise Stop("bad-request", "data is the call's bytes, written as 0x and pairs of hex digits.")
            data, signature = bytes.fromhex(text[2:]), ""
    except eth.EthError as error:
        raise Stop("bad-request", str(error)) from None
    if to.lower() == ZERO:
        raise Stop("refused", "That sends to the empty address, where nothing can be got back. PassBook does not sign it.")
    if 0 < len(data) < 4:
        raise Stop("bad-request", "A call is at least 4 bytes long.")
    reason = clean(request.get("reason"), 300)
    if not reason:
        raise Stop("bad-request", "Say what this is for, in reason. Its owner reads it.")
    args = request.get("args") if signature else []
    return {"network": name, "to": to, "value": _eth_to_wei(request.get("value_eth")), "data": data,
            "signature": signature, "selector": "0x" + data[:4].hex() if data else "",
            "args": [clean(json.dumps(arg) if not isinstance(arg, str) else arg, 120) for arg in (args or [])[:12]]
                    + ([f"and {len(args) - 12} more that do not fit here"] if len(args or []) > 12 else []),
            "reason": reason}


def clean(text: Any, limit: int) -> str:
    """One readable line: the words of an agent, or of a contract that chose its own name."""
    kept = "".join(" " if unicodedata.category(c).startswith("C") else c for c in str(text or ""))
    words = " ".join(kept.split())
    return words if len(words) <= limit else words[:limit - 1].rstrip() + "…"


# ── the nodes ──────────────────────────────────────────────────────────────


class NodeError(Exception):
    """A node could not be asked, or did not answer in a way that can be read."""


class NodeBusy(NodeError):
    """A node turned the question away unread, because it gets too many. That answers nothing."""


class NodeRefused(Exception):
    """A node answered, with an error of its own."""

    def __init__(self, error: Any):
        said = error if isinstance(error, Mapping) else {}
        super().__init__(clean(said.get("message") or "no reason given", 200))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def ask_node(url: str, method: str, params: list[Any]) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "passbook"})
    turned_away = False
    try:
        until = time.monotonic() + NODE_TIMEOUT
        with _OPENER.open(request, timeout=NODE_TIMEOUT) as response:
            raw = b""
            while len(raw) <= NODE_ANSWER_BYTES:
                part = response.read1(65_536)
                if not part:
                    break
                raw += part
                if time.monotonic() > until:
                    raise NodeError("too slow")
    except urllib.error.HTTPError as error:
        raw, turned_away = error.read(20_000), error.code == 429  # some nodes put a real answer behind an error status
        error.close()
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise NodeError(type(error).__name__) from None
    try:
        answer = json.loads(raw) if len(raw) <= NODE_ANSWER_BYTES else None
    except (ValueError, RecursionError):
        answer = None
    if not isinstance(answer, dict):
        if turned_away:
            raise NodeBusy("too many requests")
        raise NodeError("unreadable answer")
    if answer.get("error") is not None:
        refused = NodeRefused(answer["error"])
        if turned_away or any(words in str(refused).lower() for words in ("rate limit", "too many requests")):
            raise NodeBusy(str(refused))
        raise refused
    if "result" not in answer:
        raise NodeError("unreadable answer")
    return answer["result"]


_NUMBER = re.compile(r"^0x[0-9a-fA-F]{1,64}$")


def _number(value: Any) -> int:
    """A number as nodes write them. A minus sign, which `int` would take, is not one of them."""
    if not isinstance(value, str) or not _NUMBER.match(value):
        raise NodeError("unreadable number")
    return int(value, 16)


def _both(work: Callable[[Any], Any], nodes: list[Any], seconds: float | None = None) -> list[tuple[str, Any]]:
    """`work` for every node at once: (node, its answer or the error it ended in), in the order given.

    A node that keeps its line open and says nothing useful is left behind when the time is up: nobody waits for one."""
    out: dict[Any, Any] = {node: NodeError("no answer in time") for node in nodes}

    def one(node: Any) -> None:
        try:
            out[node] = work(node)
        except Exception as error:  # noqa: BLE001 - whatever a node's answer does, it is only that node's answer
            out[node] = error
    threads = [threading.Thread(target=one, args=(node,), daemon=True, name="passbook-node") for node in nodes]
    until = time.monotonic() + (NODE_SECONDS if seconds is None else seconds)
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(max(0.0, until - time.monotonic()))
    return [(node, out[node]) for node in nodes]


def _together(*asks: Callable[[], Any]) -> list[Any]:
    """Questions for one node that do not wait for each other. The first that failed is the failure of them all."""
    said = [answer for _, answer in _both(lambda at: asks[at](), list(range(len(asks))))]
    for answer in said:
        if isinstance(answer, Exception):
            raise answer
    return said


def _two_agree(answers: list[Any]) -> Any:
    """The first answer that two nodes gave, or None. One node alone settles nothing."""
    return next((answer for answer in answers if answers.count(answer) >= 2), None)


def _call(node: str, to: str, data: str, block: str) -> bytes:
    answer = str(ask_node(node, "eth_call", [{"to": to, "data": data}, block]) or "0x")
    return bytes.fromhex(answer[2:])


def _text(raw: bytes) -> str:
    """A string a contract returned; some old tokens return 32 plain bytes instead."""
    if len(raw) == 32:
        raw = raw.rstrip(b"\0")
    elif len(raw) >= 64:
        size = int.from_bytes(raw[32:64], "big")
        raw = raw[64:64 + min(size, 200)]
    else:
        return ""
    return clean(raw.decode("utf-8", "replace"), 40)


# ── what a transaction does, read from what it would log ───────────────────


def _topic(text: str) -> str:
    return "0x" + eth.keccak(text.encode()).hex()


TRANSFER = _topic("Transfer(address,address,uint256)")
APPROVAL = _topic("Approval(address,address,uint256)")
APPROVAL_ALL = _topic("ApprovalForAll(address,address,bool)")
SINGLE = _topic("TransferSingle(address,address,address,uint256,uint256)")
BATCH = _topic("TransferBatch(address,address,address,uint256[],uint256[])")
PERMIT2_APPROVAL = _topic("Approval(address,address,address,uint160,uint48)")
PERMIT2_PERMIT = _topic("Permit(address,address,address,uint160,uint48,uint48)")
DEPOSIT = _topic("Deposit(address,uint256)")
WITHDRAWAL = _topic("Withdrawal(address,uint256)")
MOVES_OR_GIVES = {TRANSFER, APPROVAL, APPROVAL_ALL, SINGLE, BATCH, PERMIT2_APPROVAL, PERMIT2_PERMIT}
CONTROL = {
    _topic("OwnershipTransferred(address,address)"): "owner",
    _topic("OwnershipTransferStarted(address,address)"): "owner",
    _topic("RoleGranted(bytes32,address,address)"): "role",
    _topic("Upgraded(address)"): "code",
    _topic("AdminChanged(address,address)"): "admin",
}
# Calls that hand something over whatever they log: a token that logs nothing is still read right.
GIVES = {eth.selector(text): text for text in (
    "approve(address,uint256)", "increaseAllowance(address,uint256)", "setApprovalForAll(address,bool)",
    "approve(address,address,uint160,uint48)", "transfer(address,uint256)", "transferFrom(address,address,uint256)",
    "safeTransferFrom(address,address,uint256)", "safeTransferFrom(address,address,uint256,bytes)",
    "safeTransferFrom(address,address,uint256,uint256,bytes)",
    "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)", "transferOwnership(address)")}
# Calls that carry other calls: the same four bytes can do anything at all, so no allowance covers one.
CARRIES = {eth.selector(text) for text in (
    "multicall(bytes[])", "multicall(uint256,bytes[])", "multicall(bytes32,bytes[])", "aggregate((address,bytes)[])",
    "tryAggregate(bool,(address,bytes)[])", "aggregate3((address,bool,bytes)[])",
    "aggregate3Value((address,bool,uint256,bytes)[])", "execute(bytes,bytes[])", "execute(bytes,bytes[],uint256)",
    "execute(address,uint256,bytes)", "execute(bytes32,bytes)", "executeBatch(address[],bytes[])",
    "executeBatch(address[],uint256[],bytes[])", "executeBatch((address,uint256,bytes)[])",
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)")}
# Events that only describe what the token movements beside them already say, or how a picture is drawn.
SAYS_NOTHING_NEW = {_topic(text) for text in (
    "Swap(address,uint256,uint256,uint256,uint256,address)", "Swap(address,address,uint256,uint256,uint256,uint256)",
    "Swap(address,address,int256,int256,uint160,uint128,int24)",
    "Swap(address,address,int256,int256,uint160,uint128,int24,uint128,uint128)",
    "Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)", "Sync(uint112,uint112)", "Sync(uint256,uint256)",
    "Fees(address,uint256,uint256)", "MetadataUpdate(uint256)", "BatchMetadataUpdate(uint256,uint256)")}


def _at(topic: str) -> str:
    return eth.checksum("0x" + topic[-40:])


def _words(data: str) -> list[int]:
    raw = bytes.fromhex(data[2:])
    return [int.from_bytes(raw[i:i + 32], "big") for i in range(0, len(raw) - 31, 32)]


def _batch(data: str) -> list[tuple[int, int]]:
    words = _words(data)
    first, second = words[0] // 32, words[1] // 32
    count = words[first]
    return list(zip(words[first + 1:first + 1 + count], words[second + 1:second + 1 + count]))


def _hides_an_address(data: str) -> bool:
    """Whether an event carries something address-like off the 32-byte grid: a call packed inside it, most likely."""
    raw = bytes.fromhex(data[2:])
    return any(raw[at:at + 12] == bytes(12) and raw[at + 12] and sum(map(bool, raw[at + 12:at + 32])) >= 12
               for at in range(len(raw) - 31) if at % 32)


def effects(wallet: str, logs: list[Mapping[str, Any]], call: str = "") -> dict[str, Any]:
    """Everything the logs of a try say about who gains, who loses and who is let in.

    `moves` are token movements, `id` set for an NFT; `ether` is what each address gains or loses; `unread` is every
    event PassBook does not know, with the addresses it names; `lets` is what others let someone take of theirs. `call`
    is the call's own bytes: a number in an event's data is only taken for an address when the call names it too, since
    prices and large amounts are the same size."""
    ether: dict[str, int] = {}
    moves: list[dict[str, Any]] = []
    approvals: list[dict[str, Any]] = []
    control: list[dict[str, Any]] = []
    unread: list[dict[str, Any]] = []
    lets: list[dict[str, Any]] = []

    def let(owner: str, token: str, to: str, amount: int | None, ident: int | None = None, every: bool | None = None) -> None:
        given = {"token": token, "to": to, "amount": amount, "id": ident, **({} if every is None else {"all": every})}
        if owner == wallet:
            approvals.append(given)
        elif amount != 0 and every is not False and to != ZERO:
            lets.append({**given, "from": owner})

    def move(token: str, frm: str, to: str, amount: int, ident: int | None = None, many: bool = False) -> None:
        moves.append({"token": token, "from": frm, "to": to, "amount": amount, "id": ident, "many": many})

    for log in logs:
        topics = [str(topic).lower() for topic in log.get("topics") or []]
        kind, data, where = topics[0] if topics else "", str(log.get("data") or "0x"), eth.checksum(str(log["address"]))
        words, size = _words(data), len(topics)
        if where.lower() == TRACED_ETH and kind == TRANSFER and size == 3 and words:
            frm, to = _at(topics[1]), _at(topics[2])
            ether[frm] = ether.get(frm, 0) - words[0]
            ether[to] = ether.get(to, 0) + words[0]
        elif kind == TRANSFER and size == 4:
            move(where, _at(topics[1]), _at(topics[2]), 1, int(topics[3], 16))
        elif kind == TRANSFER and size == 3 and words:
            move(where, _at(topics[1]), _at(topics[2]), words[0])
        elif kind == TRANSFER and size == 1 and len(words) == 3:  # tokens from before events had searchable parts
            move(where, _at(format(words[0], "064x")), _at(format(words[1], "064x")), words[2])
        elif kind == SINGLE and size == 4 and len(words) >= 2:
            move(where, _at(topics[2]), _at(topics[3]), words[1], words[0], True)
        elif kind == BATCH and size == 4:
            for ident, amount in _batch(data):
                move(where, _at(topics[2]), _at(topics[3]), amount, ident, True)
        elif kind == DEPOSIT and where == WETH and size == 2 and words:
            move(where, ZERO, _at(topics[1]), words[0])
        elif kind == WITHDRAWAL and where == WETH and size == 2 and words:
            move(where, _at(topics[1]), ZERO, words[0])
        elif kind == APPROVAL and size == 4:
            let(_at(topics[1]), where, _at(topics[2]), None, int(topics[3], 16))
        elif kind == APPROVAL and size == 3 and words:
            let(_at(topics[1]), where, _at(topics[2]), words[0])
        elif kind in (PERMIT2_APPROVAL, PERMIT2_PERMIT) and size == 4 and words:
            let(_at(topics[1]), _at(topics[2]), _at(topics[3]), words[0])
        elif kind == APPROVAL_ALL and size == 3 and words:
            let(_at(topics[1]), where, _at(topics[2]), None, every=bool(words[0]))
        elif kind in CONTROL:
            control.append({"at": where, "what": CONTROL[kind],
                            "to": _at(topics[2]) if size > 2 else _at(topics[1]) if size > 1 else ""})
        elif kind not in SAYS_NOTHING_NEW:
            said = [int(topic, 16) for topic in topics[1:]] + [word for word in words if format(word, "040x") in call]
            named = sorted({number for number in said if 2 ** 96 <= number < 2 ** 160})
            unread.append({"at": where, "kind": kind, "names": [_at(format(number, "064x")) for number in named],
                           "maybe": any(2 ** 96 <= word < 2 ** 160 and word not in named for word in words),
                           # What is known to move or give something, laid out in a way that is not, is never guessed at.
                           "hides": kind in MOVES_OR_GIVES or _hides_an_address(data)})
    return {"ether": {who: net for who, net in sorted(ether.items()) if net}, "moves": moves,
            "approvals": approvals, "control": control, "unread": unread, "lets": lets}


# ── trying it ──────────────────────────────────────────────────────────────


def _revert_words(error: Mapping[str, Any], returned: str) -> str:
    data = str(error.get("data") or returned or "0x")
    if data.startswith("0x08c379a0") and len(data) > 138:
        said = _text(bytes.fromhex(data[10:]))
        if said:
            return said
    if data.startswith("0x4e487b71"):
        return "the contract stopped on an internal error"
    if len(data) >= 10:
        return f"the contract gave the error code {data[:10]}"
    return clean(error.get("message"), 120) or "no reason given"


def _head(node: str, chain: int) -> dict[str, Any]:
    def usual_tip() -> int:
        try:
            return _number(ask_node(node, "eth_maxPriorityFeePerGas", []))
        except (NodeError, NodeRefused):
            return 1_000_000
    its_chain, block, tip = _together(lambda: _number(ask_node(node, "eth_chainId", [])),
                                      lambda: ask_node(node, "eth_getBlockByNumber", ["latest", False]), usual_tip)
    if its_chain != chain:
        raise NodeError("a different network")
    return {"number": _number(block["number"]), "tip": tip}


def _try(node: str, wallet: str, plan: Mapping[str, Any], block: Mapping[str, Any], gas: int, max_fee: int, tip: int) -> dict[str, Any]:
    """Tried the way it will run: a contract that asks what gas costs, or what block this is, gets a real answer. With
    those left out they read as zero, which is all it takes to behave only while being tried."""
    call = {"from": wallet, "to": plan["to"], "value": hex(plan["value"]), "data": "0x" + plan["data"].hex(), "gas": hex(gas),
            "maxFeePerGas": hex(max_fee), "maxPriorityFeePerGas": hex(tip)}
    like = {"number": hex(block["number"] + 1), "time": hex(block["time"] + 2), "baseFeePerGas": hex(block["base"]), **block["like"]}
    done = ask_node(node, "eth_simulateV1", [{"blockStateCalls": [{"blockOverrides": like, "calls": [call]}], "traceTransfers": True,
                                              "validation": False}, hex(block["number"])])[0]["calls"][0]
    if _number(done["status"]) != 1:
        return {"fails": _revert_words(done.get("error") or {}, str(done.get("returnData") or "0x"))}
    return {"fails": "", "gas": _number(done["gasUsed"]), "effects": effects(wallet, done.get("logs") or [], plan["data"].hex())}


_POOR = "there is not enough ETH in the wallet"


def _view(node: str, wallet: str, plan: Mapping[str, Any], number: int, tip: int, terms: Mapping[str, Any] | None,
          floor: int) -> dict[str, Any]:
    """Everything the card says, as one node has it, at one block. `terms`: the gas and fee its owner already allowed."""
    at = hex(number)
    block, code, balance, own = _together(
        lambda: ask_node(node, "eth_getBlockByNumber", [at, False]),
        lambda: str(ask_node(node, "eth_getCode", [plan["to"], at]) or "0x"),
        lambda: _number(ask_node(node, "eth_getBalance", [wallet, at])),
        lambda: str(ask_node(node, "eth_getCode", [wallet, at]) or "0x"))
    base = _number(block["baseFeePerGas"])
    here = {"number": number, "time": _number(block["timestamp"]), "base": base,
            "like": {name: str(block[said]) for name, said in (("feeRecipient", "miner"), ("prevRandao", "mixHash")) if block.get(said)}}
    net = NETWORKS[plan["network"]]
    seen: dict[str, Any] = {
        "wallet": wallet, "block": here, "hash": str(block["hash"]), "base": base, "tip": tip, "poor": False,
        "balance": balance,
        "contract": len(code) > 2, "code": hashlib.sha256(code.encode()).hexdigest(),
        "wallet_code": len(own) > 2,
    }
    max_fee = max(int(terms["max_fee"]), base + tip) if terms else max(base * 2 + tip, floor)
    # The network only runs what the wallet could pay for in full, so a wallet with little in it is tried with less.
    most = min(FIRST_GAS, (seen["balance"] - plan["value"]) // max_fee)
    if most < 21_000:
        return {**seen, "fails": _POOR, "poor": True}
    first = _try(node, wallet, plan, here, most, max_fee, tip)
    seen.update(first)
    if first["fails"]:
        if most < FIRST_GAS:
            seen["fails"] += ", or the wallet holds too little ETH for its network fee"
        return seen
    # The network gives some gas back at the end and holds some back for inner calls, so the limit leaves room for
    # both, and it is tried again with exactly the limit that will be signed.
    seen["limit"] = first["gas"] * 3 // 2 + 10_000 if plan["data"] or seen["contract"] else first["gas"]
    exact = int(terms["limit"]) if terms else seen["limit"]
    if seen["balance"] < plan["value"] + exact * max_fee:
        return {**seen, "fails": _POOR, "poor": True}
    seen.update(_try(node, wallet, plan, here, exact, max_fee, tip))
    if seen["fails"]:
        return seen
    seen["tokens"], seen["name"], seen["publish"], seen["price"] = _together(
        lambda: _tokens(node, plan, seen, at),
        lambda: _named(node, plan["to"], at, "0x06fdde03") if seen["contract"] else "",
        lambda: _publish_cost(node, len(plan["data"]) + 200, at),
        lambda: _price(node, net["feed"], here["time"], at))
    return seen


def _named(node: str, where: str, at: str, what: str) -> str:
    try:
        return _text(_call(node, where, what, at))
    except NodeRefused:
        return ""


def _tokens(node: str, plan: Mapping[str, Any], seen: Mapping[str, Any], at: str) -> dict[str, dict[str, Any]]:
    """Names for the tokens this touches. A token picks its own name, so one PassBook does not know is always shown
    with its address (`_token`)."""
    known = NETWORKS[plan["network"]]["tokens"]
    out: dict[str, dict[str, Any]] = {}
    touched = [move["token"] for move in seen["effects"]["moves"]] + [a["token"] for name in ("approvals", "lets") for a in seen["effects"][name]]
    for token in list(dict.fromkeys(touched))[:8]:
        nft = any(move["id"] is not None for move in seen["effects"]["moves"] + seen["effects"]["approvals"] + seen["effects"]["lets"]
                  if move["token"] == token)
        name = known.get(token) or _named(node, token, at, "0x06fdde03" if nft else "0x95d89b41")
        decimals = 0
        if not nft:
            try:
                raw = _call(node, token, "0x313ce567", at)
                decimals = int.from_bytes(raw, "big") if len(raw) == 32 else -1
            except NodeRefused:
                decimals = -1
        out[token] = {"name": clean(name, 24), "known": token in known, "decimals": decimals if 0 <= decimals <= 36 else -1}
    return out


def _publish_cost(node: str, size: int, at: str) -> int:
    try:
        raw = _call(node, FEE_ORACLE, "0xf1c7a58b" + format(size, "064x"), at)
        return int.from_bytes(raw, "big") if len(raw) == 32 else 0
    except NodeRefused:
        return 0


def _price(node: str, feed: str, now: int, at: str) -> int:
    """Dollars for one ETH, times 10^8, or 0 when there is no fresh price: then there is no allowance either."""
    try:
        raw = _call(node, feed, "0xfeaf968c", at)
    except NodeRefused:
        return 0
    if len(raw) != 160:
        return 0
    answer, updated = int.from_bytes(raw[32:64], "big"), int.from_bytes(raw[96:128], "big")
    return answer if 10 ** 9 < answer < 10 ** 14 and 0 <= now - updated + 60 <= PRICE_MAX_AGE else 0


def _agree(one: Mapping[str, Any], two: Mapping[str, Any]) -> bool:
    """The same in everything. Two that both fail agree, though each node words a failure its own way."""
    return bool(one["fails"] and two["fails"]) or one == two


_DISAGREE = ("Two separate {net} nodes gave different answers about this transaction, so PassBook stopped. Nothing was asked "
             "or signed. Try again in a minute.")


def look(plan: Mapping[str, Any], wallet: str, terms: Mapping[str, Any] | None = None,
         stuck: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Try the transaction on two nodes at one block. Raises Stop unless both say the same. `terms`: an earlier look,
    whose gas and fee are what will be signed, so they are what it is tried with. `stuck`: a send this one replaces,
    which nodes only allow for an eighth more."""
    tip_floor, fee_floor = (int(stuck[name]) * 9 // 8 + 1 for name in ("tip", "maxFee")) if stuck else (0, 0)
    net = NETWORKS[plan["network"]]
    away = Stop("network-unavailable", f"PassBook could not reach two separate {net['label']} nodes, so it could not check "
                                       "this transaction. Nothing was asked or signed. Try again in a minute.")
    for attempt in range(2):
        heads = [(node, head) for node, head in _both(lambda n: _head(n, net["chain"]), list(net["nodes"]))
                 if isinstance(head, dict)]
        # The one in the middle is not one liar's to choose, so nobody can have this tried on an old block.
        middle = sorted(head["number"] for _, head in heads)[len(heads) // 2] if heads else 0
        heads = [(node, head) for node, head in heads if abs(head["number"] - middle) <= HEADS_APART]
        if len(heads) < 2:
            if attempt:
                raise away
            time.sleep(1)
            continue
        number = min(head["number"] for _, head in heads)
        tip = int(terms["tip"]) if terms else min(max(min(head["tip"] for _, head in heads), 100_000), 50_000_000)
        tip = max(tip, tip_floor)

        def view(nodes: list[str]) -> list[tuple[str, dict[str, Any]]]:
            return [(node, seen) for node, seen in _both(lambda n: _view(n, wallet, plan, number, tip, terms, fee_floor), nodes, VIEW_SECONDS)
                    if isinstance(seen, dict)]
        views = view([node for node, _ in heads[:2]])
        if len(views) < 2 and len(heads) > 2:
            views += view([heads[2][0]])
        if len(views) >= 2:
            if _agree(views[0][1], views[1][1]):
                break
            if attempt:
                raise Stop("nodes-disagree", _DISAGREE.format(net=net["label"]))
        elif attempt:
            raise away
        time.sleep(1)
    seen = dict(views[0][1])
    if abs(time.time() - seen["block"]["time"]) > BLOCK_MAX_AGE:
        raise Stop("network-unavailable", f"{net['label']} looks stuck, or this computer's clock is wrong. Nothing was asked "
                                          "or signed.")
    if plan["data"] and not seen["contract"]:
        raise Stop("no-contract", f"There is no contract at {plan['to']} on {net['label']}, so this call would do nothing. "
                                  "Check the address and the network.")
    poor = Stop("not-enough", f"The wallet {wallet} holds {amount(seen['balance'], 18)} ETH, which does not cover this and "
                              "its network fee. Nothing was asked or signed.")
    if seen["poor"]:
        raise poor
    if seen["fails"]:
        raise Stop("would-fail", f"{net['label']} says this transaction would fail: {seen['fails']}. Nothing was asked or signed.")
    seen["max_fee"] = max(seen["base"] * 2 + seen["tip"], fee_floor)
    seen["fee"] = seen["limit"] * seen["max_fee"] + seen["publish"] * 2
    if seen["balance"] < plan["value"] + seen["fee"]:
        raise poor
    seen["nodes"] = [node for node, _ in views[:2]]
    return seen


def refusal(plan: Mapping[str, Any], wallet: str, seen: Mapping[str, Any]) -> str:
    """Why this is not put to the owner at all, or ""."""
    unlimited = ("This gives {who} the right to take every {what} from this wallet, now and later. PassBook does not sign an "
                 "approval with no limit. Approve the exact amount that is needed.")
    for given in seen["effects"]["approvals"]:
        what = _token(given["token"], seen)
        if given.get("all") or (given["amount"] is not None
                                and (given["amount"] >= NO_LIMIT or given["amount"] == WALLET_INFINITY)):
            return unlimited.format(who=given["to"], what=what)
    # The same calls to a token that logs nothing: read from the call itself.
    said, words = GIVES.get(plan["selector"], ""), _words("0x" + plan["data"][4:].hex())
    if said.startswith(("approve(address,uint256)", "increaseAllowance")) and len(words) > 1 and words[1] >= NO_LIMIT and \
            not any(given["id"] is not None for given in seen["effects"]["approvals"]):
        return unlimited.format(who=_at(format(words[0], "064x")), what="token of this kind")
    if said.startswith("setApprovalForAll") and len(words) > 1 and words[1]:
        return unlimited.format(who=_at(format(words[0], "064x")), what="token of this kind")
    if plan["to"] == wallet and plan["data"]:
        return "This calls the wallet itself, which PassBook does not sign."
    if sum(line["kind"] in ("gives", "out") for line in say(plan, wallet, seen)) > MOST_LOSSES:
        return "This takes or gives away too many things at once for its owner to read. Split it up."
    return ""


def _chosen(plan: Mapping[str, Any], move: Mapping[str, Any]) -> bool:
    """Whether what is minted is fixed. A numbered one the call does not name takes whatever number is free when it lands;
    where many share a number (ERC-1155), the number is what kind of thing it is."""
    return move["many"] or move["id"] in _words("0x" + plan["data"][4:].hex())


def _strangers(plan: Mapping[str, Any], wallet: str, done: Mapping[str, Any]) -> list[str]:
    """Addresses that only an event PassBook cannot read names: who may just have been let in."""
    known = {wallet, plan["to"], ZERO, *NETWORKS[plan["network"]]["tokens"], *done["ether"]}
    for move in done["moves"]:
        known |= {move["token"], move["from"], move["to"]}
    return list(dict.fromkeys(name for name in [
        name for log in done["unread"] for name in log["names"]] + [given["to"] for given in done["lets"]] if name not in known))


def _event_kinds(seen: Mapping[str, Any]) -> list[str]:
    """The kinds of event PassBook cannot read here, and whether each names somebody. An allowance is for the ones that were there when it was given."""
    return sorted({f"{log['at']} {log['kind']}" + (" names someone" if set(log["names"]) - {seen["wallet"], log["at"]} else "")
                   for log in seen["effects"]["unread"]})


def _new_to(held: Mapping[str, Any], seen: Mapping[str, Any]) -> str:
    if set(_event_kinds(seen)) <= set(held.get("events") or []):
        return ""
    return f"It does something PassBook can't read, and did not when you allowed ${held['limit']} a day, so it asks."


def always_asks(plan: Mapping[str, Any], wallet: str, seen: Mapping[str, Any]) -> str:
    """Why no allowance can cover this, or "" when one can.

    Written as what is let through, not as what is caught: the call has to be to a contract, its result has to be
    something PassBook can read, and nothing of the wallet's but ETH may go anywhere."""
    done = seen["effects"]
    if not seen["contract"] or not plan["selector"]:
        return "It sends ETH straight to an address."
    if seen["wallet_code"]:
        return "This wallet runs code of its own."
    if plan["selector"] in CARRIES:
        return "It can carry any other call inside it."
    if plan["selector"] in GIVES:
        return "It hands something over, or lets someone else take it."
    if done["approvals"]:
        return "It changes who may take something from this wallet."
    if done["lets"]:
        return "It changes who may take something from another address."
    if done["control"]:
        return "It changes who controls a contract."
    if any(move["to"] != wallet and move["from"] != ZERO for move in done["moves"]):
        return "It moves a token to someone else."
    if any(log["at"] != plan["to"] for log in done["unread"]):
        return "It does something at another contract that PassBook can't read."
    if any(log["hides"] for log in done["unread"]) or _strangers(plan, wallet, done):
        return "It does something PassBook can't read, and names an address that has no other part in it."
    paid = -done["ether"].get(wallet, 0)
    if sum(net for who, net in done["ether"].items() if who != wallet and net > 0) > max(0, paid):
        return "It pays out ETH that did not come from this wallet."
    if not done["moves"] and not done["ether"]:
        return "PassBook can't read what it does."
    if not seen["price"]:
        return "There is no fresh dollar price to count it with."
    return ""


# ── saying it ──────────────────────────────────────────────────────────────


def amount(raw: int, decimals: int) -> str:
    """A token amount a person can read, never rounded to look like nothing."""
    whole, part = divmod(raw, 10 ** decimals)
    if not part:
        return f"{whole:,}"
    digits = str(part).rjust(decimals, "0")
    keep = 6 if whole else max(6, len(digits) - len(digits.lstrip("0")) + 3)
    cut = digits[:keep].rstrip("0")
    return f"{whole:,}" + (f".{cut}" if cut else "")


def dollars(micro: int) -> str:
    if micro < 10_000:
        return "less than $0.01"
    return f"${micro / MICRO:,.2f}"


def in_dollars(wei: int, price: int) -> int:
    """Millionths of a dollar, rounded up."""
    return -(-wei * price // 10 ** 20)


def short(address: str) -> str:
    return f"{address[:6]}…{address[-4:]}"


def _token(token: str, seen: Mapping[str, Any]) -> str:
    about = seen["tokens"].get(token) or {}
    if about.get("known"):
        return about["name"]
    return f"{about['name']} ({short(token)})" if about.get("name") else f"token {short(token)}"


def _how_much(move: Mapping[str, Any], seen: Mapping[str, Any]) -> str:
    name = _token(move["token"], seen)
    if move["id"] is not None:
        ident = str(move["id"])
        ident = ident if len(ident) <= 12 else f"{ident[:5]}…{ident[-4:]}"
        return (f"{move['amount']:,} of " if move["amount"] not in (1, None) else "") + f"{name} #{ident}"
    decimals = (seen["tokens"].get(move["token"]) or {}).get("decimals", -1)
    return f"{amount(move['amount'], decimals)} {name}" if decimals >= 0 else f"{move['amount']:,} units of {name}"


def _net(moves: list[Mapping[str, Any]], wallet: str) -> list[dict[str, Any]]:
    """What the wallet ends up having lost and gained: a token that only passes through it is neither."""
    totals: dict[tuple[str, Any], int] = {}
    for move in moves:
        key = (move["token"], move["id"])
        totals[key] = totals.get(key, 0) + (move["amount"] if move["to"] == wallet else 0) \
            - (move["amount"] if move["from"] == wallet else 0)
    return [{"token": token, "id": ident, "amount": abs(net), "out": net < 0} for (token, ident), net in totals.items() if net]


def _unreported(plan: Mapping[str, Any], seen: Mapping[str, Any]) -> tuple[str, str] | None:
    """What a call that hands something over asks for, when the contract reported nothing of it: (kind, words)."""
    said, words, done = GIVES.get(plan["selector"], ""), _words("0x" + plan["data"][4:].hex()), seen["effects"]
    if not said or done["moves"] or done["approvals"] or done["control"] or len(words) < said.count(",") + 1:
        return None
    what = f"{seen['name']} ({short(plan['to'])})" if seen["name"] else f"token {short(plan['to'])}"
    who = [short(_at(format(word, "064x"))) for word in words[:3]]
    if said.startswith("transferOwnership"):
        return "gives", f"Hands control of {short(plan['to'])} to {who[0]}"
    if said.startswith("approve(address,address"):
        return ("gives", f"Lets {who[1]} take up to {words[2]:,} units of token {who[0]}") if words[2] else \
            ("quiet", f"Stops {who[1]} from taking token {who[0]}")
    if said.startswith(("approve", "increaseAllowance", "setApprovalForAll")):
        return ("gives", f"Lets {who[0]} take up to {words[1]:,} units of {what}") if words[1] else \
            ("quiet", f"Stops {who[0]} from taking {what}")
    if said.startswith("transfer("):
        return "out", f"Sends {words[1]:,} units of {what} to {who[0]}"
    if said.startswith("safeBatch"):
        return "out", f"Moves several of {what} from {who[0]} to {who[1]}"
    return "out", f"Moves {what}, amount or number {words[2]:,}, from {who[0]} to {who[1]}"


def say(plan: Mapping[str, Any], wallet: str, seen: Mapping[str, Any]) -> list[dict[str, str]]:
    """What happens, a line each, what is lost or given away first: the first line is the card's headline."""
    done, price, none = seen["effects"], seen["price"], ZERO
    lines: list[dict[str, str]] = []

    def line(kind: str, text: str, keep: bool = False) -> None:
        lines.append({"kind": kind, "text": text, "keep": keep or kind in ("gives", "out")})

    def whom(address: str) -> str:
        return "this wallet" if address == wallet else short(address)

    for given in done["approvals"]:
        if given["amount"] == 0 or given.get("all") is False or given["to"] == none:
            line("quiet", f"Stops {short(given['to'])} from taking {_token(given['token'], seen)}")
        else:
            line("gives", f"Lets {short(given['to'])} take " + ("" if given["id"] is not None else "up to ") + _how_much(given, seen))
    for change in done["control"]:
        where = short(change["at"])
        line("gives", {"owner": f"Hands control of {where} to {whom(change['to'])}",
                       "admin": f"Hands control of {where} to {whom(change['to'])}",
                       "role": f"Gives {whom(change['to'])} a role on {where}",
                       "code": f"Replaces the code of {where}"}[change["what"]])
    for given in done["lets"][:2]:
        every = given.get("all") or (given["amount"] is not None and given["amount"] >= NO_LIMIT)
        line("gives" if given["from"] == plan["to"] or given["to"] in _strangers(plan, wallet, done) else "quiet",
             f"Lets {short(given['to'])} take " + (f"any amount of {_token(given['token'], seen)}" if every else _how_much(given, seen))
             + f" from {short(given['from'])}", True)
    if len(done["lets"]) > 2:
        line("quiet", f"Lets others take from other addresses {len(done['lets']) - 2} more times", True)
    ether = done["ether"].get(wallet, 0)
    for net in [net for net in _net(done["moves"], wallet) if net["out"]]:
        to = {move["to"] for move in done["moves"] if (move["token"], move["id"]) == (net["token"], net["id"])
              and move["from"] == wallet}
        if to == {none}:
            line("out", f"Burns {_how_much(net, seen)}")
        else:
            line("out", f"Sends {_how_much(net, seen)} to " + (short(next(iter(to))) if len(to) == 1 else f"{len(to)} addresses"))
    if ether < 0:
        worth = f" ({dollars(in_dollars(-ether, price))})" if price else ""
        line("out", f"Pays {amount(-ether, 18)} ETH{worth}" if plan["data"] else
             f"Sends {amount(-ether, 18)} ETH{worth} to {short(plan['to'])}")
    # Newly made tokens first, then what moved here from someone else.
    minted = [move for move in done["moves"] if move["from"] == none]
    for move in minted[:4]:
        if move["token"] == WETH:
            line("in", f"Turns ETH into {_how_much(move, seen)}")
        else:
            free = " or the next one free" if move["id"] is not None and not _chosen(plan, move) else ""
            line("in", f"Mints {_how_much(move, seen)}{free} to {whom(move['to'])}")
    if len(minted) > 4:
        line("in", f"Mints {len(minted) - 4} more")
    made = {(move["token"], move["id"]) for move in minted if move["to"] == wallet}
    for net in [net for net in _net(done["moves"], wallet) if not net["out"] and (net["token"], net["id"]) not in made][:4]:
        line("in", f"Receives {_how_much(net, seen)}")
    if ether > 0:
        line("in", f"Receives {amount(ether, 18)} ETH")
    # ETH that is not this wallet's: money in a contract its owner runs is theirs to lose too.
    gain = [(who, net) for who, net in done["ether"].items() if who != wallet and net > 0]
    payers = [who for who, net in done["ether"].items() if who != wallet and net < 0]
    for who, net in gain[:2] if payers else []:
        line("out", f"Pays {amount(net, 18)} ETH to {short(who)} from " + (short(payers[0]) if len(payers) == 1 else "other addresses"))
    if payers and len(gain) > 2:
        line("out", f"Pays ETH to {len(gain) - 2} more addresses")
    onward = [who for who, _ in gain if who != plan["to"]]
    if ether < 0 and onward and not payers:
        line("quiet", f"The ETH goes on to {short(onward[0])}" + (f" and {len(onward) - 1} more" if len(onward) > 1 else ""))
    others = [move for move in done["moves"] if wallet not in (move["from"], move["to"]) and move["from"] != none]
    for move in others[:2]:
        line("quiet", f"Moves {_how_much(move, seen)} from {short(move['from'])} to {short(move['to'])}")
    if len(others) > 2:
        line("quiet", f"Moves tokens between other addresses {len(others) - 2} more times")
    asked = _unreported(plan, seen)
    if asked:
        line(*asked)
    if not lines:
        where = f"{seen['name']} ({short(plan['to'])})" if seen["name"] else short(plan["to"])
        line("unclear", f"Calls {where}. PassBook can't read what it changes" if done["unread"] else
             f"Calls {where}. It reports no change")
    elif done["unread"]:
        about = [name for log in done["unread"] for name in log["names"] if name != wallet]
        line("quiet", "Reports something else that PassBook can't read" + (
            f", naming {short(about[0])}" if about else ". It may name an address" if any(log["maybe"] for log in done["unread"]) else ""), True)
    return sorted(lines, key=lambda each: {"gives": 0, "out": 1, "in": 2, "quiet": 3, "unclear": 3}[each["kind"]])


def _named_addresses(plan: Mapping[str, Any], wallet: str, seen: Mapping[str, Any]) -> list[str]:
    """Every address the card shortens, in full: two that look alike shortened are cheap to make."""
    done = seen["effects"]
    found = [given[name] for given in done["approvals"] for name in ("to", "token")] + [
        change[name] for change in done["control"] for name in ("to", "at") if change[name]] + [
        given[name] for given in done["lets"] for name in ("to", "from", "token")] + [
        move[name] for move in sorted(done["moves"], key=lambda move: move["from"] != wallet) for name in ("to", "from", "token")] + [
        who for who in done["ether"]] + _strangers(plan, wallet, done)
    if _unreported(plan, seen):
        found += [_at(format(word, "064x")) for word in _words("0x" + plan["data"][4:].hex())[:3] if 2 ** 96 <= word < 2 ** 160]
    return [who for who in dict.fromkeys(found) if who not in (wallet, plan["to"], ZERO)][:12]


def card(plan: Mapping[str, Any], wallet: str, seen: Mapping[str, Any], *, over: str = "",
         sent_before: bool = False) -> dict[str, Any]:
    """What every surface shows of this transaction. Words only: a surface adds none of its own about what it does."""
    net, lines = NETWORKS[plan["network"]], say(plan, wallet, seen)
    warn = []
    paid = -seen["effects"]["ether"].get(wallet, 0)
    if paid * 2 >= seen["balance"] > 0:
        warn.append(f"This takes {min(100, paid * 100 // seen['balance'])}% of the ETH in this wallet."
                    + ("" if sent_before else " PassBook has never sent anything to this address."))
    # From what was understood, never from the function's name: that is the agent's word, and another name with the same
    # four bytes can be found.
    unclear, strange = lines[0]["kind"] == "unclear", _strangers(plan, wallet, seen["effects"])
    if unclear:
        warn.append("PassBook can't read this call or see it change anything here."
                    + (f" It names {short(strange[0])}, which it may be letting in." if strange else "")
                    + " Allow it only if you know what it is.")
    elif strange and any(strange[0] in log["names"] for log in seen["effects"]["unread"]):
        warn.append(f"It also does something PassBook can't read, and names {short(strange[0])}. It may be letting that address in.")
    elif any(log["hides"] for log in seen["effects"]["unread"]):
        warn.append("It also does something PassBook can't read. Allow it only if you know what it is.")
    if _unreported(plan, seen):
        warn.append("The contract did not report this itself. PassBook read it from the call.")
    rest, spare = lines[1:], 6 - sum(line["keep"] for line in lines[1:])
    if len(rest) > 6:  # only what brings in or costs nothing is ever left out, and it is counted
        shown = {id(line) for line in [line for line in rest if not line["keep"]][:max(0, spare)]}
        rest = [line for line in rest if line["keep"] or id(line) in shown]
        rest.append({"kind": "quiet", "text": f"And {len(lines) - 1 - len(rest)} more changes that bring in or cost nothing"})
    fee = dollars(in_dollars(seen["fee"], seen["price"])) if seen["price"] else f"{amount(seen['fee'], 18)} ETH"
    fee = fee.capitalize() if fee.startswith("less") else f"Up to {fee}"
    return {
        "network": net["label"], "test": net["test"], "headline": lines[0]["text"], "tone": "quiet" if unclear else lines[0]["kind"],
        "lines": [{"kind": line["kind"], "text": line["text"]} for line in rest],
        "wallet": wallet, "to": plan["to"], "toName": seen["name"], "contract": seen["contract"],
        "call": plan["signature"] or plan["selector"], "args": plan["args"], "readable": bool(plan["signature"]) or not plan["data"],
        "named": _named_addresses(plan, wallet, seen),
        "value": f"{amount(plan['value'], 18)} ETH" if plan["value"] else "", "fee": fee,
        "said": plan["reason"], "warn": warn, "over": over,
    }


def same_outcome(plan: Mapping[str, Any], wallet: str, was: Mapping[str, Any], now: Mapping[str, Any]) -> str:
    """Why what was allowed is no longer what would happen, or "". What arrives in this wallet may be up to 1% less, and
    what others exchange among themselves up to 1% off, because prices move between blocks. A mint whose number the call
    does not choose may get a later one, as its card says. What leaves this wallet, who gets it, and who else has a part
    in it have to be exactly what they were."""
    def fixed(seen: Mapping[str, Any]) -> Any:
        done, net = seen["effects"], _net(seen["effects"]["moves"], wallet)

        def number(move: Mapping[str, Any]) -> str:
            return "the next free" if move["from"] == ZERO and move["id"] is not None and not _chosen(plan, move) else str(move["id"])
        return ([each for each in net if each["out"]],
                sorted({(move["token"], number(move)) for move in done["moves"] if move["to"] == wallet}),
                sorted((move["token"], number(move), move["from"], move["to"], move["amount"]) for move in done["moves"]
                       if move["id"] is not None or move["from"] == wallet),
                sorted({(move["token"], move["from"], move["to"]) for move in done["moves"]}),
                sorted((who, net > 0) for who, net in done["ether"].items() if who != wallet),
                _event_kinds(seen), sorted({name for log in done["unread"] for name in log["names"]}), any(log["hides"] for log in done["unread"]),
                sorted((each["token"], each["from"], each["to"], str(each["id"]), bool(each.get("all"))) for each in done["lets"]),
                done["approvals"], done["control"], seen["contract"], seen["code"], seen["wallet_code"])

    def others(seen: Mapping[str, Any]) -> dict[Any, int]:
        total: dict[Any, int] = {who: net for who, net in seen["effects"]["ether"].items() if who != wallet}
        for move in seen["effects"]["moves"]:
            if move["id"] is None and wallet not in (move["from"], move["to"]):
                pair = (move["token"], move["from"], move["to"])
                total[pair] = total.get(pair, 0) + move["amount"]
        for given in seen["effects"]["lets"]:
            if given["amount"] is not None:
                pair = ("lets", given["token"], given["from"], given["to"])
                total[pair] = total.get(pair, 0) + given["amount"]
        return total
    paid = [max(0, -seen["effects"]["ether"].get(wallet, 0)) for seen in (was, now)]

    def free(seen: Mapping[str, Any]) -> list[int]:
        return [move["id"] for move in seen["effects"]["moves"] if move["from"] == ZERO and move["id"] is not None and not _chosen(plan, move)]
    before, after = others(was), others(now)
    # A few people minting first is a later number. A far one, or an earlier one, is another thing.
    if fixed(was) != fixed(now) or paid[1] > paid[0] or \
            any(not 0 <= late - early <= NUMBERS_ON for early, late in zip(free(was), free(now))) or \
            any(abs(after[who] - had) * 100 > abs(had) for who, had in before.items()):
        return "It would now do something else than what was allowed: " + say(plan, wallet, now)[0]["text"] + "."
    before = {net["token"]: net["amount"] for net in _net(was["effects"]["moves"], wallet) if not net["out"] and net["id"] is None}
    after = {net["token"]: net["amount"] for net in _net(now["effects"]["moves"], wallet) if not net["out"] and net["id"] is None}
    before["eth"], after["eth"] = (max(0, seen["effects"]["ether"].get(wallet, 0)) for seen in (was, now))
    if any(after.get(token, 0) * 100 < had * 99 for token, had in before.items()):
        return "It would now bring in less than what was allowed."
    if now["limit"] * 5 > was["limit"] * 6 or now["base"] + was["tip"] > was["max_fee"]:
        return "The network fee went past the ceiling that was allowed."
    return ""


# ── the record: what was sent, and what an allowance has left ──────────────


def _store(root: Path):
    from passbook_managed_store import Store
    return Store(root)


def _live(row: Mapping[str, Any], dek: bytes | None, now: int) -> bool:
    from passbook_managed_store import approved
    return int(row.get("expiresMs") or 0) > now and (dek is None or approved("allowance", row, dek))


def _spent(tx: Any, allowance: str, now: int) -> list[tuple[int, int]]:
    """(when, how much) for each send under this allowance that the last 24 hours still count."""
    return sorted((row["atMs"], int(row["usd"])) for row in tx.all("transaction")
                  if row.get("allowance") == allowance and row["atMs"] > now - DAY_MS)


SCOPE = ("agent", "key", "workspace", "network", "wallet", "contract", "selector")


def find_allowance(tx: Any, scope: Mapping[str, str], dek: bytes | None) -> dict[str, Any] | None:
    """The allowance in force for exactly this scope. Without the vault's key no seal can be checked, so none is."""
    from passbook_managed_store import now_ms
    if not dek:
        return None
    now = now_ms()
    return next((row for row in tx.all("allowance") if all(row.get(name) == scope[name] for name in SCOPE)
                 and _live(row, dek, now)), None)


def room(tx: Any, row: Mapping[str, Any], cost: int) -> str:
    """"" when this allowance covers `cost`; otherwise why not, as the card says it."""
    from passbook_managed_store import now_ms
    now, limit = now_ms(), int(row["limit"]) * MICRO
    spent = _spent(tx, row["id"], now)
    left = limit - sum(usd for _, usd in spent)
    if cost > limit:
        return f"This alone is more than your ${row['limit']} a day, so it asks."
    if cost <= left:
        return ""
    freed, until = left, 0
    for at, usd in spent:
        freed, until = freed + usd, at + DAY_MS
        if freed >= cost:
            break
    when = datetime.fromtimestamp(until / 1000)
    day = "today" if when.date() == datetime.now().date() else "tomorrow"
    return (f"This would pass your ${row['limit']} a day. {dollars(max(0, left)).capitalize()} is left until "
            f"{when:%H:%M} {day}, so it asks.")


def allowances(root: Path, held: Callable[[str], bytes | None] = lambda _workspace: None) -> list[dict[str, Any]]:
    """Every allowance in force, for its owner to see and end. Names, addresses and figures."""
    from passbook_managed_store import now_ms
    import passbook_access as access
    if not _store(root).path.exists():
        return []
    now, out = now_ms(), []
    with _store(root).transaction() as tx:
        for row in tx.all("allowance"):
            if not _live(row, held(row["workspace"]), now):
                continue
            used = sum(usd for _, usd in _spent(tx, row["id"], now))
            out.append({**{name: row[name] for name in ("id", *SCOPE, "limit", "call", "contractName")},
                        "asker": access.agent_label(row["agent"]), "networkLabel": NETWORKS[row["network"]]["label"],
                        "used": used, "usedWords": "Nothing" if not used else dollars(used),
                        "part": min(1.0, used / (row["limit"] * MICRO)),
                        "daysLeft": max(1, -(-(row["expiresMs"] - now) // DAY_MS))})
    return sorted(out, key=lambda row: (row["key"], row["asker"], row["contract"], row["call"]))


def end_allowances(root: Path, *, ident: str = "", agent: str = "") -> list[dict[str, Any]]:
    """End one by its id, all of one agent's, or with neither, every one. Returns what ended."""
    if not _store(root).path.exists():
        return []
    with _store(root).transaction() as tx:
        gone = [row for row in tx.all("allowance") if (not ident or row["id"] == ident) and (not agent or row["agent"] == agent)]
        for row in gone:
            tx.delete("allowance", row["id"])
    return gone


def _update(root: Path, ident: str, **changes: Any) -> None:
    with _store(root).transaction() as tx:
        row = tx.get("transaction", ident)
        if row:
            tx.put("transaction", ident, {**row, **changes})


# ── sending, once ──────────────────────────────────────────────────────────

_WALLETS: dict[str, threading.Lock] = {}
_WALLETS_LOCK = threading.Lock()


def _wallet_lock(wallet: str) -> threading.Lock:
    with _WALLETS_LOCK:
        return _WALLETS.setdefault(wallet, threading.Lock())


def _receipt(node: str, tx_hash: str) -> dict[str, Any] | None:
    found = ask_node(node, "eth_getTransactionReceipt", [tx_hash])
    if not isinstance(found, dict) or not found.get("blockNumber"):
        return None
    fee = _number(found["gasUsed"]) * _number(found.get("effectiveGasPrice") or "0x0") + _number(found.get("l1Fee") or "0x0")
    return {"ok": _number(found["status"]) == 1, "block": _number(found["blockNumber"]), "fee": fee}


def _settle(root: Path, row: Mapping[str, Any]) -> dict[str, Any] | None:
    """The end of a sent transaction, once two nodes give the same one, written into its record. None until then: one
    node's word would be enough to call a send failed that landed, or to give a spent allowance back."""
    nodes = list(NETWORKS[row["network"]]["nodes"])
    found = _two_agree([seen for _, seen in _both(lambda n: _receipt(n, row["hash"]), nodes) if isinstance(seen, dict)])
    if found is None:
        return None
    usd = int(row["usd"])
    if row.get("price"):
        # What it really cost. One that failed on the network still paid its fee, and moved no ETH.
        usd = in_dollars(found["fee"] + (int(row["value"]) if found["ok"] else 0), int(row["price"]))
    _update(root, row["id"], state="confirmed" if found["ok"] else "reverted", block=found["block"], usd=usd)
    with _store(root).transaction() as tx:  # the ones it took the place of, or that took its place, never can now
        for other in tx.all("transaction"):
            if other["id"] != row["id"] and other["state"] in ("sent", "refused") and all(other[name] == row[name] for name in ("wallet", "network", "nonce")):
                tx.put("transaction", other["id"], {**other, "state": "dropped"})
    return found


Tell = Callable[..., None]


def _ended(tell: Tell, plan: Mapping[str, Any], found: Mapping[str, Any], link: str) -> None:
    where = NETWORKS[plan["network"]]["label"]
    fee = f"The network fee was {amount(found['fee'], 18)} ETH."
    if found["ok"]:
        tell(state="confirmed", over=True, link=link, title="Done", line=f"{where} has it. {fee}")
    else:
        tell(state="failed", over=True, link=link, title=f"It failed on {where}", line=f"Nothing moved. {fee}")


def _follow(root: Path, row: Mapping[str, Any], seconds: float) -> dict[str, Any] | None:
    deadline = time.monotonic() + seconds
    while True:
        found = _settle(root, row)
        if found is not None or time.monotonic() >= deadline:
            return found
        time.sleep(1.5 if deadline - time.monotonic() < CONFIRM_SECONDS else 5)


def _catch_up(root: Path, wallet: str, network: str) -> list[dict[str, Any]]:
    """This wallet's sends the network had not taken when last looked at: looked at again. Returns those still open."""
    if not _store(root).path.exists():
        return []
    with _store(root).transaction() as tx:
        old = int(time.time() * 1000) - KEPT_DAYS * DAY_MS
        rows = tx.all("transaction")
        for row in rows:
            if row["atMs"] < old and row["state"] != "sent":  # one that could still land is kept until it cannot
                tx.delete("transaction", row["id"])
    for row in rows:
        if row["state"] in ("sent", "refused") and row["wallet"] == wallet and row["network"] == network and _settle(root, row) is None:
            _dropped(root, row)
    with _store(root).transaction() as tx:  # as it is now: the end of one can be the end of another with its number
        return sorted((row for row in tx.all("transaction") if row["state"] == "sent" and row["wallet"] == wallet
                       and row["network"] == network), key=lambda row: row["atMs"])


def _dropped(root: Path, row: Mapping[str, Any]) -> bool:
    """Whether a send the network never confirmed is over: another one has its number, in a block nothing takes back, and
    two nodes say outright that it has no receipt. Only then can it never go through. That no node has heard of it is
    not enough: whoever kept a copy can still hand it in. What it might have cost still counts against its allowance."""
    if time.time() * 1000 - row["atMs"] < 600_000:
        return False
    nodes = list(NETWORKS[row["network"]]["nodes"])
    counts = [n for _, n in _both(lambda n: _number(ask_node(n, "eth_getTransactionCount", [row["wallet"], "safe"])), nodes)
              if isinstance(n, int)]
    if sum(n > row["nonce"] for n in counts) < 2:
        return False
    if [seen for _, seen in _both(lambda n: ask_node(n, "eth_getTransactionReceipt", [row["hash"]]), nodes)].count(None) < 2:
        return False
    _update(root, row["id"], state="dropped")
    return True


def _digest(plan: Mapping[str, Any], wallet: str) -> str:
    return hashlib.sha256(json.dumps([plan["network"], wallet, plan["to"], str(plan["value"]), plan["data"].hex()]).encode()).hexdigest()


# What a node says when it will never pass a transaction on. Any other error may come after it already has.
_REFUSED = ("insufficient funds", "nonce too low", "nonce too high", "underpriced", "intrinsic gas", "exceeds block gas limit",
            "less than block base fee", "invalid sender", "invalid chain", "only replay-protected", "transaction type not supported")


def _broadcast(nodes: list[str], raw: str, tx_hash: str) -> str:
    """"" once a node has it, or cannot be ruled out to have it; otherwise why every node turned it down."""
    refused = []
    for _, answer in _both(lambda n: ask_node(n, "eth_sendRawTransaction", [raw]), nodes):
        if not isinstance(answer, NodeBusy) and not (
                isinstance(answer, NodeRefused) and any(words in str(answer).lower() for words in _REFUSED)):
            return ""  # taken, or a connection that broke while it was being given: treated as sent
        refused.append(str(answer))
    known = [seen for _, seen in _both(lambda n: ask_node(n, "eth_getTransactionByHash", [tx_hash]), nodes) if isinstance(seen, dict)]
    return "" if known else refused[0]


def _next_number(wallet: str, nodes: list[str], label: str, at: str) -> int:
    """The wallet's next transaction number, as two nodes both have it. A higher one, on one node's word, would sign
    something that waits in the open until the wallet gets that far, and then lands."""
    said: list[Any] = []
    for attempt in range(4):
        if attempt:
            time.sleep(1)  # a node can be a block behind the others right after a send
        said = [n for _, n in _both(lambda n: _number(ask_node(n, "eth_getTransactionCount", [wallet, at])), nodes)
                if isinstance(n, int)]
        number = _two_agree(said)
        if number is not None:
            return number
    if len(said) < 2:
        raise Stop("network-unavailable", f"PassBook could not reach two separate {label} nodes. Nothing was signed.")
    raise Stop("nodes-disagree", f"Separate {label} nodes gave different answers about this wallet. Nothing was signed. Try "
                                 "again in a minute.")


def _stuck_number(wallet: str, network: str, stuck: Mapping[str, Any]) -> int:
    """The number of the send this one replaces, and no other: whichever of the two lands, the other never can. An earlier
    number that is still free is not taken, since the stuck one would then go through after this one."""
    net = NETWORKS[network]
    free = _next_number(wallet, list(net["nodes"]), net["label"], "latest")
    if free < stuck["nonce"] and _next_number(wallet, list(net["nodes"]), net["label"], "pending") < stuck["nonce"]:
        raise Stop("still-sending", f"Number {free} of this wallet was given out and never used, so the network takes nothing after it, and an "
                                    "earlier transaction waits behind it. Nothing was signed. The wallet's owner sends or cancels number "
                                    f"{free} in the app it came from.")
    if free > stuck["nonce"]:
        raise Stop("still-sending", "An earlier transaction from this wallet has just gone through, or lost its place. Nothing was signed. "
                                    "Ask again in a few minutes.")
    return int(stuck["nonce"])


def _link(plan: Mapping[str, Any], tx_hash: str) -> str:
    return NETWORKS[plan["network"]]["explorer"] + tx_hash


def _send(plan: Mapping[str, Any], wallet: str, seen: Mapping[str, Any], *, key_value: Callable[[], str], row: dict[str, Any],
          reserve: Callable[[Any], str], root: Path, doing: Callable[[str], None], tell: Tell, stuck: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Sign and send. `reserve` runs in the same step as the record is written, and may still say no."""
    net = NETWORKS[plan["network"]]
    number = _stuck_number(wallet, plan["network"], stuck) if stuck else _next_number(wallet, list(net["nodes"]), net["label"], "pending")
    fields = eth.unsigned(chain=net["chain"], nonce=number, tip=seen["tip"], max_fee=seen["max_fee"], gas=seen["limit"],
                          to=plan["to"], value=plan["value"], data=plan["data"])
    try:
        raw, tx_hash = eth.sign(key_value(), fields, wallet=wallet)
    except eth.EthError as error:
        raise Stop("not-signed", str(error)) from None
    row = {**row, "hash": tx_hash, "nonce": number, "tip": seen["tip"], "maxFee": seen["max_fee"], "state": "sent", "atMs": int(time.time() * 1000)}
    # Written before it leaves: a service stopped at the wrong moment still knows this one may have gone.
    with _store(root).transaction() as tx:
        why = reserve(tx)
        if why:
            raise Stop("over-limit", why)
        tx.put("transaction", row["id"], row)
    doing("sent")
    refused = _broadcast(list(net["nodes"]), raw, tx_hash)
    if refused:
        # Kept, holding nothing up: a node that says no and hands it in all the same is found out by its receipt.
        _update(root, row["id"], state="refused", usd=0)
        raise Stop("not-sent", f"{net['label']} did not take the transaction: {refused}. It was not sent.")
    tell(state="sent", link=_link(plan, tx_hash), title="Sent", line=f"Waiting for {net['label']} to confirm it.")
    said = {"hash": tx_hash, "link": _link(plan, tx_hash), "network": plan["network"], "from": wallet, "to": plan["to"],
            "did": say(plan, wallet, seen)[0]["text"]}
    found = _follow(root, row, CONFIRM_SECONDS)
    if found is None:
        def later() -> None:
            try:
                seen_later = _follow(root, row, FOLLOW_SECONDS)
            except Exception:  # noqa: BLE001 - its card has to end, whatever happened to the following
                seen_later = None
            if seen_later:
                _ended(tell, plan, seen_later, said["link"])
            else:
                tell(state="sent", over=True, link=said["link"], title="Not confirmed yet",
                     line=f"{net['label']} has not answered. Look at the link.")
        threading.Thread(target=later, daemon=True, name="passbook-transaction").start()
        return {"ok": True, "state": "sent", "result": {
            **said, "note": f"Sent, but {net['label']} has not confirmed it yet. Do not send it again: look at the link."}}
    _ended(tell, plan, found, said["link"])
    _update(root, row["id"], told=True)
    said.update(block=found["block"], feeEth=amount(found["fee"], 18))
    if not found["ok"]:
        return {"ok": False, "state": "reverted", "code": "reverted", "result": said,
                "error": f"It was sent and failed on {net['label']}: only the network fee was spent. Something changed after it was "
                         "checked."}
    return {"ok": True, "state": "confirmed", "result": said}


def transact(agent: str, request: Mapping[str, Any], *, workspace: str = "", root: Path, broker: Any,
             doing: Callable[[str], None] = lambda _what: None, wait_seconds: float = 540) -> dict[str, Any]:
    """One proposed transaction, from what the agent asked to what the network did. Never raises Stop."""
    try:
        return _transact(agent, request, workspace=workspace, root=root, broker=broker, doing=doing, wait_seconds=wait_seconds)
    except Stop as stop:
        return {"ok": False, "code": stop.code, "error": str(stop), **({"state": stop.state} if stop.state else {})}


def _transact(agent: str, request: Mapping[str, Any], *, workspace: str, root: Path, broker: Any,
              doing: Callable[[str], None], wait_seconds: float) -> dict[str, Any]:
    import passbook_access as access
    import passbook_managed_use
    from passbook_managed_store import authority_seal, identifier, now_ms

    deadline = time.monotonic() + wait_seconds
    plan, key = propose(request), str(request.get("key") or "")
    workspace = broker._operation_workspace([key], workspace, root)
    if not workspace:
        raise Stop("missing-key", f"No workspace on this computer holds {key}.")
    if access.decide_key(agent, key, broker.read_policy(root), root=root, workspace=workspace, project="")["outcome"] == "refuse":
        raise Stop("refused", f"{key} is restricted by its owner's key permissions.")
    if broker._held_dek(workspace)[0] is None:
        from passbook_signin_ask import ask as ask_signin
        doing("signin")
        opened = ask_signin(workspace=workspace, by=access.agent_label(agent), reason=plan["reason"][:200],
                            wait=max(1.0, deadline - time.monotonic()))
        if not opened.get("ok") or broker._held_dek(workspace)[0] is None:
            raise Stop("locked", str(opened.get("error") or "PassBook is locked. Its owner signs in, then ask again."), state="locked")

    def key_value() -> str:
        return passbook_managed_use._values(root, workspace, [key], broker).get(key, "")

    try:
        wallet = eth.address_of(key_value())
    except eth.EthError:
        raise Stop("not-a-wallet", f"{key} does not hold a wallet's private key, so nothing can be signed with it.") from None

    same, began = _digest(plan, wallet), now_ms()

    def clear(turn: bool) -> dict[str, Any] | None:
        """Nothing of this wallet's is still on its way, and this one has not gone out while it waited its turn. Returns
        one that has been stuck for an hour, for this to replace. `turn`: this wallet's turn is held, so nothing else can
        be about to end; before that, one sent just now is waited for."""
        waiting, now = _catch_up(root, wallet, plan["network"]), now_ms()
        if any(sent["digest"] == same and now - sent["atMs"] < STUCK_MS for sent in waiting):
            raise Stop("still-sending", "This same transaction was already sent and is not confirmed yet. Do not send it again.")
        if any(now - sent["atMs"] < STUCK_MS and (turn or now - sent["atMs"] > 2 * CONFIRM_SECONDS * 1000) for sent in waiting):
            raise Stop("still-sending", "An earlier transaction from this wallet is not confirmed yet, and it could change what this "
                                        "one does. Nothing was signed. Ask again once that one is confirmed.")
        with _store(root).transaction() as tx:
            late = [sent for sent in tx.all("transaction") if sent["digest"] == same and sent["state"] == "confirmed" and not sent.get("told")]
            for sent in late:
                tx.put("transaction", sent["id"], {**sent, "told": True})
        if late:
            raise Stop("went-through", "Nothing new was signed: this same transaction, sent before and not confirmed then, has gone through since: "
                                       f"{_link(plan, late[-1]['hash'])}. Ask again only if a second one is wanted.")
        with _store(root).transaction() as tx:
            if any(sent.get("digest") == same and sent["atMs"] >= began and sent["state"] not in ("dropped", "refused")
                   for sent in tx.all("transaction")):
                raise Stop("just-sent", "This same transaction was sent a moment ago, after another request for it. It was not sent "
                                        "again.")
        if not waiting or any(now - sent["atMs"] < STUCK_MS for sent in waiting):
            return None
        if len({sent["nonce"] for sent in waiting}) > 1:
            raise Stop("still-sending", "Two earlier transactions from this wallet are not confirmed yet. Nothing was signed. Ask again once "
                                        "they are.")
        old = {"ids": sorted(sent["id"] for sent in waiting), "nonce": waiting[0]["nonce"], "did": waiting[-1].get("did") or "",
               **{name: max(int(sent.get(name) or 0) for sent in waiting) for name in ("tip", "maxFee")}}
        _stuck_number(wallet, plan["network"], old)
        return old

    def once_more(may: Callable[[Mapping[str, Any]], str] = lambda _now: "") -> dict[str, Any]:
        """The last look, with this wallet's turn held: what is signed is what was allowed, at the ceiling allowed."""
        if clear(True) != stuck:
            # What its card said it takes the place of went through after all, or got stuck only since.
            raise Stop("changed", "Not signed. An earlier transaction from this wallet moved on in the meantime, and this one may do the "
                                  "same again. Look at that one first, then propose this again if it is still wanted.")
        now = look(plan, wallet, seen)
        changed = same_outcome(plan, wallet, seen, now) or refusal(plan, wallet, now) or may(now)
        if changed:
            broker._record("denied", [key], app=agent, granted=False, workspace=workspace, root=root,
                           reason=f"allowed, then not signed: {changed}"[:200])
            raise Stop("changed", f"Allowed, but not signed. {changed} Nothing was sent. Propose it again if it is still wanted.")
        now.update({name: seen[name] for name in ("limit", "tip", "max_fee", "fee")})
        row["did"] = say(plan, wallet, now)[0]["text"]
        return now

    stuck = clear(False)
    seen = look(plan, wallet, stuck=stuck)
    why = refusal(plan, wallet, seen)
    if why:
        raise Stop("refused", why)

    scope = {"agent": agent, "key": key, "workspace": workspace, "network": plan["network"], "wallet": wallet,
             "contract": plan["to"], "selector": plan["selector"]}
    cost = in_dollars(plan["value"] + seen["fee"], seen["price"])
    row = {"id": identifier(), **scope, "digest": same, "value": plan["value"], "price": seen["price"], "usd": cost,
           "atMs": now_ms(), "allowance": "", "did": say(plan, wallet, seen)[0]["text"]}
    asks, over, held = always_asks(plan, wallet, seen), "", None
    if stuck:  # its owner may have allowed that one by hand, so no allowance takes it back without them
        asks = over = "It takes the place of an earlier one that is stuck" + (f": {stuck['did']}." if stuck["did"] else ".")

    def left_in(ident: str) -> Callable[[Any], str]:
        def check(tx: Any) -> str:
            now_held = find_allowance(tx, scope, broker._held_dek(workspace)[0])
            return room(tx, now_held, cost) if now_held and now_held["id"] == ident else "This allowance has ended."
        return check

    with _store(root).transaction() as tx:
        if not asks:
            held = find_allowance(tx, scope, broker._held_dek(workspace)[0])
            over = (_new_to(held, seen) or room(tx, held, cost)) if held else ""
        sent_before = any(old.get("contract") == plan["to"] and old["state"] != "refused" for old in tx.all("transaction"))
    if held and not over:
        with _wallet_lock(wallet):
            now = once_more(lambda now: always_asks(plan, wallet, now))
            answer = _send(plan, wallet, now, key_value=key_value, row={**row, "allowance": held["id"]},
                           reserve=left_in(held["id"]), root=root, doing=doing, tell=lambda **_said: None, stuck=stuck)
        broker._record("use", [key], app=agent, granted=True, workspace=workspace, root=root,
                       reason=f"signed under your ${held['limit']} a day: {row['did']}"[:200])
        return answer

    choices = [{"for": "", "label": "Just once"}]
    if not asks and not held:
        choices += [{"for": f"usd{limit}", "label": f"${limit} a day"} for limit in LIMITS if cost <= limit * MICRO]
    doing("asked")
    decision, span, tell = broker.ask_transaction(agent=agent, key=key, workspace=workspace, root=root, reason=plan["reason"],
                                                 shown=card(plan, wallet, seen, over=over, sent_before=sent_before), choices=choices)
    if decision != "approve":
        if decision == "timeout":
            raise Stop("no-answer", "Its owner did not answer in time. Nothing was signed. Ask again when they are there.")
        raise Stop("declined", "Its owner did not allow this transaction. Nothing was signed. Do not work around it.", state="declined")

    try:
        with _wallet_lock(wallet):
            now = once_more()
            given = None
            if span:
                dek = broker._held_dek(workspace)[0]
                if dek is None:
                    raise Stop("locked", "PassBook was locked before this could be signed. Nothing was sent.", state="locked")
                given = {"id": identifier(), **scope, "limit": int(span[3:]), "createdMs": now_ms(),
                         "expiresMs": now_ms() + ALLOWANCE_DAYS * DAY_MS, "call": plan["signature"] or plan["selector"],
                         "contractName": seen["name"], "events": _event_kinds(seen)}
                given["approval"] = authority_seal("allowance", given, dek)
                row["allowance"] = given["id"]

            def reserve(tx: Any) -> str:
                if given:
                    for old in tx.all("allowance"):
                        if all(old.get(name) == scope[name] for name in SCOPE):
                            tx.delete("allowance", old["id"])
                    tx.put("allowance", given["id"], given)
                return ""

            answer = _send(plan, wallet, now, key_value=key_value, row=row, reserve=reserve, root=root,
                           doing=doing, tell=tell, stuck=stuck)
    except Stop as stop:
        tell(state="stopped", over=True, title="Not sent", line=str(stop))
        raise
    except Exception:
        tell(state="stopped", over=True, title="It did not finish", line="Something went wrong in PassBook. The record says how far it got.")
        raise
    broker._record("use", [key], app=agent, granted=True, workspace=workspace, root=root,
                   reason=(f"signed after its owner allowed it: {row['did']}"
                           + (f"; up to ${given['limit']} a day for this call from now on" if given else ""))[:200])
    return answer
