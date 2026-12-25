# SPDX-License-Identifier: Apache-2.0
"""The arithmetic of a transaction (passbook_eth.py). The expected values are Foundry's (`cast` 1.7.1), made from
the throwaway key below, so this checks PassBook against another implementation and not against itself."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
pytest.importorskip("cryptography")
import passbook_eth as eth  # noqa: E402

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "eth-vectors.json").read_text())


def test_keccak_is_ethereums_and_not_sha3():
    assert eth.keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert eth.selector("transfer(address,uint256)") == "0xa9059cbb"
    for size in (1, 135, 136, 137, 272):  # around the edges of a block
        assert "0x" + eth.keccak(b"a" * size).hex() == VECTORS["keccak"][str(size)]


def test_a_key_has_the_wallet_other_software_gives_it():
    assert eth.address_of(VECTORS["key"]) == VECTORS["wallet"] == eth.address_of(VECTORS["key"][2:])


@pytest.mark.parametrize("bad", ["", "sk-live-123", "0x" + "0" * 64, "f" * 64, "0x12"])
def test_anything_that_is_not_a_private_key_signs_nothing_and_is_not_repeated(bad):
    with pytest.raises(eth.EthError) as refused:
        eth.address_of(bad)
    assert not bad or bad not in str(refused.value)


def opened(raw):
    """The twelve parts of a signed transaction, read back out of its bytes."""
    data = bytes.fromhex(raw[4:])  # past 0x and the type

    def read(at):
        first = data[at]
        if first < 0x80:
            return data[at:at + 1], at + 1
        base = 0x80 if first < 0xC0 else 0xC0
        size, at = first - base, at + 1
        if size > 55:
            wide = size - 55
            size, at = int.from_bytes(data[at:at + wide], "big"), at + wide
        if base == 0x80:
            return data[at:at + size], at + size
        end, items = at + size, []
        while at < end:
            item, at = read(at)
            items.append(item)
        return items, end
    parts, end = read(0)
    assert end == len(data) and len(parts) == 12 and raw.startswith("0x02")
    return parts


def test_what_is_signed_is_what_foundry_signs_and_by_the_same_wallet():
    # Two honest signers pick different random numbers, so the signatures differ and their signer does not.
    for case in VECTORS["signed"]:
        fields = eth.unsigned(chain=case["chain"], nonce=case["nonce"], tip=case["tip"], max_fee=case["max_fee"],
                              gas=case["gas"], to=case["to"], value=int(case["value"]), data=bytes.fromhex(case["data"][2:]))
        raw, tx_hash = eth.sign(VECTORS["key"], fields, wallet=VECTORS["wallet"])
        assert tx_hash == "0x" + eth.keccak(bytes.fromhex(raw[2:])).hex()
        mine, theirs = opened(raw), opened(case["raw"])
        assert mine[:9] == theirs[:9]
        digest = eth.keccak(b"\x02" + eth.rlp(fields))
        for parts in (mine, theirs):
            parity, r, s = (int.from_bytes(part, "big") for part in parts[9:])
            assert eth.recover(digest, r, s, parity) == VECTORS["wallet"] and s <= eth.N // 2


def test_a_key_that_is_not_the_wallets_signs_nothing():
    fields = eth.unsigned(chain=8453, nonce=0, tip=1, max_fee=2, gas=21000, to="0x" + "11" * 20, value=1, data=b"")
    with pytest.raises(eth.EthError, match="no longer belongs"):
        eth.sign("0x" + "22" * 32, fields, wallet=VECTORS["wallet"])


def test_calls_are_encoded_as_foundry_encodes_them():
    for case in VECTORS["calls"]:
        data, signature = eth.encode_call(case["function"], case["args"])
        assert "0x" + data.hex() == case["data"], case["function"]
        assert signature == case["signature"]


@pytest.mark.parametrize("function,args,why", [
    ("mint(address", ["0x" + "11" * 20], "argument types"),
    ("mint(address,uint256)", ["0x" + "11" * 20], "takes 2 arguments"),
    ("mint(uint8)", [256], "does not fit"), ("mint(uint8)", [-1], "does not fit"),
    ("mint(uint256)", [1.5], "whole number"), ("mint(uint256)", [True], "whole number"),
    ("mint(bool)", ["yes"], "true or false"), ("mint(bytes4)", ["0x0102"], "exactly 4"),
    ("mint(address)", ["alice.eth"], "not looked up"), ("f((uint256,address))", [[1, 2]], "tuple"),
    ("mint(uint256[2])", [[1]], "a list of 2"), ("mint(thing)", ["x"], "cannot encode"),
    ("mint(bytes01)", ["0x01"], "cannot encode"), ("mint(string)", ["\ud800"], "cannot be written"),
    ("mint(uint256" + "[]" * 5000 + ")", [[]], "cannot be written"), ("mint(uint256)", ["9" * 6000], "cannot|not fit|whole")])
def test_a_call_that_does_not_add_up_is_refused_with_the_reason(function, args, why):
    with pytest.raises(eth.EthError, match=why):
        eth.encode_call(function, args)


def test_an_address_with_a_wrong_character_is_caught():
    right = VECTORS["wallet"]
    assert eth.address(right) == eth.address(right.lower()) == right
    index = next(i for i, c in enumerate(right[2:], 2) if c.isalpha())
    with pytest.raises(eth.EthError, match="own check"):
        eth.address(right[:index] + right[index].swapcase() + right[index + 1:])
