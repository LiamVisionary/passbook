# SPDX-License-Identifier: Apache-2.0
"""The arithmetic of an Ethereum transaction: hashing, addresses, call data and one signature.

Nothing here talks to a network, reads the store or decides anything. `passbook_tx` does that. This is
written out rather than taken from a package, because a wallet library is a large dependency to hand a
private key to, and `cryptography`, which PassBook already ships, does the one part that must not be
written by hand: signing on secp256k1.

Only one kind of transaction can be made here: EIP-1559 (type 2) to an address that is given. There is no
function that signs a message, a permit, a delegation (EIP-7702) or a contract deployment, so no caller can
ask for one.
"""
from __future__ import annotations

import re
from typing import Any, Sequence

MASK = 2 ** 64 - 1
P = 2 ** 256 - 2 ** 32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
HEX = re.compile(r"^0x(?:[0-9a-fA-F]{2})*$")
PRIVATE_KEY = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")


class EthError(ValueError):
    """Something about a transaction is not usable. The message is safe to show, and never holds a key."""


# ── keccak-256 (the hash Ethereum uses; not the SHA-3 in hashlib) ──────────


def _round_constants() -> list[int]:
    out, lfsr = [], 1
    for _ in range(24):
        constant = 0
        for bit in range(7):
            if lfsr & 1:
                constant ^= 1 << ((1 << bit) - 1)
            lfsr = (lfsr << 1) ^ (0x171 if lfsr >> 7 else 0)
        out.append(constant)
    return out


_ROUNDS = _round_constants()


def _turn(value: int, by: int) -> int:
    by %= 64
    return ((value << by) | (value >> (64 - by))) & MASK if by else value


def _permute(a: list[list[int]]) -> None:
    for constant in _ROUNDS:
        column = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        for x in range(5):
            mix = column[x - 1] ^ _turn(column[(x + 1) % 5], 1)
            for y in range(5):
                a[x][y] ^= mix
        x, y, moving = 1, 0, a[1][0]
        for step in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            moving, a[x][y] = a[x][y], _turn(moving, (step + 1) * (step + 2) // 2)
        for y in range(5):
            row = [a[x][y] for x in range(5)]
            for x in range(5):
                a[x][y] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5] & MASK)
        a[0][0] ^= constant


def keccak(data: bytes) -> bytes:
    a = [[0] * 5 for _ in range(5)]
    padded = bytearray(data) + b"\x01"
    padded += b"\0" * (-len(padded) % 136)
    padded[-1] |= 0x80
    for start in range(0, len(padded), 136):
        for lane in range(17):
            a[lane % 5][lane // 5] ^= int.from_bytes(padded[start + 8 * lane:start + 8 * lane + 8], "little")
        _permute(a)
    return b"".join(a[lane % 5][lane // 5].to_bytes(8, "little") for lane in range(4))


# ── RLP, the encoding a transaction is hashed and sent in ──────────────────


def _length(size: int, base: int) -> bytes:
    if size < 56:
        return bytes([base + size])
    said = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(said)]) + said


def rlp(value: Any) -> bytes:
    if isinstance(value, (list, tuple)):
        body = b"".join(rlp(item) for item in value)
        return _length(len(body), 0xC0) + body
    if isinstance(value, int):
        if value < 0:
            raise EthError("A transaction cannot hold a negative number.")
        value = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(value) == 1 and value[0] < 0x80:
        return bytes(value)
    return _length(len(value), 0x80) + bytes(value)


# ── addresses ──────────────────────────────────────────────────────────────


def checksum(address: str) -> str:
    """The address in the mixed case that carries its own check (EIP-55)."""
    plain = address.lower().replace("0x", "", 1)
    digest = keccak(plain.encode()).hex()
    return "0x" + "".join(c.upper() if c.isalpha() and int(digest[i], 16) >= 8 else c for i, c in enumerate(plain))


def address(value: Any) -> str:
    """A checked address in its checksummed form. One written in mixed case must match its own check, so a
    mistyped or altered address is refused instead of being sent to."""
    text = str(value or "").strip()
    if not ADDRESS.match(text):
        raise EthError("An address is 0x followed by 40 letters and digits. Names like alice.eth are not looked up.")
    plain = text[2:]
    right = checksum(text)
    if plain not in (plain.lower(), plain.upper()) and text != right:
        raise EthError(f"The address {text} does not pass its own check, so a character in it is wrong.")
    return right


# ── the key ────────────────────────────────────────────────────────────────


def _private(value: str):
    from cryptography.hazmat.primitives.asymmetric import ec
    text = str(value or "").strip()
    number = int(text, 16) if PRIVATE_KEY.match(text) else 0
    if not 0 < number < N:
        raise EthError("That key does not hold a wallet's private key, so nothing can be signed with it.")
    return ec.derive_private_key(number, ec.SECP256K1())


def _address_of(point: tuple[int, int]) -> str:
    return checksum("0x" + keccak(point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big"))[-20:].hex())


def address_of(private_key: str) -> str:
    """The wallet a private key belongs to."""
    public = _private(private_key).public_key().public_numbers()
    return _address_of((public.x, public.y))


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P)
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def _multiply(k: int, point):
    out = None
    while k:
        if k & 1:
            out = _add(out, point)
        point = _add(point, point)
        k >>= 1
    return out


def recover(digest: bytes, r: int, s: int, parity: int) -> str:
    """The address whose key made this signature: public numbers only, so written out is safe here."""
    y = pow(r ** 3 + 7, (P + 1) // 4, P)
    if y % 2 != parity:
        y = P - y
    inverse = pow(r, N - 2, N)
    point = _add(_multiply(s * inverse % N, (r, y)), _multiply(-int.from_bytes(digest, "big") * inverse % N, G))
    return _address_of(point) if point else ""


# ── one transaction ────────────────────────────────────────────────────────


def unsigned(*, chain: int, nonce: int, tip: int, max_fee: int, gas: int, to: str, value: int, data: bytes) -> list[Any]:
    if not ADDRESS.match(to):
        raise EthError("A transaction needs an address to go to.")
    return [chain, nonce, tip, max_fee, gas, bytes.fromhex(to[2:]), value, data, []]


def sign(private_key: str, fields: list[Any], *, wallet: str) -> tuple[str, str]:
    """(the signed transaction, its hash). `wallet` is who it was shown to be from: checked against the
    signature itself, so a key that changed since the card was drawn signs nothing."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    digest = keccak(b"\x02" + rlp(fields))
    # Prehashed takes the 32 bytes as they are; SHA256 here only says how long they are.
    r, s = utils.decode_dss_signature(_private(private_key).sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
    s = min(s, N - s)  # the half every node accepts (EIP-2)
    for parity in (0, 1):
        if recover(digest, r, s, parity) == wallet:
            raw = b"\x02" + rlp([*fields, parity, r, s])
            return "0x" + raw.hex(), "0x" + keccak(raw).hex()
    raise EthError("This key no longer belongs to the wallet that was shown, so nothing was signed.")


# ── call data ──────────────────────────────────────────────────────────────
#
# An agent may give the function and its arguments instead of raw bytes. Encoded here, the arguments on the card are
# known to be the ones that are signed. The function's name is still the agent's word: only four bytes of it go out, and
# another name with the same four can be searched for. So nothing is judged by the name (passbook_tx.card).

_FUNCTION = re.compile(r"^([A-Za-z_$][A-Za-z0-9_$]{0,79})\(([A-Za-z0-9_\[\],]*)\)$")
_ARRAY = re.compile(r"^(.*)\[(\d*)\]$")
_TYPE = re.compile(r"^(?:(u?int)(\d{1,3})?|bytes([1-9]\d?)?|address|bool|string)$")
MAX_DATA = 24_000


def selector(signature: str) -> str:
    return "0x" + keccak(signature.encode()).hex()[:8]


def _whole(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise EthError(f"{what} takes a whole number. Give a large one as text.")
    try:
        return int(value, 16 if isinstance(value, str) and value.strip().lower().startswith("0x") else 10) \
            if isinstance(value, str) else value
    except ValueError:
        raise EthError(f"{what} takes a whole number, not {str(value)[:40]!r}.") from None


def _canonical(kind: str) -> str:
    array = _ARRAY.match(kind)
    if array:
        return f"{_canonical(array.group(1))}[{array.group(2)}]"
    found = _TYPE.match(kind)
    if not found:
        raise EthError(f"PassBook cannot encode an argument of type {kind[:40]!r}. Send the call as data instead.")
    if found.group(1):
        bits = int(found.group(2) or 256)
        if not 8 <= bits <= 256 or bits % 8:
            raise EthError(f"{kind} is not a number type.")
        return f"{found.group(1)}{bits}"
    if found.group(3) and not 1 <= int(found.group(3)) <= 32:
        raise EthError(f"{kind} is not a bytes type.")
    return kind


def _dynamic(kind: str) -> bool:
    array = _ARRAY.match(kind)
    if array:
        return not array.group(2) or _dynamic(array.group(1))
    return kind in ("bytes", "string")


def _word(number: int) -> bytes:
    return (number % 2 ** 256).to_bytes(32, "big")


def _hex_bytes(value: Any, what: str) -> bytes:
    if not isinstance(value, str) or not HEX.match(value):
        raise EthError(f"{what} takes bytes written as 0x and pairs of hex digits.")
    return bytes.fromhex(value[2:])


def _encode_one(kind: str, value: Any) -> bytes:
    array = _ARRAY.match(kind)
    if array:
        if not isinstance(value, list) or (array.group(2) and len(value) != int(array.group(2))):
            raise EthError(f"{kind} takes a list" + (f" of {array.group(2)}." if array.group(2) else "."))
        body = _encode_all([array.group(1)] * len(value), value)
        return body if array.group(2) else _word(len(value)) + body
    if kind == "address":
        return _word(int(address(value), 16))
    if kind == "bool":
        if not isinstance(value, bool):
            raise EthError("bool takes true or false.")
        return _word(int(value))
    if kind in ("bytes", "string"):
        if kind == "string" and not isinstance(value, str):
            raise EthError("string takes text.")
        raw = value.encode() if kind == "string" else _hex_bytes(value, kind)
        return _word(len(raw)) + raw + b"\0" * (-len(raw) % 32)
    if kind.startswith("bytes"):
        raw = _hex_bytes(value, kind)
        if len(raw) != int(kind[5:]):
            raise EthError(f"{kind} takes exactly {kind[5:]} bytes.")
        return raw + b"\0" * (32 - len(raw))
    signed = kind.startswith("int")
    bits = int(kind[3 if signed else 4:])
    number = _whole(value, kind)
    low, high = (-2 ** (bits - 1), 2 ** (bits - 1)) if signed else (0, 2 ** bits)
    if not low <= number < high:
        raise EthError(f"{number} does not fit in {kind}.")
    return _word(number)


def _encode_all(kinds: Sequence[str], values: Sequence[Any]) -> bytes:
    parts = [(_dynamic(kind), _encode_one(kind, value)) for kind, value in zip(kinds, values)]
    offset = sum(32 if dynamic else len(body) for dynamic, body in parts)
    head, tail = b"", b""
    for dynamic, body in parts:
        if dynamic:
            head += _word(offset + len(tail))
            tail += body
        else:
            head += body
    return head + tail


def encode_call(function: Any, args: Any) -> tuple[bytes, str]:
    """(call data, the function's full signature) for `mint(address,uint256)` and its arguments."""
    try:
        return _encode_call(function, args)
    except EthError:
        raise
    except (ValueError, OverflowError, RecursionError):
        raise EthError("That function or one of its arguments cannot be written as a call.") from None


def _encode_call(function: Any, args: Any) -> tuple[bytes, str]:
    text = re.sub(r"\s+", "", str(function or ""))
    found = _FUNCTION.match(text)
    if not found:
        raise EthError("Write the function with its argument types and no names, like mint(address,uint256). "
                       "For anything with a tuple, send the call as data instead.")
    kinds = [_canonical(kind) for kind in found.group(2).split(",")] if found.group(2) else []
    values = [] if args is None else args
    if not isinstance(values, list) or len(values) != len(kinds):
        raise EthError(f"{found.group(1)} takes {len(kinds)} argument{'' if len(kinds) == 1 else 's'}, as a list.")
    signature = f"{found.group(1)}({','.join(kinds)})"
    data = bytes.fromhex(selector(signature)[2:]) + _encode_all(kinds, values)
    if len(data) > MAX_DATA:
        raise EthError("That call is too large.")
    return data, signature
