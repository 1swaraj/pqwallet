"""Just enough of a Bitcoin transaction to check funding outputs and txids.

The wallet uses this to confirm that a funding transaction really pays the
lock it is about to spend. Signing stays in PQSB.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .errors import WalletError


@dataclass
class Tx:
    version: int
    inputs: list[tuple[str, int]]
    outputs: list[tuple[int, bytes]]
    locktime: int
    segwit: bool = False
    raw: bytes = field(default=b"", repr=False)

    def txid(self) -> str:
        stripped = _without_witness(self)
        return hashlib.sha256(hashlib.sha256(stripped).digest()).digest()[::-1].hex()


def parse_tx(raw: bytes) -> Tx:
    if len(raw) < 10:
        raise WalletError("funding transaction is too short")
    i = 0
    version = int.from_bytes(raw[i : i + 4], "little")
    i += 4
    segwit = False
    if i + 2 <= len(raw) and raw[i] == 0 and raw[i + 1] != 0:
        segwit = True
        i += 2
    n_in, i = _varint(raw, i)
    inputs: list[tuple[str, int]] = []
    for _ in range(n_in):
        if i + 36 > len(raw):
            raise WalletError("funding transaction is truncated")
        prev = raw[i : i + 32][::-1].hex()
        i += 32
        vout = int.from_bytes(raw[i : i + 4], "little")
        i += 4
        script_len, i = _varint(raw, i)
        i += script_len
        if i + 4 > len(raw):
            raise WalletError("funding transaction is truncated")
        i += 4
        inputs.append((prev, vout))
    n_out, i = _varint(raw, i)
    outputs: list[tuple[int, bytes]] = []
    for _ in range(n_out):
        if i + 8 > len(raw):
            raise WalletError("funding transaction is truncated")
        value = int.from_bytes(raw[i : i + 8], "little")
        i += 8
        script_len, i = _varint(raw, i)
        script = raw[i : i + script_len]
        i += script_len
        outputs.append((value, script))
    if segwit:
        for _ in range(n_in):
            n_items, i = _varint(raw, i)
            for _item in range(n_items):
                item_len, i = _varint(raw, i)
                i += item_len
    if i + 4 > len(raw):
        raise WalletError("funding transaction is truncated")
    locktime = int.from_bytes(raw[i : i + 4], "little")
    i += 4
    if i != len(raw):
        raise WalletError("funding transaction has trailing bytes")
    return Tx(version, inputs, outputs, locktime, segwit, raw)


def _varint(raw: bytes, i: int) -> tuple[int, int]:
    if i >= len(raw):
        raise WalletError("funding transaction is truncated")
    n = raw[i]
    if n < 0xFD:
        return n, i + 1
    if n == 0xFD:
        if i + 3 > len(raw):
            raise WalletError("funding transaction is truncated")
        return int.from_bytes(raw[i + 1 : i + 3], "little"), i + 3
    if n == 0xFE:
        if i + 5 > len(raw):
            raise WalletError("funding transaction is truncated")
        return int.from_bytes(raw[i + 1 : i + 5], "little"), i + 5
    if i + 9 > len(raw):
        raise WalletError("funding transaction is truncated")
    return int.from_bytes(raw[i + 1 : i + 9], "little"), i + 9


def _put_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _without_witness(tx: Tx) -> bytes:
    """Legacy serialization, which is what a txid commits to."""
    if not tx.segwit:
        return tx.raw
    return _strip_witness(tx.raw)


def _strip_witness(raw: bytes) -> bytes:
    i = 4
    if not (i + 1 < len(raw) and raw[i] == 0 and raw[i + 1] != 0):
        return raw
    version = raw[:i]
    i += 2
    body_start = i
    n_in, i = _varint(raw, i)
    for _ in range(n_in):
        i += 36
        script_len, i = _varint(raw, i)
        i += script_len + 4
    n_out, i = _varint(raw, i)
    for _ in range(n_out):
        i += 8
        script_len, i = _varint(raw, i)
        i += script_len
    body_end = i
    for _ in range(n_in):
        n_items, i = _varint(raw, i)
        for _item in range(n_items):
            item_len, i = _varint(raw, i)
            i += item_len
    locktime = raw[i : i + 4]
    return version + raw[body_start:body_end] + locktime


def txid_hex(raw_hex: str) -> str | None:
    try:
        return parse_tx(bytes.fromhex(raw_hex.strip())).txid()
    except (WalletError, ValueError):
        return None
