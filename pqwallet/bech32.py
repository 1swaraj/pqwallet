"""SegWit address encoding (BIP173 bech32 and BIP350 bech32m) and base58check.

Witness version 0 uses bech32. Witness version 1 (taproot) uses bech32m.
"""

from __future__ import annotations

import hashlib

from .errors import WalletError

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_CHARSET_REV = {c: i for i, c in enumerate(CHARSET)}
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3

# PQSB's network names. Signet and testnet share the tb human-readable part.
HRP = {"main": "bc", "test": "tb", "signet": "tb", "regtest": "bcrt"}

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _polymod(values: list[int]) -> int:
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i, gen in enumerate(generator):
            if (top >> i) & 1:
                chk ^= gen
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _checksum(hrp: str, data: list[int], constant: int) -> list[int]:
    poly = _polymod(_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ constant
    return [(poly >> 5 * (5 - i)) & 31 for i in range(6)]


def _encode(hrp: str, data: list[int], constant: int) -> str:
    combined = data + _checksum(hrp, data, constant)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)


def convertbits(data: bytes | list[int], from_bits: int, to_bits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    out: list[int] = []
    maxv = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            raise ValueError("invalid bit group")
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        raise ValueError("invalid padding")
    return out


def witness_address(network: str, version: int, program: bytes) -> str:
    if version != 0:
        raise ValueError("this wallet only builds version-0 addresses")
    if len(program) not in (20, 32):
        raise ValueError("witness program must be 20 or 32 bytes")
    data = [version] + convertbits(program, 8, 5)
    return _encode(HRP[network], data, BECH32_CONST)


def p2wsh_address(network: str, script: bytes) -> str:
    return witness_address(network, 0, hashlib.sha256(script).digest())


def p2wsh_scriptpubkey(script: bytes) -> bytes:
    return b"\x00\x20" + hashlib.sha256(script).digest()


def _decode_bech(address: str) -> tuple[str, list[int], int]:
    if address.lower() != address and address.upper() != address:
        raise ValueError("mixed case")
    address = address.lower()
    pos = address.rfind("1")
    if pos < 1 or pos + 7 > len(address):
        raise ValueError("separator")
    hrp, data_part = address[:pos], address[pos + 1 :]
    data = [_CHARSET_REV[c] for c in data_part]
    for constant, name in ((BECH32_CONST, "bech32"), (BECH32M_CONST, "bech32m")):
        if _polymod(_hrp_expand(hrp) + data) == constant:
            return hrp, data[:-6], constant
    raise ValueError("bad checksum")


def decode_witness(address: str) -> tuple[str, int, bytes]:
    hrp, data, constant = _decode_bech(address)
    if not data:
        raise ValueError("empty")
    version, payload = data[0], data[1:]
    if version > 16:
        raise ValueError("version")
    program = bytes(convertbits(payload, 5, 8, pad=False))
    if len(program) < 2 or len(program) > 40:
        raise ValueError("program length")
    if version == 0 and constant != BECH32_CONST:
        raise ValueError("witness v0 must be bech32")
    if version != 0 and constant != BECH32M_CONST:
        raise ValueError("witness v1+ must be bech32m")
    return hrp, version, program


def _b58decode(text: str) -> bytes:
    num = 0
    for char in text:
        num = num * 58 + _B58.index(char)
    pad = 0
    for char in text:
        if char != "1":
            break
        pad += 1
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * pad + body


def _base58_address_ok(address: str, network: str) -> bool:
    try:
        raw = _b58decode(address)
    except ValueError:
        return False
    if len(raw) != 25:
        return False
    payload, check = raw[:-4], raw[-4:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if digest != check:
        return False
    version = payload[0]
    if network == "main":
        return version in (0x00, 0x05)
    return version in (0x6F, 0xC4)


def assert_destination(address: str, network: str) -> None:
    """Refuse a destination that is not an address on this lock's network.

    Signet and testnet share bech32 and base58 prefixes, which is a Bitcoin
    convention this check does not try to split apart.
    """
    address = address.strip()
    if not address:
        raise WalletError("missing destination address")
    hrp = HRP[network]
    lower = address.lower()
    if lower.startswith(hrp + "1"):
        try:
            got_hrp, version, program = decode_witness(address)
        except (ValueError, KeyError) as exc:
            raise WalletError(f"destination is not a valid {network} address") from exc
        if got_hrp != hrp:
            raise WalletError("destination address is for a different network")
        if version == 0 and len(program) not in (20, 32):
            raise WalletError("witness version 0 program must be 20 or 32 bytes")
        if version == 1 and len(program) != 32:
            raise WalletError("taproot program must be 32 bytes")
        if version > 1:
            raise WalletError("only witness v0 and taproot destinations are supported")
        return
    if _base58_address_ok(address, network):
        return
    for other, other_hrp in HRP.items():
        if other != network and lower.startswith(other_hrp + "1"):
            raise WalletError(f"destination address is for {other}, not {network}")
    raise WalletError(f"destination is not a {network} address this wallet recognizes")
