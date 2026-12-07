"""Encrypt a vault at rest.

The passphrase is stretched with scrypt. The payload is sealed with AES-256-GCM.
The file records the scrypt parameters so a later default can still open it.
"""

from __future__ import annotations

import hashlib
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import WalletError

MAGIC = b"PQW1"
VERSION = 1
AAD = b"pqwallet vault v1"
DEFAULT_N = 1 << 15
DEFAULT_R = 8
DEFAULT_P = 1
_HEADER = struct.Struct(">4sBIBB16s12s")


def seal(plaintext: bytes, passphrase: str, *, n: int = DEFAULT_N, r: int = DEFAULT_R, p: int = DEFAULT_P) -> bytes:
    if len(passphrase) < 8:
        raise WalletError("passphrase must be at least 8 characters")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive(passphrase, salt, n, r, p)
    body = AESGCM(key).encrypt(nonce, plaintext, AAD)
    return _HEADER.pack(MAGIC, VERSION, n, r, p, salt, nonce) + body


def open_vault(blob: bytes, passphrase: str) -> bytes:
    if len(blob) < _HEADER.size + 16:
        raise WalletError("vault file is too short to be a pqwallet vault")
    magic, version, n, r, p, salt, nonce = _HEADER.unpack_from(blob)
    if magic != MAGIC or version != VERSION:
        raise WalletError("vault file is not a pqwallet vault (or it is from a newer version)")
    if n < 2 or n > (1 << 20) or r < 1 or r > 32 or p < 1 or p > 16:
        raise WalletError("vault file has unreasonable scrypt parameters")
    try:
        key = _derive(passphrase, salt, n, r, p)
        return AESGCM(key).decrypt(nonce, blob[_HEADER.size :], AAD)
    except InvalidTag as exc:
        raise WalletError("wrong passphrase, or the vault file is damaged") from exc
    except ValueError as exc:
        raise WalletError("vault file is damaged") from exc


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    # 128 * N * r bytes of scrypt memory, plus headroom above OpenSSL's default cap.
    maxmem = max(128 * n * r + (8 << 20), 64 << 20)
    try:
        return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=maxmem)
    except ValueError as exc:
        raise WalletError(f"could not stretch the passphrase ({exc})") from exc
