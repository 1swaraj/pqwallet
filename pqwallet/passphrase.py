from __future__ import annotations

import getpass
import os
import sys

from .errors import WalletError

MIN_LENGTH = 8


def get_passphrase(*, confirm: bool) -> str:
    """Read a passphrase from the terminal, or from PQWALLET_PASSPHRASE.

    The environment variable is for tests and scripted regtest. On a shared
    machine it is visible to other processes, so interactive use should leave
    it unset and type the passphrase instead.
    """
    env = os.environ.get("PQWALLET_PASSPHRASE")
    if env is not None:
        _check(env)
        return env
    if not sys.stdin.isatty():
        raise WalletError("no passphrase prompt on this terminal; set PQWALLET_PASSPHRASE for a script")
    first = getpass.getpass("Passphrase: ")
    _check(first)
    if confirm:
        second = getpass.getpass("Confirm passphrase: ")
        if first != second:
            raise WalletError("passphrases did not match")
    if len(first) < 12:
        print("note: a passphrase of 12 or more characters is a better idea", file=sys.stderr)
    return first


def _check(value: str) -> None:
    if len(value) < MIN_LENGTH:
        raise WalletError(f"passphrase must be at least {MIN_LENGTH} characters")
