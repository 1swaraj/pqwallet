"""Command line for the PQSB wallet."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .errors import WalletError
from .levels import format_tables
from .ops import (
    address_of,
    backup_lock,
    broadcast_lock,
    configured_bitcoind,
    configured_pqsb,
    create_lock,
    doctor,
    fund_lock,
    list_locks,
    normalize_network,
    require_mainnet,
    restore_lock,
    show_created,
    spend_lock,
    status_report,
)
from .passphrase import get_passphrase
from .pqsb import cpu_has_sha
from .store import Home

def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except WalletError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqwallet",
        description=(
            "A passphrase-protected wallet for Practical Quantum Safe Bitcoin locks. "
            "Experimental and unaudited. Regtest is the default network."
        ),
    )
    parser.add_argument("--version", action="version", version=f"pqwallet {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        command = sub.add_parser(name, help=help_text)
        add_common(command)
        return command

    doctor_p = add("doctor", "show the PQSB checkout, solver, and regtest node")
    doctor_p.set_defaults(func=cmd_doctor)

    init_p = add("init", "remember a PQSB checkout and bitcoind for this home")
    init_p.set_defaults(func=cmd_init)

    levels_p = add("levels", "print PQSB's security levels and expected signing times")
    levels_p.add_argument("--measure", action="store_true", help="also time the SegWit search on this machine for a few seconds")
    levels_p.set_defaults(func=cmd_levels)

    create_p = add("create", "create a one-time PQSB lock")
    create_p.add_argument("name", help="short name for this lock")
    create_p.add_argument("--kind", required=True, choices=["segwit", "legacy", "p2wsh"])
    create_p.add_argument("--level", required=True, type=int, help="classical forgery level in bits")
    create_p.add_argument("--network", default="regtest", help="regtest (default), testnet, signet, or mainnet")
    create_p.add_argument(
        "--i-accept-unaudited-mainnet",
        action="store_true",
        help="required, together with the warning, before any mainnet action",
    )
    create_p.add_argument(
        "--test-lengths",
        type=int,
        nargs="+",
        help="legacy only, test networks only: shorter signature lengths for a fast unsafe trial",
    )
    create_p.set_defaults(func=cmd_create)

    list_p = add("list", "list locks in this home")
    list_p.set_defaults(func=cmd_list)

    address_p = add("address", "recompute a SegWit lock's address from the encrypted vault")
    address_p.add_argument("name")
    address_p.set_defaults(func=cmd_address)

    status_p = add("status", "show a lock's record and, when possible, its balance")
    status_p.add_argument("name")
    status_p.set_defaults(func=cmd_status)

    fund_p = add("fund", "fund a lock on regtest, or record a funding transaction you already have")
    fund_p.add_argument("name")
    fund_p.add_argument("--amount", type=int, default=100_000, help="sats to lock (default 100000)")
    fund_p.add_argument("--hex-file", type=Path, help="raw funding transaction, instead of the regtest faucet")
    fund_p.add_argument("--vout", type=int, help="which output, if the transaction pays the lock more than once")
    fund_p.add_argument("--i-accept-unaudited-mainnet", action="store_true")
    fund_p.set_defaults(func=cmd_fund)

    spend_p = add("spend", "run the signing search and build a one-time spend")
    spend_p.add_argument("name")
    spend_p.add_argument("--to", required=True, help="destination address on the lock's network")
    spend_p.add_argument("--fee", type=int, help="fee in sats")
    spend_p.add_argument("--fee-rate", type=int, help="sat/vB, default 2. Ignored when --fee is set")
    spend_p.add_argument("--python", action="store_true", help="search in Python instead of a compiled solver")
    spend_p.add_argument("--solver", help="path to a PQSB solver binary")
    spend_p.add_argument("--i-accept-unaudited-mainnet", action="store_true")
    spend_p.set_defaults(func=cmd_spend)

    broadcast_p = add("broadcast", "relay a SegWit spend, or print a Legacy spend for a miner")
    broadcast_p.add_argument("name")
    broadcast_p.add_argument("--mine", action="store_true", help="regtest only: mine a block that includes the spend")
    broadcast_p.add_argument("--i-accept-unaudited-mainnet", action="store_true")
    broadcast_p.set_defaults(func=cmd_broadcast)

    backup_p = add("backup", "write an encrypted backup of a lock")
    backup_p.add_argument("name")
    backup_p.add_argument("-o", "--output", required=True, type=Path)
    backup_p.set_defaults(func=cmd_backup)

    restore_p = add("restore", "restore an encrypted backup into this home")
    restore_p.add_argument("file", type=Path)
    restore_p.add_argument("--name", help="name to restore as (defaults to the name in the backup)")
    restore_p.set_defaults(func=cmd_restore)

    regtest = sub.add_parser("regtest", help="start or stop the local regtest node")
    reg = regtest.add_subparsers(dest="regtest_cmd", required=True)
    up = reg.add_parser("up", help="start bitcoind and mine a spendable coin")
    add_common(up)
    up.set_defaults(func=cmd_regtest_up)
    down = reg.add_parser("down", help="stop the local regtest node")
    add_common(down)
    down.set_defaults(func=cmd_regtest_down)
    mine = reg.add_parser("mine", help="mine blocks on the local regtest node")
    add_common(mine)
    mine.add_argument("blocks", nargs="?", type=int, default=1)
    mine.set_defaults(func=cmd_regtest_mine)
    fresh = reg.add_parser("address", help="print a fresh address from the regtest wallet")
    add_common(fresh)
    fresh.set_defaults(func=cmd_regtest_address)

    ui_p = add("ui", "serve a local read-only page of lock status")
    ui_p.add_argument("--port", type=int, default=8765)
    ui_p.set_defaults(func=cmd_ui)
    return parser


def add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--home",
        default=os.environ.get("PQWALLET_HOME", str(Path.home() / ".pqwallet")),
        help="wallet directory (default ~/.pqwallet or PQWALLET_HOME)",
    )
    parser.add_argument("--pqsb", help="PQSB repo root or implementation-app directory")
    parser.add_argument("--bitcoin-bin", help="bitcoind, or the directory that contains it")


def _refuse_mainnet_early(home: Home, name: str, accepted: bool, action: str) -> None:
    lock = home.lock(name)
    if not lock.exists():
        return
    if lock.read_meta().get("network") == "main" and not accepted:
        require_mainnet("main", False, action)


def _home(args) -> Home:
    home = Home(Path(args.home))
    home.ensure()
    return home


def cmd_doctor(args) -> int:
    home = _home(args)
    pqsb = None
    note = None
    try:
        pqsb = configured_pqsb(home, args.pqsb)
    except WalletError as exc:
        note = str(exc)
    print(doctor(home, pqsb, configured_bitcoind(home, args.bitcoin_bin)))
    if note:
        print(f"PQSB note: {note}")
    if cpu_has_sha():
        print("CPU: SHA-256 extensions are available")
    return 0


def cmd_init(args) -> int:
    home = _home(args)
    config = home.config()
    if args.pqsb:
        pqsb = configured_pqsb(home, args.pqsb)
        config["pqsb_home"] = str(pqsb.home)
    if args.bitcoin_bin:
        binary = configured_bitcoind(home, args.bitcoin_bin)
        if binary is None:
            raise WalletError("bitcoind not found")
        config["bitcoin_bin"] = str(binary)
    if "pqsb_home" not in config and "bitcoin_bin" not in config:
        raise WalletError("pass --pqsb, --bitcoin-bin, or both")
    home.write_config(config)
    print(f"saved {home.config_path}")
    for key, value in config.items():
        print(f"  {key}: {value}")
    return 0


def cmd_levels(args) -> int:
    print(format_tables())
    if args.measure:
        home = _home(args)
        pqsb = configured_pqsb(home, args.pqsb)
        print("\nMeasuring this machine (SegWit search, about 4 seconds in the solver)...")
        proc = pqsb.run(["p2wsh", "rate", "--seconds", "4"], echo=True)
        if proc.returncode != 0:
            raise WalletError((proc.stdout or "could not measure the solver").strip())
    return 0


def cmd_create(args) -> int:
    home = _home(args)
    network = normalize_network(args.network)
    # Refuse mainnet before asking for a passphrase or touching PQSB.
    if network == "main" and not args.i_accept_unaudited_mainnet:
        require_mainnet(network, False, "create a lock")
    pqsb = configured_pqsb(home, args.pqsb)
    meta = create_lock(
        home=home,
        pqsb=pqsb,
        name=args.name,
        kind=args.kind,
        level=args.level,
        network=network,
        passphrase=get_passphrase(confirm=True),
        accept_mainnet=args.i_accept_unaudited_mainnet,
        test_lengths=args.test_lengths,
    )
    show_created(meta, home.lock(args.name).root)
    return 0


def cmd_list(args) -> int:
    print(list_locks(_home(args)))
    return 0


def cmd_address(args) -> int:
    home = _home(args)
    print(address_of(home.lock(args.name), get_passphrase(confirm=False)))
    return 0


def cmd_status(args) -> int:
    home = _home(args)
    print(status_report(home, args.name, configured_bitcoind(home, args.bitcoin_bin)))
    return 0


def cmd_fund(args) -> int:
    home = _home(args)
    _refuse_mainnet_early(home, args.name, args.i_accept_unaudited_mainnet, "fund a lock")
    record = fund_lock(
        home=home,
        pqsb=configured_pqsb(home, args.pqsb),
        name=args.name,
        passphrase=get_passphrase(confirm=False),
        amount=args.amount,
        hex_file=args.hex_file,
        vout=args.vout,
        accept_mainnet=args.i_accept_unaudited_mainnet,
        bitcoind=configured_bitcoind(home, args.bitcoin_bin),
    )
    print(f"funded {args.name}")
    print(f"txid: {record['txid']}")
    print(f"vout: {record['vout']}")
    print(f"amount_sats: {record['amount']}")
    return 0


def cmd_spend(args) -> int:
    home = _home(args)
    _refuse_mainnet_early(home, args.name, args.i_accept_unaudited_mainnet, "spend")
    spend = spend_lock(
        home=home,
        pqsb=configured_pqsb(home, args.pqsb),
        name=args.name,
        passphrase=get_passphrase(confirm=False),
        dest=args.to,
        fee=args.fee,
        fee_rate=args.fee_rate,
        accept_mainnet=args.i_accept_unaudited_mainnet,
        python=args.python,
        solver=args.solver,
    )
    print("spend built")
    print(f"txid: {spend['txid']}")
    print(f"fee_sats: {spend.get('fee')}")
    print(f"to: {spend.get('to')}")
    print(f"file: {home.lock(args.name).spend_path}")
    return 0


def cmd_broadcast(args) -> int:
    home = _home(args)
    lock = home.lock(args.name)
    if not lock.exists():
        raise WalletError(f"no lock named {args.name}")
    network = lock.read_meta().get("network")
    if args.mine and network != "regtest":
        raise WalletError("--mine is only for regtest")
    if network == "main" and not args.i_accept_unaudited_mainnet:
        require_mainnet(network, False, "broadcast")
    passphrase = None
    if not lock.spend_path.is_file():
        passphrase = get_passphrase(confirm=False)
    txid = broadcast_lock(
        home=home,
        name=args.name,
        mine=args.mine,
        accept_mainnet=args.i_accept_unaudited_mainnet,
        bitcoind=configured_bitcoind(home, args.bitcoin_bin),
        passphrase=passphrase,
    )
    print(f"txid: {txid}")
    return 0


def cmd_backup(args) -> int:
    home = _home(args)
    backup_lock(home.lock(args.name), args.output)
    return 0


def cmd_restore(args) -> int:
    home = _home(args)
    meta = restore_lock(home, args.file, args.name, get_passphrase(confirm=False))
    print(f"restored {meta['name']} ({meta['kind']}, level {meta['level']}, {meta['status']})")
    return 0


def _node(args):
    from .bitcoin import RegtestNode

    home = _home(args)
    return home, RegtestNode(home, configured_bitcoind(home, args.bitcoin_bin))


def cmd_regtest_up(args) -> int:
    _home_obj, node = _node(args)
    print(node.up())
    return 0


def cmd_regtest_down(args) -> int:
    _home_obj, node = _node(args)
    print(node.down())
    return 0


def cmd_regtest_mine(args) -> int:
    _home_obj, node = _node(args)
    if not node.running():
        raise WalletError("regtest node is not running. Start it with: pqwallet regtest up")
    hashes = node.mine(args.blocks)
    print(f"mined {len(hashes)} block(s)")
    print(f"tip: {hashes[-1]}")
    return 0


def cmd_regtest_address(args) -> int:
    _home_obj, node = _node(args)
    if not node.running():
        raise WalletError("regtest node is not running. Start it with: pqwallet regtest up")
    print(node.new_address())
    return 0


def cmd_ui(args) -> int:
    from .ui import serve

    home = _home(args)
    serve(home, args.port, configured_bitcoind(home, args.bitcoin_bin))
    return 0
