"""Lock, fund, spend, and broadcast. PQSB does the cryptography of the lock."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

from .bech32 import assert_destination, p2wsh_address, p2wsh_scriptpubkey
from .bitcoin import (
    RegtestNode,
    esplora_broadcast,
    esplora_tx,
    esplora_utxos,
    find_bitcoind,
)
from .crypto import open_vault, seal
from .errors import WalletError
from .levels import DISPLAY_NETWORK, LEGACY, NETWORKS, SEGWIT, spend_size_hint
from .pqsb import PQSB, resolve_pqsb
from .store import Home, LockDir, atomic_write, check_name, utc_now
from .tx import parse_tx, txid_hex

DUST_SATS = 546
DEFAULT_FUND_SATS = 100_000

MAINNET_BANNER = """
================================================================
UNAUDITED EXPERIMENTAL SOFTWARE — MAINNET
This wallet, and the PQSB tools it calls, have not been audited.
A bug in the script, the search, or this wallet can destroy
coins with no way to get them back. Lock a small amount only.
A mainnet spend cannot be undone.
================================================================
""".strip("\n")

LEGACY_BROADCAST = """
Legacy PQSB transactions are nonstandard. Ordinary nodes do not relay
them, and sendrawtransaction on a normal node will reject them.

Submit the raw transaction directly to a miner that accepts nonstandard
transactions. One public path is MARA Slipstream: https://slipstream.mara.com/
Send the funding transaction first. After it is mined, send the spend.
Both are nonstandard, so both go to the miner. The miner still has to
choose to include them; nothing here can force that.

On regtest, `pqwallet broadcast NAME --mine` asks the local node to
include the raw transaction in a block with generateblock. That is a
test-only path. It is not how mainnet, testnet, or signet work.
""".strip("\n")


def require_mainnet(network: str, accepted: bool, action: str) -> None:
    if network != "main":
        return
    print(MAINNET_BANNER, file=sys.stderr)
    if not accepted:
        raise WalletError(f"refusing to {action} on mainnet without --i-accept-unaudited-mainnet")


def normalize_kind(kind: str) -> str:
    key = (kind or "").lower()
    if key in ("segwit", "p2wsh"):
        return "segwit"
    if key == "legacy":
        return "legacy"
    raise WalletError("kind must be segwit or legacy")


def normalize_network(name: str | None) -> str:
    key = (name or "regtest").lower()
    if key not in NETWORKS:
        raise WalletError("network must be regtest, testnet, signet, or mainnet")
    return NETWORKS[key]


def note_experimental() -> None:
    print(
        "note: experimental unaudited software — lock only amounts you can afford to lose",
        file=sys.stderr,
    )


def load_payload(lock: LockDir, passphrase: str) -> dict:
    try:
        payload = json.loads(open_vault(lock.read_vault(), passphrase))
    except json.JSONDecodeError as exc:
        raise WalletError("decrypted vault is not valid JSON") from exc
    if "lock" not in payload or "wallet" not in payload:
        raise WalletError("this file is not a pqwallet vault")
    return payload


def save_payload(lock: LockDir, payload: dict, passphrase: str) -> None:
    lock.write_vault(seal(json.dumps(payload).encode(), passphrase))


def _write_runtime_lock(lock: LockDir, body: dict) -> None:
    """Write the plaintext PQSB lock for one command, mode 600."""
    lock.root.mkdir(parents=True, exist_ok=True)
    os.chmod(lock.root, 0o700)
    _refuse_if_signer_active(lock)
    data = json.dumps(body, indent=1).encode()
    fd = os.open(lock.runtime_lock, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _refuse_if_signer_active(lock: LockDir) -> None:
    marker = lock.root / "lock.json.signing.lock"
    if not marker.exists():
        return
    fd = os.open(marker, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        raise WalletError("this lock is already being signed by another process") from exc
    finally:
        os.close(fd)


def _script(payload: dict) -> bytes:
    try:
        return bytes.fromhex(payload["lock"]["script"])
    except (KeyError, ValueError) as exc:
        raise WalletError("vault lock has no script") from exc


def _kind_network(payload: dict) -> tuple[str, str]:
    wallet = payload["wallet"]
    return wallet["kind"], wallet["network"]


def recover_interrupted_spend(lock: LockDir, passphrase: str) -> dict | None:
    """If a spend was committed to lock.json and the process died, seal it and stop."""
    if not lock.runtime_lock.is_file():
        return None
    try:
        on_disk = json.loads(lock.runtime_lock.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    txid = on_disk.get("spent_by")
    if not txid:
        lock.clear_runtime_secrets()
        return None
    payload = load_payload(lock, passphrase)
    if payload["lock"].get("spent_by") and payload["wallet"].get("spend"):
        lock.clear_runtime_secrets()
        return payload
    raw = ""
    sibling = lock.root / "lock.spend.hex"
    if sibling.is_file():
        raw = sibling.read_text().strip()
    elif on_disk.get("spend_hex"):
        raw = on_disk["spend_hex"].strip()
    _commit_spend(lock, payload, passphrase, on_disk, raw, txid, fee=None, dest=None, recovered=True)
    print(f"recovered an interrupted spend of {lock.name}: {txid}", file=sys.stderr)
    print("The lock is spent. No new signature was created.", file=sys.stderr)
    return payload


def _commit_spend(
    lock: LockDir,
    payload: dict,
    passphrase: str,
    lock_body: dict,
    raw: str,
    txid: str,
    *,
    fee: int | None,
    dest: str | None,
    recovered: bool,
) -> None:
    payload["lock"] = lock_body
    payload["wallet"]["spend"] = {
        "txid": txid,
        "fee": fee,
        "to": dest,
        "at": utc_now(),
        "hex": raw,
        "recovered": recovered,
    }
    payload["wallet"]["status"] = "spent"
    save_payload(lock, payload, passphrase)
    if raw:
        atomic_write(lock.spend_path, (raw + "\n").encode(), 0o600)
    meta = lock.read_meta()
    meta["status"] = "spent"
    meta["spend"] = {"txid": txid, "fee": fee, "to": dest, "at": payload["wallet"]["spend"]["at"]}
    lock.write_meta(meta)
    script = _script(payload)
    lock.home.mark_spent(
        script_sha256(script),
        {
            "network": payload["wallet"]["network"],
            "txid": txid,
            "name": lock.name,
            "at": payload["wallet"]["spend"]["at"],
        },
    )
    lock.clear_runtime_secrets()


def script_sha256(script: bytes) -> str:
    return hashlib.sha256(script).hexdigest()


def assert_unspent(home: Home, payload: dict) -> None:
    wallet = payload["wallet"]
    lock_body = payload["lock"]
    digest = script_sha256(_script(payload))
    recorded = home.spent_record(digest)
    txid = None
    if lock_body.get("spent_by"):
        txid = lock_body["spent_by"]
    elif wallet.get("spend"):
        txid = wallet["spend"].get("txid")
    elif recorded:
        txid = recorded.get("txid")
    if txid or recorded:
        shown = txid or "an earlier spend"
        raise WalletError(
            f"this lock is already spent ({shown}). A second spend would publish more openings "
            "and break the one-time security of the lock. Refusing."
        )


def create_lock(
    *,
    home: Home,
    pqsb: PQSB,
    name: str,
    kind: str,
    level: int,
    network: str,
    passphrase: str,
    accept_mainnet: bool,
    test_lengths: list[int] | None,
) -> dict:
    name = check_name(name)
    kind = normalize_kind(kind)
    require_mainnet(network, accept_mainnet, "create a lock")
    if kind == "segwit" and level not in SEGWIT:
        raise WalletError(f"SegWit levels: {', '.join(str(n) for n in sorted(SEGWIT))}")
    if kind == "legacy" and level not in LEGACY:
        raise WalletError(f"Legacy levels: {', '.join(str(n) for n in sorted(LEGACY))}")
    if test_lengths and kind != "legacy":
        raise WalletError("--test-lengths applies only to a legacy lock")
    if test_lengths and network == "main":
        raise WalletError("custom legacy lengths are for test networks only")
    if network == "main" and pqsb.verifier() is None:
        raise WalletError(
            "mainnet requires PQSB's consensus verifier. In the checkout: (cd verifier && cargo build --release)"
        )
    note_experimental()
    lock = home.lock(name)
    if lock.root.exists():
        raise WalletError(f"lock {name} already exists")
    home.ensure()
    lock.root.mkdir(mode=0o700)
    os.chmod(lock.root, 0o700)
    try:
        if kind == "segwit":
            proc = pqsb.run(["p2wsh", "new", str(lock.runtime_lock), "--level", str(level), "--network", network])
        else:
            cmd = ["legacy", "new", str(lock.runtime_lock), "--level", str(level), "--network", network]
            if test_lengths:
                cmd += ["--D", *[str(n) for n in test_lengths]]
            proc = pqsb.run(cmd)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "qsb2 new failed").strip()
            raise WalletError(detail)
        body = json.loads(lock.runtime_lock.read_text())
        if body.get("network") != network:
            raise WalletError("PQSB wrote a lock for a different network than requested")
        expected_tag = "p2wsh-pins" if kind == "segwit" else "legacy-four"
        if body.get("lock") != expected_tag:
            raise WalletError(f"PQSB wrote a {body.get('lock')} lock, not {expected_tag}")
        script = bytes.fromhex(body["script"])
        address = p2wsh_address(network, script) if kind == "segwit" else None
        if kind == "segwit":
            printed = _printed_address(proc.stdout)
            if printed.lower() != address:
                raise WalletError(
                    f"refusing to keep this lock: PQSB printed {printed}, this wallet computed {address}"
                )
        else:
            atomic_write(lock.script_path, (script.hex() + "\n").encode(), 0o644)
        payload = {
            "lock": body,
            "wallet": {
                "name": name,
                "kind": kind,
                "level": level,
                "network": network,
                "address": address,
                "script_sha256": script_sha256(script),
                "created": utc_now(),
                "test_lengths": test_lengths,
                "funding": None,
                "spend": None,
                "status": "created",
            },
        }
        save_payload(lock, payload, passphrase)
        meta = _public_meta(payload)
        lock.write_meta(meta)
        return meta
    except Exception:
        if lock.root.exists() and not lock.vault_path.exists():
            lock.clear_runtime_secrets()
            shutil.rmtree(lock.root, ignore_errors=True)
        raise
    finally:
        lock.clear_runtime_secrets()


def _printed_address(text: str) -> str:
    for line in text.splitlines():
        if "fund once:" in line:
            return line.split("fund once:", 1)[1].strip()
    raise WalletError("PQSB did not print a funding address")


def _public_meta(payload: dict) -> dict:
    wallet = payload["wallet"]
    meta = {
        "version": 1,
        "name": wallet["name"],
        "kind": wallet["kind"],
        "level": wallet["level"],
        "network": wallet["network"],
        "address": wallet.get("address"),
        "script_sha256": wallet["script_sha256"],
        "created": wallet["created"],
        "status": wallet.get("status", "created"),
        "test_lengths": wallet.get("test_lengths"),
    }
    if wallet.get("funding"):
        meta["funding"] = {k: wallet["funding"][k] for k in ("txid", "vout", "amount") if k in wallet["funding"]}
    if wallet.get("spend"):
        meta["spend"] = {k: wallet["spend"].get(k) for k in ("txid", "fee", "to", "at")}
    return meta


def show_created(meta: dict, root: Path) -> None:
    kind = meta["kind"]
    network = DISPLAY_NETWORK[meta["network"]]
    print(f"created {meta['name']}")
    if kind == "segwit":
        print("kind: segwit (P2WSH, standard relay)")
    else:
        print("kind: legacy (bare script, nonstandard, direct to a miner)")
    print(f"level: {meta['level']}")
    print(f"network: {network}")
    if meta.get("address"):
        print(f"address: {meta['address']}")
        print("Fund this address once. This lock can be spent only once.")
    else:
        print(f"script: {root / 'script.hex'}")
        print("There is no address. The funding output is this bare script.")
        print("On regtest, `pqwallet fund` builds that transaction from the local wallet.")
    print(f"vault: {root / 'vault.pqw'}")
    print(f"Back this up before you fund: pqwallet backup {meta['name']} -o {meta['name']}.pqwb")


def address_of(lock: LockDir, passphrase: str) -> str:
    payload = load_payload(lock, passphrase)
    kind, network = _kind_network(payload)
    script = _script(payload)
    digest = script_sha256(script)
    if digest != payload["wallet"].get("script_sha256"):
        raise WalletError("vault metadata does not match the lock script; refusing to show an address")
    if kind != "segwit":
        raise WalletError("a legacy lock has no address. Its funding output is the bare script in script.hex")
    address = p2wsh_address(network, script)
    meta = lock.read_meta()
    if meta.get("address") != address:
        print("local address record did not match the vault; updated it from the encrypted lock", file=sys.stderr)
        meta["address"] = address
        lock.write_meta(meta)
    return address


def compute_fee(kind: str, level: int, fee: int | None, fee_rate: int | None) -> int:
    if fee is not None and fee_rate is not None:
        raise WalletError("pass only one of --fee and --fee-rate")
    hint = spend_size_hint(kind, level)
    # The hint is a few bytes above PQSB's largest spend at this level, so a
    # fee at the hint is still at least 1 sat/vB after the real size is known.
    floor = hint - 16
    if fee is None:
        rate = 2 if fee_rate is None else fee_rate
        if rate < 1:
            raise WalletError("fee rate must be at least 1 sat/vB, which is what nodes relay")
        fee = rate * hint
    if fee < floor:
        raise WalletError(
            f"fee of {fee} sats is under 1 sat/vB for this spend (about {floor} vB). "
            "The search has not started, and the lock is not spent."
        )
    return fee


def fund_lock(
    *,
    home: Home,
    pqsb: PQSB,
    name: str,
    passphrase: str,
    amount: int,
    hex_file: Path | None,
    vout: int | None,
    accept_mainnet: bool,
    bitcoind: Path | None,
) -> dict:
    lock = home.lock(name)
    if not lock.exists():
        raise WalletError(f"no lock named {name}")
    recover_interrupted_spend(lock, passphrase)
    payload = load_payload(lock, passphrase)
    assert_unspent(home, payload)
    kind, network = _kind_network(payload)
    require_mainnet(network, accept_mainnet, "fund a lock")
    if amount <= 0:
        raise WalletError("amount must be above zero sats")
    if hex_file is not None:
        raw = Path(hex_file).read_text().strip()
    elif network != "regtest":
        raise WalletError(
            "this network has no local faucet. Pay the lock from your own wallet, then record it with "
            f"`pqwallet fund {name} --hex-file FUNDING.hex`"
        )
    else:
        raw = _fund_on_regtest(home, pqsb, lock, payload, passphrase, amount, bitcoind)
    return _record_funding(lock, payload, passphrase, raw, kind, vout)


def _fund_on_regtest(home, pqsb, lock, payload, passphrase, amount, bitcoind) -> str:
    kind, network = _kind_network(payload)
    node = RegtestNode(home, bitcoind)
    if not node.running():
        raise WalletError("regtest node is not running. Start it with: pqwallet regtest up")
    script = _script(payload)
    if kind == "segwit":
        address = p2wsh_address(network, script)
        txid = node.send_to(address, amount)
        node.mine(1)
        return node.tx_hex(txid)
    # Legacy: the locking script is the output. Build it with PQSB, sign with the regtest wallet.
    coin_need = amount + max(25_000, 3 * len(script))
    coin = node.pick_coin(coin_need)
    change = node.new_address()
    funding_fee = max(25_000, 3 * len(script))
    _write_runtime_lock(lock, payload["lock"])
    try:
        proc = pqsb.run(
            [
                "legacy",
                "fundtx",
                str(lock.runtime_lock),
                "--input",
                f"{coin['txid']}:{coin['vout']}",
                "--input-sats",
                str(coin["sats"]),
                "--value",
                str(amount),
                "--change",
                change,
                "--fee",
                str(funding_fee),
            ]
        )
        if proc.returncode != 0:
            raise WalletError((proc.stderr or proc.stdout or "legacy fundtx failed").strip())
        if proc.stderr.strip():
            print(proc.stderr.strip(), file=sys.stderr)
        unsigned = _one_hex(proc.stdout)
        signed = node.rpc("signrawtransactionwithwallet", unsigned)
        if not signed.get("complete"):
            raise WalletError(f"the regtest wallet could not sign the funding transaction: {signed.get('errors')}")
        raw = signed["hex"]
        node.generate_block_with(raw)
        return raw
    finally:
        lock.clear_runtime_secrets()


def _one_hex(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    found = [line for line in lines if len(line) > 20 and all(c in "0123456789abcdefABCDEF" for c in line)]
    if len(found) != 1:
        raise WalletError(f"expected one raw transaction from PQSB, got:\n{text.strip()}")
    return found[0]


def _record_funding(lock: LockDir, payload: dict, passphrase: str, raw: str, kind: str, vout: int | None) -> dict:
    script = _script(payload)
    tx = parse_tx(bytes.fromhex(raw.strip()))
    want = p2wsh_scriptpubkey(script) if kind == "segwit" else script
    hits = [(i, value) for i, (value, spk) in enumerate(tx.outputs) if spk == want]
    if not hits:
        raise WalletError("that transaction does not pay this lock")
    if vout is None:
        if len(hits) > 1:
            listed = ", ".join(f"vout {i} ({value} sats)" for i, value in hits)
            raise WalletError(
                f"this transaction pays the lock more than once ({listed}). A lock is spent once, so the "
                "other outputs would be stuck. Pass --vout to spend one and give the rest up."
            )
        vout, amount = hits[0]
    else:
        match = [hit for hit in hits if hit[0] == vout]
        if not match:
            raise WalletError(f"output {vout} of that transaction does not pay this lock")
        amount = match[0][1]
        others = [hit for hit in hits if hit[0] != vout]
        if others:
            print(
                "spending one output only. The other outputs that pay this lock stay stuck after the spend.",
                file=sys.stderr,
            )
    record = {"txid": tx.txid(), "vout": vout, "amount": amount, "hex": raw.strip()}
    payload["wallet"]["funding"] = record
    payload["wallet"]["status"] = "funded"
    save_payload(lock, payload, passphrase)
    atomic_write(lock.funding_path, (raw.strip() + "\n").encode(), 0o644)
    meta = _public_meta(payload)
    lock.write_meta(meta)
    return record


def spend_lock(
    *,
    home: Home,
    pqsb: PQSB,
    name: str,
    passphrase: str,
    dest: str,
    fee: int | None,
    fee_rate: int | None,
    accept_mainnet: bool,
    python: bool,
    solver: str | None,
) -> dict:
    lock = home.lock(name)
    if not lock.exists():
        raise WalletError(f"no lock named {name}")
    recovered = recover_interrupted_spend(lock, passphrase)
    if recovered:
        raise WalletError("this lock already has a spend from an interrupted run. Broadcast that spend. Nothing new was signed.")
    payload = load_payload(lock, passphrase)
    assert_unspent(home, payload)
    kind, network = _kind_network(payload)
    require_mainnet(network, accept_mainnet, "spend")
    if network == "main" and pqsb.verifier() is None:
        raise WalletError("mainnet spend requires PQSB's consensus verifier (cargo build --release in verifier/)")
    funding = payload["wallet"].get("funding")
    if not funding:
        raise WalletError(f"lock {name} has no funding recorded. Fund it, then `pqwallet fund {name} --hex-file ...` if you paid it yourself.")
    level = payload["wallet"]["level"]
    fee_sats = compute_fee(kind, level, fee, fee_rate)
    amount = int(funding["amount"])
    if amount - fee_sats < DUST_SATS:
        raise WalletError(
            f"fee of {fee_sats} sats leaves less than the dust limit from {amount} sats. "
            "The search has not started, and the lock is not spent."
        )
    assert_destination(dest, network)
    if dest == payload["wallet"].get("address"):
        raise WalletError("refusing to pay the lock's own address")
    if not lock.funding_path.is_file():
        atomic_write(lock.funding_path, (funding["hex"].strip() + "\n").encode(), 0o644)
    raw_funding = lock.funding_path.read_text().strip()
    parsed = parse_tx(bytes.fromhex(raw_funding))
    if parsed.txid() != funding["txid"]:
        raise WalletError("funding.hex does not match the funding stored in the vault. Refusing to sign.")
    search = pqsb.search_args(python=python, solver=solver)
    _announce_search(kind, level, pqsb.describe_search(search))
    outpoint = f"{funding['txid']}:{funding['vout']}"
    _write_runtime_lock(lock, payload["lock"])
    committed = False
    try:
        if kind == "segwit":
            cmd = [
                "p2wsh",
                "spend",
                str(lock.runtime_lock),
                "--outpoint",
                outpoint,
                "--amount",
                str(amount),
                "--to",
                dest,
                "--fee",
                str(fee_sats),
                "--funding",
                str(lock.funding_path),
                *search,
            ]
        else:
            cmd = [
                "legacy",
                "spend",
                str(lock.runtime_lock),
                "--funding",
                str(lock.funding_path),
                "--to",
                dest,
                "--fee",
                str(fee_sats),
                "--outpoint",
                outpoint,
                *search,
            ]
        proc = pqsb.run(cmd, echo=True)
        on_disk = json.loads(lock.runtime_lock.read_text()) if lock.runtime_lock.is_file() else {}
        if on_disk.get("spent_by"):
            raw = _read_spend_hex(lock, on_disk)
            _commit_spend(
                lock,
                payload,
                passphrase,
                on_disk,
                raw,
                on_disk["spent_by"],
                fee=fee_sats,
                dest=dest,
                recovered=False,
            )
            committed = True
        if proc.returncode != 0 and not committed:
            detail = (proc.stderr or proc.stdout or "spend failed").strip()
            raise WalletError(detail or "spend failed")
        if proc.returncode != 0 and committed:
            raise WalletError(
                "PQSB committed a spend and then exited with an error. The lock is spent. "
                f"Broadcast {lock.spend_path}. Do not try to sign again."
            )
        if not committed:
            raise WalletError("PQSB exited without recording a spend. The lock was not marked spent.")
        ours = txid_hex((lock.spend_path.read_text() if lock.spend_path.is_file() else ""))
        if ours and ours != on_disk["spent_by"]:
            print(
                f"warning: parsed txid {ours} does not match PQSB's spent_by {on_disk['spent_by']}. "
                "The lock is marked spent with PQSB's id.",
                file=sys.stderr,
            )
        print(
            "\nThis lock is now spent. Delete any backup taken before this spend.\n"
            "Signing again from an old backup publishes more openings and breaks the one-time lock.",
            file=sys.stderr,
        )
        return payload["wallet"]["spend"]
    finally:
        if not committed:
            # A failed search must not leave the plaintext secrets behind.
            # A committed spend already cleared them.
            if lock.runtime_lock.is_file():
                try:
                    leftover = json.loads(lock.runtime_lock.read_text())
                except (OSError, json.JSONDecodeError):
                    leftover = {}
                if not leftover.get("spent_by"):
                    lock.clear_runtime_secrets()


def _read_spend_hex(lock: LockDir, body: dict) -> str:
    sibling = lock.root / "lock.spend.hex"
    if sibling.is_file():
        return sibling.read_text().strip()
    if body.get("spend_hex"):
        return body["spend_hex"].strip()
    raise WalletError("PQSB marked the lock spent but did not write the raw transaction")


def _announce_search(kind: str, level: int, how: str) -> None:
    row = SEGWIT[level] if kind == "segwit" else LEGACY[level]
    print(
        f"signing with {how}. Level {level} expects {row.signer_tries} trials "
        f"(about {row.x86_4core} on 4 x86 cores with SHA extensions; one search can run longer).",
        file=sys.stderr,
    )


def broadcast_lock(
    *,
    home: Home,
    name: str,
    mine: bool,
    accept_mainnet: bool,
    bitcoind: Path | None,
    passphrase: str | None,
) -> str:
    lock = home.lock(name)
    if not lock.exists():
        raise WalletError(f"no lock named {name}")
    meta = lock.read_meta()
    network = meta["network"]
    kind = meta["kind"]
    require_mainnet(network, accept_mainnet, "broadcast")
    raw = _spend_raw(lock, passphrase)
    txid = txid_hex(raw) or (meta.get("spend") or {}).get("txid") or "unknown"
    if kind == "legacy":
        print(LEGACY_BROADCAST)
        print(f"\nraw transaction ({txid}):\n{raw}\n")
        if network != "regtest":
            print("Not submitted anywhere. Copy the hex to a miner.")
            return txid
        node = RegtestNode(home, bitcoind)
        if not node.running():
            raise WalletError("regtest node is not running. Start it with: pqwallet regtest up")
        verdict = node.mempool_accept(raw)
        reason = verdict.get("reject-reason") or ""
        print(f"regtest mempool: {'accepted' if verdict.get('allowed') else 'refused'}" + (f", {reason}" if reason else ""))
        if not mine:
            print("Re-run with --mine to include this nonstandard transaction in a regtest block.")
            return txid
        block = node.generate_block_with(raw)
        conf = node.confirmations(txid)
        print(f"included in regtest block {block}, confirmations {conf}")
        return txid
    # SegWit is standard and relays.
    if network == "regtest":
        node = RegtestNode(home, bitcoind)
        if not node.running():
            raise WalletError("regtest node is not running. Start it with: pqwallet regtest up")
        verdict = node.mempool_accept(raw)
        reason = verdict.get("reject-reason") or ""
        print(f"relay check: {'accepted' if verdict.get('allowed') else 'refused'}" + (f", {reason}" if reason else ""))
        if not verdict.get("allowed") and "txn-already" not in reason:
            raise WalletError(
                "the regtest node will not relay this spend. The lock is already signed; "
                f"the raw transaction is {lock.spend_path}"
            )
        sent = node.send_raw(raw)
        print(f"broadcast via local regtest node: {sent}")
        if mine:
            node.mine(1)
            print(f"mined, confirmations {node.confirmations(txid)}")
        else:
            print("The spend is in the regtest mempool. `pqwallet regtest mine 1` confirms it.")
        return txid
    sent = esplora_broadcast(network, raw)
    print(f"broadcast via public relay ({DISPLAY_NETWORK[network]}): {sent}")
    print("SegWit PQSB fits standard P2WSH relay limits, so ordinary nodes can propagate this spend.")
    return txid


def _spend_raw(lock: LockDir, passphrase: str | None) -> str:
    if lock.spend_path.is_file():
        return lock.spend_path.read_text().strip()
    if not passphrase:
        raise WalletError(f"no spend.hex for {lock.name}. Pass the passphrase so it can be restored from the vault.")
    payload = load_payload(lock, passphrase)
    spend = payload["wallet"].get("spend") or {}
    raw = (spend.get("hex") or payload["lock"].get("spend_hex") or "").strip()
    if not raw:
        raise WalletError("this lock has no spend yet")
    atomic_write(lock.spend_path, (raw + "\n").encode(), 0o600)
    return raw


def backup_lock(lock: LockDir, dest: Path) -> None:
    if not lock.exists():
        raise WalletError(f"no lock named {lock.name}")
    envelope = {
        "pqwallet_backup": 1,
        "public": lock.read_meta(),
        "vault_b64": base64.b64encode(lock.read_vault()).decode(),
    }
    atomic_write(dest, json.dumps(envelope, indent=2).encode() + b"\n", 0o600)
    print(f"wrote {dest}")
    print("The secrets inside are encrypted. The file still needs the passphrase, and it is still a secret.")
    print("A backup from before a spend can sign again on a machine without this wallet's spent registry.")
    print("After you spend, delete pre-spend backups.")


def restore_lock(home: Home, src: Path, name: str | None, passphrase: str) -> dict:
    try:
        envelope = json.loads(src.read_text())
    except json.JSONDecodeError as exc:
        raise WalletError("backup is not valid JSON") from exc
    if envelope.get("pqwallet_backup") != 1 or "vault_b64" not in envelope:
        raise WalletError("this is not a pqwallet backup")
    try:
        blob = base64.b64decode(envelope["vault_b64"])
    except ValueError as exc:
        raise WalletError("backup vault is not valid base64") from exc
    try:
        payload = json.loads(open_vault(blob, passphrase))
    except json.JSONDecodeError as exc:
        raise WalletError("decrypted backup is not a vault") from exc
    wallet = payload["wallet"]
    chosen = check_name(name or wallet["name"])
    lock = home.lock(chosen)
    if lock.root.exists():
        raise WalletError(f"lock {chosen} already exists; restore will not overwrite it")
    home.ensure()
    wallet["name"] = chosen
    payload["wallet"] = wallet
    script = _script(payload)
    digest = script_sha256(script)
    if digest != wallet.get("script_sha256"):
        raise WalletError("backup metadata does not match the lock script")
    recorded = home.spent_record(digest)
    spent_txid = payload["lock"].get("spent_by") or (wallet.get("spend") or {}).get("txid")
    if recorded and not spent_txid:
        spent_txid = recorded.get("txid")
        payload["wallet"]["status"] = "spent"
        payload["wallet"]["spend"] = {
            "txid": spent_txid,
            "at": recorded.get("at"),
            "note": "blocked by the local spent registry; the backup itself was from before the spend",
        }
        print(
            f"this lock was already spent on this machine ({spent_txid}). "
            "The backup is restored, and spend will refuse to sign again.",
            file=sys.stderr,
        )
    elif spent_txid:
        payload["wallet"]["status"] = "spent"
        home.mark_spent(
            digest,
            {"network": wallet["network"], "txid": spent_txid, "name": chosen, "at": utc_now(), "via": "restore"},
        )
    # Re-seal so a renamed lock and a registry block are what gets stored,
    # under the same passphrase (new salt).
    lock.root.mkdir(mode=0o700)
    os.chmod(lock.root, 0o700)
    save_payload(lock, payload, passphrase)
    meta = _public_meta(payload)
    lock.write_meta(meta)
    funding = wallet.get("funding")
    if funding and funding.get("hex"):
        atomic_write(lock.funding_path, (funding["hex"].strip() + "\n").encode(), 0o644)
    spend = wallet.get("spend") or {}
    if spend.get("hex"):
        atomic_write(lock.spend_path, (spend["hex"].strip() + "\n").encode(), 0o600)
    if wallet["kind"] == "legacy":
        atomic_write(lock.script_path, (script.hex() + "\n").encode(), 0o644)
    return meta


def status_report(home: Home, name: str, bitcoind: Path | None) -> str:
    lock = home.lock(name)
    if not lock.exists():
        raise WalletError(f"no lock named {name}")
    meta = lock.read_meta()
    lines = [
        f"name: {meta['name']}",
        f"kind: {meta['kind']}",
        f"level: {meta['level']}",
        f"network: {DISPLAY_NETWORK[meta['network']]}",
        f"status: {meta.get('status', 'created')}",
    ]
    if meta.get("address"):
        lines.append(f"address: {meta['address']}")
        lines.append("confirm the address with `pqwallet address` (it checks the encrypted lock)")
    elif lock.script_path.is_file():
        lines.append(f"script: {lock.script_path}")
    funding = meta.get("funding")
    if funding:
        lines.append(f"funding: {funding['txid']}:{funding['vout']}  {funding['amount']} sats")
    spend = meta.get("spend")
    network = meta["network"]
    if network == "regtest":
        node = RegtestNode(home, bitcoind)
        if node.running():
            lines.extend(_regtest_chain_lines(node, lock, meta))
        else:
            lines.append("chain: regtest node is not running")
    elif meta.get("address"):
        lines.extend(_esplora_lines(network, meta))
    if spend:
        lines.append(f"spend: {spend.get('txid')}  to {spend.get('to')}  fee {spend.get('fee')} sats")
    recorded = home.spent_record(meta.get("script_sha256", ""))
    if recorded and not spend:
        lines.append(f"spent registry: {recorded.get('txid')} (spend will be refused)")
    return "\n".join(lines)


def _regtest_chain_lines(node: RegtestNode, lock: LockDir, meta: dict) -> list[str]:
    lines = []
    try:
        if meta.get("address"):
            utxos = node.utxos_for_address(meta["address"])
        elif lock.script_path.is_file():
            utxos = node.utxos_for_script(lock.script_path.read_text().strip())
        else:
            utxos = []
    except WalletError as exc:
        return [f"chain: {exc}"]
    total = sum(item["amount"] for item in utxos)
    lines.append(f"balance: {total} sats across {len(utxos)} unspent output(s)")
    for item in utxos:
        lines.append(f"  utxo {item['txid']}:{item['vout']}  {item['amount']} sats")
    if len(utxos) > 1:
        lines.append("  more than one output pays this lock. A second one is stuck after the single spend.")
    spend = meta.get("spend") or {}
    if spend.get("txid"):
        conf = node.confirmations(spend["txid"])
        lines.append(f"spend confirmations: {conf if conf is not None else 'not seen'}")
    return lines


def _esplora_lines(network: str, meta: dict) -> list[str]:
    try:
        utxos = esplora_utxos(network, meta["address"])
    except WalletError as exc:
        return [f"chain: {exc}"]
    total = sum(item["amount"] for item in utxos)
    lines = [f"balance: {total} sats across {len(utxos)} unspent output(s) (public explorer)"]
    for item in utxos:
        state = "confirmed" if item.get("confirmed") else "unconfirmed"
        lines.append(f"  utxo {item['txid']}:{item['vout']}  {item['amount']} sats  {state}")
    spend = (meta.get("spend") or {}).get("txid")
    if spend:
        tx = esplora_tx(network, spend)
        if tx is None:
            lines.append("spend confirmations: not seen by the explorer")
        else:
            confirmed = tx.get("status", {}).get("confirmed")
            lines.append(f"spend confirmations: {'confirmed' if confirmed else 'in mempool or unseen'}")
    return lines


def list_locks(home: Home) -> str:
    locks = home.iter_locks()
    if not locks:
        return "no locks yet"
    lines = [f"{'name':<16} {'kind':<8} {'level':<6} {'network':<10} {'status':<10} address"]
    for lock in locks:
        meta = lock.read_meta()
        lines.append(
            f"{meta['name']:<16} {meta['kind']:<8} {meta['level']:<6} "
            f"{DISPLAY_NETWORK[meta['network']]:<10} {meta.get('status', ''):<10} {meta.get('address') or '(bare script)'}"
        )
    return "\n".join(lines)


def doctor(home: Home, pqsb: PQSB | None, bitcoind: Path | None) -> str:
    lines = [f"pqwallet home: {home.path}"]
    if pqsb is None:
        lines.append("PQSB: not configured. Set PQSB_HOME or pass --pqsb.")
    else:
        lines.append(f"PQSB: {pqsb.home}")
        commit = _git_head(pqsb.home)
        if commit:
            lines.append(f"  commit: {commit}")
        found = pqsb.solvers()
        if found:
            lines.append("  solvers: " + ", ".join(path.name for path in found))
            lines.append(f"  would sign with: {pqsb.describe_search(pqsb.search_args(python=False, solver=None))}")
        else:
            lines.append("  solvers: none built. Spend falls back to Python. Run solver/build.sh in the checkout.")
        verifier = pqsb.verifier()
        lines.append(f"  verifier: {verifier if verifier else 'not built (required for mainnet)'}")
    if bitcoind:
        lines.append(f"bitcoind: {bitcoind}")
    else:
        lines.append("bitcoind: not found (needed for the regtest faucet)")
    node = RegtestNode(home, bitcoind)
    if node.running():
        height = node.rpc("getblockcount", wallet=False)
        lines.append(f"regtest: running on port {node.port}, height {height}")
    else:
        lines.append("regtest: stopped")
    return "\n".join(lines)


def _git_head(path: Path) -> str | None:
    import subprocess

    try:
        proc = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def configured_pqsb(home: Home, explicit: str | None) -> PQSB:
    configured = None
    if home.config_path.is_file():
        configured = home.config().get("pqsb_home")
    return resolve_pqsb(explicit, configured)


def configured_bitcoind(home: Home, explicit: str | None) -> Path | None:
    configured = None
    if home.config_path.is_file():
        configured = home.config().get("bitcoin_bin")
    return find_bitcoind(explicit, configured)
