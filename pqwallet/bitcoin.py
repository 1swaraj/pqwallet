"""Regtest node for the local wallet, and public status/broadcast for other networks."""

from __future__ import annotations

import base64
import json
import os
import shutil
import signal
import subprocess
import time
import urllib.error
import urllib.request
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

from .errors import WalletError
from .store import Home

REGTEST_PORT = 18766
WALLET_NAME = "pqwallet"

ESPLORA = {
    "main": "https://mempool.space/api",
    "test": "https://mempool.space/testnet/api",
    "signet": "https://mempool.space/signet/api",
}


def sats_to_btc(sats: int) -> str:
    if sats <= 0:
        raise WalletError("amount must be above zero")
    whole, frac = divmod(sats, 100_000_000)
    return f"{whole}.{frac:08d}"


def btc_to_sats(amount) -> int:
    return int((Decimal(str(amount)) * Decimal(100_000_000)).to_integral_value(rounding=ROUND_HALF_UP))


def find_bitcoind(explicit: str | None, configured: str | None) -> Path | None:
    raw = explicit or os.environ.get("BITCOIN_BIN") or configured
    if raw:
        path = Path(raw).expanduser()
        if path.is_dir():
            path = path / "bitcoind"
        if path.is_file() and os.access(path, os.X_OK):
            return path.resolve()
        raise WalletError(f"bitcoind not found at {raw}")
    found = shutil.which("bitcoind")
    return Path(found) if found else None


class Rpc:
    def __init__(self, port: int, cookie: Path):
        self.port = port
        self.cookie = cookie

    def call(self, method: str, params: list, *, wallet: bool, timeout: float = 120):
        auth = base64.b64encode(self.cookie.read_bytes().strip()).decode()
        path = f"/wallet/{WALLET_NAME}" if wallet else "/"
        body = json.dumps({"jsonrpc": "1.0", "id": "pqwallet", "method": method, "params": params}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=body,
            headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
        except urllib.error.URLError as exc:
            raise WalletError(f"bitcoin RPC {method} failed: {exc.reason}") from exc
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise WalletError(f"bitcoin RPC {method} returned a non-JSON body") from exc
        if payload.get("error"):
            message = payload["error"].get("message", payload["error"])
            raise WalletError(f"{method}: {message}")
        return payload.get("result")


class RegtestNode:
    def __init__(self, home: Home, bitcoind: Path | None):
        self.home = home
        self.bitcoind = bitcoind
        self.port = REGTEST_PORT

    def _require_bin(self) -> Path:
        if self.bitcoind is None:
            raise WalletError(
                "bitcoind not found. Install Bitcoin Core and pass --bitcoin-bin or set BITCOIN_BIN "
                "to the directory that contains bitcoind."
            )
        return self.bitcoind

    def running(self) -> bool:
        cookie = self.home.regtest_data / "regtest" / ".cookie"
        if not cookie.is_file():
            return False
        try:
            Rpc(self.port, cookie).call("getblockcount", [], wallet=False, timeout=3)
            return True
        except WalletError:
            return False

    def up(self) -> str:
        binary = self._require_bin()
        self.home.ensure()
        if self.running():
            self._ensure_wallet()
            height = self.rpc("getblockcount", wallet=False)
            return f"regtest node already running on 127.0.0.1:{self.port}, height {height}"
        self.home.regtest_data.mkdir(parents=True, exist_ok=True)
        wallet_dir = self.home.regtest_data / "regtest" / "wallets" / WALLET_NAME
        cmd = [
            str(binary),
            "-regtest",
            f"-datadir={self.home.regtest_data}",
            f"-rpcport={self.port}",
            "-listen=0",
            "-server=1",
            "-txindex=1",
            "-fallbackfee=0.0002",
            "-dnsseed=0",
            "-discover=0",
            "-printtoconsole=1",
        ]
        if wallet_dir.exists():
            cmd.append(f"-wallet={WALLET_NAME}")
        log = open(self.home.regtest_log, "ab")
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        self.home.regtest_pid.write_text(str(proc.pid))
        cookie = self.home.regtest_data / "regtest" / ".cookie"
        for _ in range(240):
            if cookie.is_file():
                try:
                    Rpc(self.port, cookie).call("getblockcount", [], wallet=False, timeout=2)
                    break
                except WalletError:
                    pass
            if proc.poll() is not None:
                tail = self.home.regtest_log.read_text(errors="replace")[-2000:]
                raise WalletError(f"bitcoind exited while starting.\n{tail}")
            time.sleep(0.25)
        else:
            self.down()
            raise WalletError("bitcoind did not open its RPC port")
        self._ensure_wallet(fresh=not wallet_dir.exists())
        height = self.rpc("getblockcount", wallet=False)
        return f"regtest node up on 127.0.0.1:{self.port}, height {height}"

    def _ensure_wallet(self, fresh: bool = False) -> None:
        names = self.rpc("listwallets", wallet=False)
        if WALLET_NAME not in names:
            wallet_dir = self.home.regtest_data / "regtest" / "wallets" / WALLET_NAME
            if wallet_dir.exists() and not fresh:
                self.rpc("loadwallet", WALLET_NAME, wallet=False)
            else:
                self.rpc("createwallet", WALLET_NAME, wallet=False)
                address = self.rpc("getnewaddress", wallet=True)
                # 100 blocks to mature a coinbase, plus one so the next coin is spendable.
                self.rpc("generatetoaddress", 101, address, wallet=True, timeout=300)

    def down(self) -> str:
        if self.running():
            try:
                self.rpc("stop", wallet=False, timeout=10)
            except WalletError:
                pass
        pid_text = self.home.regtest_pid.read_text().strip() if self.home.regtest_pid.is_file() else ""
        if pid_text.isdigit():
            try:
                os.kill(int(pid_text), signal.SIGTERM)
            except OSError:
                pass
        for _ in range(80):
            if not self.running():
                break
            time.sleep(0.25)
        if self.home.regtest_pid.exists():
            self.home.regtest_pid.unlink()
        return "regtest node stopped"

    def rpc(self, method: str, *params, wallet: bool = True, timeout: float = 120):
        if not self.running() and method != "getblockcount":
            # `running` already did an RPC. A second check keeps the error specific.
            if not (self.home.regtest_data / "regtest" / ".cookie").is_file():
                raise WalletError("regtest node is not running. Start it with: pqwallet regtest up")
        cookie = self.home.regtest_data / "regtest" / ".cookie"
        if not cookie.is_file():
            raise WalletError("regtest node is not running. Start it with: pqwallet regtest up")
        return Rpc(self.port, cookie).call(method, list(params), wallet=wallet, timeout=timeout)

    def new_address(self) -> str:
        self._ensure_wallet()
        return self.rpc("getnewaddress")

    def mine(self, blocks: int = 1) -> list[str]:
        if blocks < 1:
            raise WalletError("mine count must be at least 1")
        address = self.new_address()
        return self.rpc("generatetoaddress", blocks, address, timeout=300)

    def send_to(self, address: str, sats: int) -> str:
        self._ensure_wallet()
        return self.rpc("sendtoaddress", address, sats_to_btc(sats))

    def tx_hex(self, txid: str) -> str:
        info = self.rpc("gettransaction", txid)
        return info["hex"]

    def confirmations(self, txid: str) -> int | None:
        try:
            info = self.rpc("getrawtransaction", txid, True, wallet=False)
        except WalletError as exc:
            if "No such mempool or blockchain transaction" in str(exc):
                return None
            raise
        return int(info.get("confirmations") or 0)

    def utxos_for_address(self, address: str) -> list[dict]:
        scan = self.rpc("scantxoutset", "start", [f"addr({address})"], wallet=False, timeout=300)
        return _scan_unspents(scan)

    def utxos_for_script(self, script_hex: str) -> list[dict]:
        scan = self.rpc("scantxoutset", "start", [f"raw({script_hex})"], wallet=False, timeout=300)
        return _scan_unspents(scan)

    def mempool_accept(self, raw_hex: str) -> dict:
        return self.rpc("testmempoolaccept", [raw_hex], wallet=False)[0]

    def send_raw(self, raw_hex: str) -> str:
        try:
            return self.rpc("sendrawtransaction", raw_hex, wallet=False)
        except WalletError as exc:
            text = str(exc)
            if "already in" in text or "txn-already-known" in text or "already known" in text:
                return "already in mempool"
            raise

    def generate_block_with(self, raw_hex: str) -> str:
        address = self.new_address()
        result = self.rpc("generateblock", address, [raw_hex], timeout=120)
        return result["hash"]

    def pick_coin(self, need_sats: int) -> dict:
        self._ensure_wallet()
        coins = self.rpc("listunspent", 1, 9999999)
        coins = [c for c in coins if btc_to_sats(c["amount"]) >= need_sats]
        if not coins:
            raise WalletError(
                "the regtest wallet has no coin large enough. "
                "`pqwallet regtest mine 101` matures a new coinbase."
            )
        coins.sort(key=lambda c: c["amount"], reverse=True)
        coin = coins[0]
        coin["sats"] = btc_to_sats(coin["amount"])
        return coin


def _scan_unspents(scan: dict) -> list[dict]:
    if not scan or not scan.get("success", True):
        raise WalletError("scantxoutset failed")
    rows = []
    for item in scan.get("unspents") or []:
        rows.append(
            {
                "txid": item["txid"],
                "vout": item["vout"],
                "amount": btc_to_sats(item["amount"]),
                "height": item.get("height"),
            }
        )
    return rows


def esplora_utxos(network: str, address: str) -> list[dict]:
    base = ESPLORA.get(network)
    if not base:
        raise WalletError(f"no public explorer for network {network}")
    url = f"{base}/address/{address}/utxo"
    try:
        with urllib.request.urlopen(url, timeout=20) as resp:
            payload = json.loads(resp.read().decode())
    except urllib.error.URLError as exc:
        raise WalletError(f"could not reach the explorer for {network}: {exc.reason}") from exc
    rows = []
    for item in payload:
        rows.append(
            {
                "txid": item["txid"],
                "vout": item["vout"],
                "amount": int(item["value"]),
                "confirmed": bool(item.get("status", {}).get("confirmed")),
            }
        )
    return rows


def esplora_tx(network: str, txid: str) -> dict | None:
    base = ESPLORA.get(network)
    if not base:
        return None
    url = f"{base}/tx/{txid}"
    try:
        with urllib.request.urlopen(url, timeout=20) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise WalletError(f"explorer lookup failed ({exc.code})") from exc
    except urllib.error.URLError as exc:
        raise WalletError(f"could not reach the explorer for {network}: {exc.reason}") from exc


def esplora_broadcast(network: str, raw_hex: str) -> str:
    base = ESPLORA.get(network)
    if not base:
        raise WalletError(f"no public broadcast endpoint for {network}")
    req = urllib.request.Request(
        f"{base}/tx",
        data=raw_hex.strip().encode(),
        headers={"Content-Type": "text/plain"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read().decode().strip()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace").strip()
        raise WalletError(f"broadcast was rejected ({exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise WalletError(f"could not reach the explorer for {network}: {exc.reason}") from exc
