"""Wallet behavior that does not need a node: crypto, one-use, addresses, mainnet gate."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from pqwallet.bech32 import assert_destination, p2wsh_address, witness_address
from pqwallet.cli import main
from pqwallet.crypto import open_vault, seal
from pqwallet.ops import compute_fee, script_sha256
from pqwallet.tx import parse_tx

SECRET = "SECRET_MARKER_pqwallet_test_key"
PASSPHRASE = "test-passphrase-ok"


def _raw_paying(script_pubkey: bytes, value: int) -> bytes:
    raw = b"\x02\x00\x00\x00"
    raw += b"\x01"
    raw += b"\x11" * 32
    raw += (0).to_bytes(4, "little")
    raw += b"\x00"
    raw += b"\xff\xff\xff\xff"
    raw += b"\x01"
    raw += value.to_bytes(8, "little")
    raw += bytes([len(script_pubkey)]) + script_pubkey
    raw += b"\x00\x00\x00\x00"
    return raw


def _segwit_paying(script_pubkey: bytes, value: int) -> bytes:
    """A one-input segwit transaction. The txid test rebuilds the non-witness form by hand."""
    raw = b"\x02\x00\x00\x00" + b"\x00\x01"
    raw += b"\x01" + b"\x22" * 32 + (1).to_bytes(4, "little") + b"\x00" + b"\xfe\xff\xff\xff"
    raw += b"\x01" + value.to_bytes(8, "little") + bytes([len(script_pubkey)]) + script_pubkey
    raw += b"\x01" + b"\x01\x51"
    raw += b"\x00\x00\x00\x00"
    return raw


class AddressTests(unittest.TestCase):
    def test_bip173_p2wpkh_vector(self):
        program = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")
        self.assertEqual(
            witness_address("main", 0, program),
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        )

    def test_p2wsh_roundtrip_and_network_check(self):
        address = p2wsh_address("regtest", b"\x51")
        self.assertTrue(address.startswith("bcrt1"))
        assert_destination(address, "regtest")
        with self.assertRaises(Exception):
            assert_destination(address, "main")
        assert_destination("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "main")

    def test_legacy_txid_and_segwit_txid(self):
        spk = b"\x51"
        legacy = _raw_paying(spk, 1000)
        parsed = parse_tx(legacy)
        self.assertEqual(parsed.outputs, [(1000, spk)])
        self.assertEqual(parsed.txid(), hashlib.sha256(hashlib.sha256(legacy).digest()).digest()[::-1].hex())

        segwit = _segwit_paying(spk, 1000)
        stripped = (
            b"\x02\x00\x00\x00"
            + b"\x01"
            + b"\x22" * 32
            + (1).to_bytes(4, "little")
            + b"\x00"
            + b"\xfe\xff\xff\xff"
            + b"\x01"
            + (1000).to_bytes(8, "little")
            + bytes([len(spk)])
            + spk
            + b"\x00\x00\x00\x00"
        )
        got = parse_tx(segwit)
        self.assertTrue(got.segwit)
        self.assertEqual(got.outputs[0], (1000, spk))
        self.assertEqual(got.txid(), hashlib.sha256(hashlib.sha256(stripped).digest()).digest()[::-1].hex())


class CryptoTests(unittest.TestCase):
    def test_roundtrip_wrong_passphrase_and_tamper(self):
        blob = seal(b'{"lock":1}', PASSPHRASE)
        self.assertEqual(open_vault(blob, PASSPHRASE), b'{"lock":1}')
        with self.assertRaises(Exception):
            open_vault(blob, "not-the-passphrase")
        damaged = bytearray(blob)
        damaged[-1] ^= 0x01
        with self.assertRaises(Exception):
            open_vault(bytes(damaged), PASSPHRASE)


class WalletTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.pqsb = Path(self.tmp.name) / "pqsb"
        self.counter = Path(self.tmp.name) / "spend-count"
        self.counter.write_text("0")
        script = b"\x51"
        self.address = p2wsh_address("regtest", script)
        self._write_fake(script)
        self.env = os.environ.get("PQWALLET_PASSPHRASE")
        os.environ["PQWALLET_PASSPHRASE"] = PASSPHRASE

    def tearDown(self):
        if self.env is None:
            os.environ.pop("PQWALLET_PASSPHRASE", None)
        else:
            os.environ["PQWALLET_PASSPHRASE"] = self.env
        self.tmp.cleanup()

    def _write_fake(self, script: bytes) -> None:
        package = self.pqsb / "qsb2"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("")
        spend_hex = _raw_paying(b"\x00\x14" + b"\x33" * 20, 90_000).hex()
        spend_txid = parse_tx(bytes.fromhex(spend_hex)).txid()
        (package / "__main__.py").write_text(
            f"""
import json, sys
from pathlib import Path
args = sys.argv[1:]
if args[:2] == ["p2wsh", "new"]:
    network = args[args.index("--network") + 1]
    body = {{
        "lock": "p2wsh-pins",
        "network": network,
        "script": "{script.hex()}",
        "key": "{SECRET}",
        "scalars": ["{SECRET}"],
        "spent_by": None,
    }}
    path = Path(args[2])
    path.write_text(json.dumps(body))
    print(f"{{path}}: fake")
    print("fund once: {self.address}")
    raise SystemExit(0)
if args[:2] == ["p2wsh", "spend"]:
    path = Path("{self.counter}")
    path.write_text(str(int(path.read_text()) + 1))
    lock = Path(args[2])
    body = json.loads(lock.read_text())
    body["spent_by"] = "{spend_txid}"
    body["spend_hex"] = "{spend_hex}"
    lock.write_text(json.dumps(body))
    lock.with_name("lock.spend.hex").write_text("{spend_hex}\\n")
    print("fake spend")
    raise SystemExit(0)
sys.stderr.write("unexpected " + " ".join(args))
raise SystemExit(2)
"""
        )

    def _run(self, args: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stderr(err), redirect_stdout(out):
            code = main(args + ["--home", str(self.home), "--pqsb", str(self.pqsb)])
        return code, out.getvalue(), err.getvalue()

    def test_mainnet_is_refused_without_the_flag(self):
        code, _out, err = self._run(
            ["create", "real", "--kind", "segwit", "--level", "64", "--network", "mainnet"]
        )
        self.assertEqual(code, 1)
        self.assertIn("UNAUDITED", err)
        self.assertIn("refusing", err)
        self.assertFalse((self.home / "locks" / "real").exists())

    def test_create_encrypts_and_a_second_spend_is_refused(self):
        code, out, err = self._run(["create", "demo", "--kind", "segwit", "--level", "64"])
        self.assertEqual(code, 0, err)
        self.assertIn(self.address, out)
        lock = self.home / "locks" / "demo"
        self.assertFalse((lock / "lock.json").exists())
        meta = (lock / "meta.json").read_text()
        vault = (lock / "vault.pqw").read_bytes()
        self.assertNotIn(SECRET, meta)
        self.assertNotIn(SECRET.encode(), vault)
        self.assertEqual(oct(stat.S_IMODE((lock / "vault.pqw").stat().st_mode)), "0o600")

        code, out, _err = self._run(["address", "demo"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), self.address)

        os.environ["PQWALLET_PASSPHRASE"] = "wrong-passphrase-value"
        code, _out, err = self._run(["address", "demo"])
        self.assertEqual(code, 1)
        self.assertIn("wrong passphrase", err)
        os.environ["PQWALLET_PASSPHRASE"] = PASSPHRASE

        from pqwallet.bech32 import p2wsh_scriptpubkey
        from pqwallet.ops import fund_lock, load_payload
        from pqwallet.pqsb import PQSB
        from pqwallet.store import Home

        raw = _raw_paying(p2wsh_scriptpubkey(b"\x51"), 100_000).hex()
        hex_file = Path(self.tmp.name) / "fund.hex"
        hex_file.write_text(raw + "\n")
        record = fund_lock(
            home=Home(self.home),
            pqsb=PQSB(self.pqsb),
            name="demo",
            passphrase=PASSPHRASE,
            amount=100_000,
            hex_file=hex_file,
            vout=None,
            accept_mainnet=False,
            bitcoind=None,
        )
        self.assertEqual(record["amount"], 100_000)
        self.assertEqual(self.counter.read_text(), "0")

        with self.assertRaises(Exception) as caught:
            compute_fee("segwit", 64, 10, None)
        self.assertIn("not spent", str(caught.exception))

        dest = witness_address("regtest", 0, b"\x44" * 20)
        code, _out, err = self._run(["spend", "demo", "--to", dest, "--fee", "10"])
        self.assertEqual(code, 1, err)
        self.assertEqual(self.counter.read_text(), "0")
        self.assertIn("not spent", err)

        backup = Path(self.tmp.name) / "demo.pqwb"
        code, _out, err = self._run(["backup", "demo", "-o", str(backup)])
        self.assertEqual(code, 0, err)
        self.assertEqual(oct(stat.S_IMODE(backup.stat().st_mode)), "0o600")

        code, out, err = self._run(["spend", "demo", "--to", dest])
        self.assertEqual(code, 0, err + out)
        self.assertEqual(self.counter.read_text(), "1")
        payload = load_payload(Home(self.home).lock("demo"), PASSPHRASE)
        self.assertEqual(payload["lock"]["spent_by"], parse_tx(bytes.fromhex(_raw_paying(b"\x00\x14" + b"\x33" * 20, 90_000).hex())).txid())
        self.assertEqual(script_sha256(b"\x51"), payload["wallet"]["script_sha256"])

        code, _out, err = self._run(["spend", "demo", "--to", dest])
        self.assertEqual(code, 1, err)
        self.assertIn("already spent", err)
        self.assertEqual(self.counter.read_text(), "1")

        code, out, err = self._run(["restore", str(backup), "--name", "from-backup"])
        self.assertEqual(code, 0, err)
        self.assertIn("already spent", err)
        code, _out, err = self._run(["spend", "from-backup", "--to", dest])
        self.assertEqual(code, 1, err)
        self.assertIn("already spent", err)
        self.assertEqual(self.counter.read_text(), "1")
        restored = json.loads((self.home / "locks" / "from-backup" / "meta.json").read_text())
        self.assertEqual(restored["status"], "spent")


class RealPQSBTests(unittest.TestCase):
    """Key generation against the checkout this wallet was written for. No coins move."""

    def test_segwit_address_matches_pqsb(self):
        checkout = Path("/tmp/PQSB/pqai-btc-everything/implementation-app")
        if not (checkout / "qsb2" / "__main__.py").is_file():
            self.skipTest("PQSB checkout is not on this machine")
        previous = os.environ.get("PQWALLET_PASSPHRASE")
        os.environ["PQWALLET_PASSPHRASE"] = PASSPHRASE
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp) / "home"
                err, out = io.StringIO(), io.StringIO()
                with redirect_stderr(err), redirect_stdout(out):
                    code = main(
                        [
                            "create",
                            "real64",
                            "--kind",
                            "segwit",
                            "--level",
                            "64",
                            "--network",
                            "regtest",
                            "--home",
                            str(home),
                            "--pqsb",
                            str(checkout),
                        ]
                    )
                self.assertEqual(code, 0, err.getvalue())
                lock = home / "locks" / "real64"
                self.assertFalse((lock / "lock.json").exists())
                meta = json.loads((lock / "meta.json").read_text())
                out = io.StringIO()
                with redirect_stdout(out):
                    code = main(["address", "real64", "--home", str(home), "--pqsb", str(checkout)])
                self.assertEqual(code, 0)
                self.assertEqual(out.getvalue().strip(), meta["address"])
                self.assertTrue(meta["address"].startswith("bcrt1"))
                blob = (lock / "vault.pqw").read_bytes()
                payload = json.loads(open_vault(blob, PASSPHRASE))
                self.assertNotIn(b"scalars", (lock / "meta.json").read_bytes())
                self.assertEqual(payload["lock"]["network"], "regtest")
                self.assertEqual(p2wsh_address("regtest", bytes.fromhex(payload["lock"]["script"])), meta["address"])
        finally:
            if previous is None:
                os.environ.pop("PQWALLET_PASSPHRASE", None)
            else:
                os.environ["PQWALLET_PASSPHRASE"] = previous


if __name__ == "__main__":
    unittest.main()
