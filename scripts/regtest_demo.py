#!/usr/bin/env python3
"""Create, fund, spend, and confirm PQSB locks on a local regtest node.

Writes a transcript to artifacts/regtest-demo.txt. Play money only.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PQSB = Path(os.environ.get("PQSB_HOME", "/tmp/PQSB/pqai-btc-everything/implementation-app"))
BITCOIN_BIN = Path(os.environ.get("BITCOIN_BIN", "/tmp/bitcoin/bin"))
PASSPHRASE = "regtest-demo-passphrase"


def require(path: Path, what: str) -> None:
    if not path.exists():
        sys.exit(f"missing {what}: {path}")


def main() -> int:
    require(PQSB / "qsb2" / "__main__.py", "PQSB checkout")
    require(BITCOIN_BIN / "bitcoind", "bitcoind")
    artifact = REPO / "artifacts"
    artifact.mkdir(exist_ok=True)
    transcript = artifact / "regtest-demo.txt"
    home = Path(tempfile.mkdtemp(prefix="pqwallet-demo-"))
    lines: list[str] = []
    env = os.environ.copy()
    env.update(
        {
            "PQWALLET_HOME": str(home),
            "PQWALLET_PASSPHRASE": PASSPHRASE,
            "PQSB_HOME": str(PQSB),
            "BITCOIN_BIN": str(BITCOIN_BIN),
            "PYTHONPATH": str(REPO),
            "PYTHONUNBUFFERED": "1",
        }
    )

    def run(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        display = " ".join(args)
        lines.append(f"$ pqwallet {display}")
        print(f"$ pqwallet {display}", flush=True)
        proc = subprocess.run(
            [sys.executable, "-m", "pqwallet", *args],
            cwd=REPO,
            env=env,
            text=True,
            capture_output=True,
        )
        combined = "\n".join(part.rstrip("\n") for part in (proc.stdout, proc.stderr) if part)
        # Record a readable transcript: the raw legacy spend is about 1.7 KB of hex.
        shown = []
        for line in combined.splitlines():
            if len(line) > 180 and all(c in "0123456789abcdefABCDEF" for c in line):
                shown.append(f"{line[:64]}…{line[-16:]}  [{len(line) // 2} bytes, abbreviated in this transcript]")
            else:
                shown.append(line)
        if shown:
            text = "\n".join(shown)
            lines.append(text)
            print(text)
        proc.stdout = combined
        proc.stderr = combined
        lines.append(f"[exit {proc.returncode}]")
        print(f"[exit {proc.returncode}]", flush=True)
        if check and proc.returncode != 0:
            raise SystemExit(f"command failed: pqwallet {display}")
        return proc

    def field(text: str, label: str) -> str:
        for line in text.splitlines():
            if line.startswith(label):
                return line.split(":", 1)[1].strip()
        raise SystemExit(f"no {label} in:\n{text}")

    ui = None
    try:
        lines.append("pqwallet regtest demo")
        lines.append(f"PQSB: {PQSB}")
        lines.append("passphrase: set in the environment for this script, not printed")
        lines.append("")
        run(["doctor"])
        run(["levels"])
        run(["regtest", "up"])

        # --- SegWit, real level 64, standard relay ---
        created = run(["create", "segwit-demo", "--kind", "segwit", "--level", "64"])
        address = field(created.stdout, "address")
        shown = run(["address", "segwit-demo"])
        if shown.stdout.strip() != address:
            raise SystemExit("address command did not match the address from create")
        run(["fund", "segwit-demo", "--amount", "100000"])
        status = run(["status", "segwit-demo"])
        if "100000 sats" not in status.stdout:
            raise SystemExit("segwit balance did not show the funding")
        backup = home / "segwit-before-spend.pqwb"
        run(["backup", "segwit-demo", "-o", str(backup)])
        dest = run(["regtest", "address"]).stdout.strip()
        run(["spend", "segwit-demo", "--to", dest, "--fee-rate", "2"])
        relayed = run(["broadcast", "segwit-demo"])
        if "relay check: accepted" not in relayed.stdout:
            raise SystemExit("segwit spend was not accepted by relay rules")
        run(["regtest", "mine", "1"])
        final = run(["status", "segwit-demo"])
        if "spend confirmations: 0" in final.stdout or "spend confirmations: not seen" in final.stdout:
            raise SystemExit(f"segwit spend did not confirm:\n{final.stdout}")
        if "spend confirmations:" not in final.stdout:
            raise SystemExit(f"no confirmation line:\n{final.stdout}")
        again = run(["spend", "segwit-demo", "--to", dest], check=False)
        if again.returncode == 0 or "already spent" not in again.stderr:
            raise SystemExit("a second segwit spend was not refused")
        restored = run(["restore", str(backup), "--name", "segwit-restored"])
        if "already spent" not in restored.stderr:
            raise SystemExit("restoring a pre-spend backup did not warn that the lock is spent")
        blocked = run(["spend", "segwit-restored", "--to", dest], check=False)
        if blocked.returncode == 0 or "already spent" not in blocked.stderr:
            raise SystemExit("a restored pre-spend backup was willing to sign again")

        # --- Legacy, real level 92. Nonstandard: direct inclusion, not relay. ---
        run(["create", "legacy-demo", "--kind", "legacy", "--level", "92"])
        run(["fund", "legacy-demo", "--amount", "100000"])
        legacy_dest = run(["regtest", "address"]).stdout.strip()
        run(["spend", "legacy-demo", "--to", legacy_dest, "--fee-rate", "2"])
        explained = run(["broadcast", "legacy-demo"])
        if "nonstandard" not in explained.stdout.lower() and "nonstandard" not in explained.stderr.lower():
            blob = explained.stdout + explained.stderr
            if "Nonstandard" not in blob and "nonstandard" not in blob and "miner" not in blob.lower():
                raise SystemExit("legacy broadcast did not explain the miner path")
        mined = run(["broadcast", "legacy-demo", "--mine"])
        if "included in regtest block" not in mined.stdout:
            raise SystemExit("legacy spend was not mined with generateblock")
        legacy_status = run(["status", "legacy-demo"])
        if "spend confirmations: 0" in legacy_status.stdout or "not seen" in legacy_status.stdout:
            raise SystemExit(f"legacy spend did not confirm:\n{legacy_status.stdout}")
        legacy_again = run(["spend", "legacy-demo", "--to", legacy_dest], check=False)
        if legacy_again.returncode == 0 or "already spent" not in legacy_again.stderr:
            raise SystemExit("a second legacy spend was not refused")

        ui = subprocess.Popen(
            [sys.executable, "-m", "pqwallet", "ui", "--port", "8765"],
            cwd=REPO,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        page = ""
        for _ in range(50):
            try:
                with urllib.request.urlopen("http://127.0.0.1:8765/", timeout=1) as resp:
                    page = resp.read().decode()
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise SystemExit("local status page did not come up")
        if "segwit-demo" not in page or "legacy-demo" not in page:
            raise SystemExit("status page did not list both locks")
        with urllib.request.urlopen("http://127.0.0.1:8765/locks/segwit-demo", timeout=5) as resp:
            detail = resp.read().decode()
        if "spent" not in detail:
            raise SystemExit("status page did not show the spent segwit lock")
        lines.append("$ curl -s http://127.0.0.1:8765/  &&  curl -s http://127.0.0.1:8765/locks/segwit-demo")
        lines.append("local page listed segwit-demo and legacy-demo; segwit-demo showed status spent")
        lines.append("")
        lines.append("regtest demo passed: segwit relayed and confirmed; legacy explained and mined; second spends refused.")
        return 0
    finally:
        if ui is not None and ui.poll() is None:
            ui.send_signal(signal.SIGTERM)
            try:
                ui.wait(timeout=5)
            except subprocess.TimeoutExpired:
                ui.kill()
        subprocess.run(
            [sys.executable, "-m", "pqwallet", "regtest", "down"],
            cwd=REPO,
            env=env,
            text=True,
            capture_output=True,
        )
        passed = any(line.startswith("regtest demo passed") for line in lines)
        transcript.write_text("\n".join(lines) + "\n")
        if passed:
            shutil.rmtree(home, ignore_errors=True)
            print(f"\nwrote {transcript}")
        else:
            print(f"partial transcript: {transcript}", file=sys.stderr)
            print(f"wallet home left at {home}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
