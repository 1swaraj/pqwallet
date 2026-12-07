"""Run a local PQSB checkout. Nothing from that checkout is shipped here."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

from .errors import WalletError

# Same preference PQSB uses: GPU builds, then a CPU build with SHA-256
# instructions, then the portable CPU build.
SOLVER_NAMES = ("search_metal", "search", "search_armsha_cpu", "search_shani_cpu", "search_cpu")


class PQSB:
    def __init__(self, home: Path):
        self.home = home.resolve()
        if not (self.home / "qsb2" / "__main__.py").is_file():
            raise WalletError(
                f"{self.home} is not a PQSB implementation checkout "
                "(expected qsb2/__main__.py). Clone https://github.com/EspressoSystems/PQSB "
                "and pass pqai-btc-everything/implementation-app via --pqsb or PQSB_HOME."
            )

    def run(self, args: list[str], *, echo: bool = False) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, "-m", "qsb2", *args]
        env = os.environ.copy()
        # The checkout on cwd must win over any other qsb2 on PYTHONPATH.
        env.pop("PYTHONPATH", None)
        proc = subprocess.Popen(
            cmd,
            cwd=self.home,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=None if echo else subprocess.PIPE,
            start_new_session=True,
            bufsize=1,
        )
        try:
            if echo:
                assert proc.stdout is not None
                chunks: list[str] = []
                for line in proc.stdout:
                    print(line, end="", flush=True)
                    chunks.append(line)
                return subprocess.CompletedProcess(cmd, proc.wait(), "".join(chunks), "")
            stdout, stderr = proc.communicate()
            return subprocess.CompletedProcess(cmd, proc.returncode or 0, stdout, stderr)
        except KeyboardInterrupt:
            _kill(proc)
            raise
        except Exception:
            _kill(proc)
            raise

    def solvers(self) -> list[Path]:
        directory = self.home / "solver"
        found: list[Path] = []
        for name in SOLVER_NAMES:
            for candidate in (directory / name, directory / f"{name}.exe"):
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    found.append(candidate)
                    break
        return found

    def verifier(self) -> Path | None:
        path = self.home / "verifier" / "target" / "release" / "qsb_verify"
        return path if path.is_file() and os.access(path, os.X_OK) else None

    def search_args(self, *, python: bool, solver: str | None) -> list[str]:
        if python and solver:
            raise WalletError("pass only one of --python and --solver")
        if python:
            return ["--python"]
        if solver:
            path = Path(solver)
            if not path.is_file():
                raise WalletError(f"solver not found: {solver}")
            return ["--solver", str(path)]
        found = self.solvers()
        if not found:
            return ["--python"]
        # PQSB skips search_cpu for Legacy when the CPU has SHA extensions,
        # because Python's hashlib is faster there. SegWit would still pick
        # that slower binary, so use Python in the same situation.
        if [path.name for path in found] == ["search_cpu"] and cpu_has_sha():
            return ["--python"]
        return []

    def describe_search(self, args: list[str]) -> str:
        if "--python" in args:
            why = "no compiled solver" if not self.solvers() else "CPU fallback"
            return f"Python hashlib on every core ({why})"
        if "--solver" in args:
            return Path(args[args.index("--solver") + 1]).name
        found = self.solvers()
        if not found:
            return "Python hashlib on every core"
        name = found[0].name
        kind = {
            "search": "NVIDIA GPU",
            "search_metal": "Apple GPU",
            "search_shani_cpu": "CPU with SHA extensions",
            "search_armsha_cpu": "CPU with ARM SHA-256",
            "search_cpu": "portable CPU",
        }.get(name, "solver")
        return f"{name} ({kind})"


def cpu_has_sha() -> bool:
    try:
        words = set(Path("/proc/cpuinfo").read_text().split())
    except OSError:
        return False
    return "sha_ni" in words or "sha2" in words


def resolve_pqsb(explicit: str | None, configured: str | None) -> PQSB:
    raw = explicit or os.environ.get("PQSB_HOME") or configured
    if not raw:
        raise WalletError(
            "no PQSB checkout. Clone https://github.com/EspressoSystems/PQSB yourself "
            "(it is not part of this repo), then set PQSB_HOME to "
            "pqai-btc-everything/implementation-app or pass --pqsb."
        )
    path = Path(raw).expanduser()
    if not path.is_dir():
        raise WalletError(f"PQSB path does not exist: {path}")
    if (path / "qsb2" / "__main__.py").is_file():
        return PQSB(path)
    nested = path / "pqai-btc-everything" / "implementation-app"
    if (nested / "qsb2" / "__main__.py").is_file():
        return PQSB(nested)
    raise WalletError(
        f"{path} is not a PQSB checkout. Point --pqsb at the repository root "
        "or at pqai-btc-everything/implementation-app."
    )


def _kill(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        proc.kill()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
