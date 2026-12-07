"""On-disk layout: one directory per lock, plus a spent-lock registry.

The registry lives outside the vault file on purpose. Restoring an older
backup of the vault must not make a spent lock spendable again on this machine.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .errors import WalletError

NAME_OK = __import__("re").compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_name(name: str) -> str:
    if not NAME_OK.fullmatch(name or ""):
        raise WalletError("lock name must be 1–64 characters: letters, digits, underscore, hyphen")
    return name


def shred(path: Path) -> None:
    """Overwrite a regular file, then delete it. Symlinks are unlinked only."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        path.unlink()
        return
    if not stat.S_ISREG(info.st_mode):
        return
    size = max(info.st_size, 4096)
    fd = os.open(path, os.O_WRONLY)
    try:
        left = size
        while left:
            chunk = os.urandom(min(left, 65536))
            os.write(fd, chunk)
            left -= len(chunk)
        os.fsync(fd)
    finally:
        os.close(fd)
    path.unlink()


def shred_tree(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        shred(path)
        return
    for child in sorted(path.rglob("*"), reverse=True):
        if child.is_file() or child.is_symlink():
            shred(child)
    shutil.rmtree(path, ignore_errors=True)


def atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        os.write(fd, data)
        os.fsync(fd)
        os.fchmod(fd, mode)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.exists(tmp):
            shred(Path(tmp))


class Home:
    def __init__(self, path: Path):
        self.path = path.expanduser().resolve()

    def ensure(self) -> None:
        self.path.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path, 0o700)
        self.locks_root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.locks_root, 0o700)

    @property
    def locks_root(self) -> Path:
        return self.path / "locks"

    @property
    def config_path(self) -> Path:
        return self.path / "config.json"

    @property
    def registry_path(self) -> Path:
        return self.path / "spent-registry.json"

    @property
    def regtest_data(self) -> Path:
        return self.path / "regtest-data"

    @property
    def regtest_pid(self) -> Path:
        return self.path / "regtest.pid"

    @property
    def regtest_log(self) -> Path:
        return self.path / "regtest.log"

    def config(self) -> dict:
        if not self.config_path.is_file():
            return {}
        return json.loads(self.config_path.read_text())

    def write_config(self, config: dict) -> None:
        self.ensure()
        atomic_write(self.config_path, json.dumps(config, indent=2).encode() + b"\n", 0o600)

    def lock(self, name: str) -> LockDir:
        return LockDir(self, check_name(name))

    def iter_locks(self) -> list[LockDir]:
        if not self.locks_root.is_dir():
            return []
        found = []
        for child in sorted(self.locks_root.iterdir()):
            if child.is_dir() and (child / "meta.json").is_file():
                found.append(LockDir(self, child.name))
        return found

    def registry(self) -> dict:
        if not self.registry_path.is_file():
            return {"version": 1, "spent": {}}
        data = json.loads(self.registry_path.read_text())
        data.setdefault("spent", {})
        return data

    def spent_record(self, script_sha256: str) -> dict | None:
        return self.registry().get("spent", {}).get(script_sha256)

    def mark_spent(self, script_sha256: str, record: dict) -> None:
        data = self.registry()
        data["version"] = 1
        data["spent"][script_sha256] = record
        atomic_write(self.registry_path, json.dumps(data, indent=2).encode() + b"\n", 0o600)


class LockDir:
    def __init__(self, home: Home, name: str):
        self.home = home
        self.name = name
        self.root = home.locks_root / name

    @property
    def vault_path(self) -> Path:
        return self.root / "vault.pqw"

    @property
    def meta_path(self) -> Path:
        return self.root / "meta.json"

    @property
    def funding_path(self) -> Path:
        return self.root / "funding.hex"

    @property
    def spend_path(self) -> Path:
        return self.root / "spend.hex"

    @property
    def script_path(self) -> Path:
        return self.root / "script.hex"

    @property
    def runtime_lock(self) -> Path:
        return self.root / "lock.json"

    def exists(self) -> bool:
        return self.vault_path.is_file()

    def read_meta(self) -> dict:
        if not self.meta_path.is_file():
            raise WalletError(f"no lock named {self.name}")
        return json.loads(self.meta_path.read_text())

    def write_meta(self, meta: dict) -> None:
        atomic_write(self.meta_path, json.dumps(meta, indent=2).encode() + b"\n", 0o644)

    def read_vault(self) -> bytes:
        if not self.vault_path.is_file():
            raise WalletError(f"no lock named {self.name}")
        return self.vault_path.read_bytes()

    def write_vault(self, blob: bytes) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        atomic_write(self.vault_path, blob, 0o600)

    def clear_runtime_secrets(self) -> None:
        shred(self.runtime_lock)
        shred(self.root / "lock.spend.hex")
        shred(self.root / "lock.json.signing.lock")
        shred_tree(Path(str(self.runtime_lock) + ".jobs"))
