"""Security levels published by Espresso Systems for PQSB.

The figures are theirs (README and BENCHMARKS.md): classical forgery work in
bits, expected signing work, and expected time on the hardware they measured.
This wallet does not re-measure those machines. Times are expectations, not
a promise for one search.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SegwitLevel:
    level: int
    positions: int
    commitments: int
    pins: int
    lengths: str
    script_bytes: int
    signer_tries: str
    rtx_5090: str
    m3_gpu: str
    x86_4core: str

    @property
    def spend_vbytes_hint(self) -> int:
        # README: about 1,060 vB with 9 positions and about 1,076 vB with 8,
        # plus a few bytes for a larger output script. The hint is high enough
        # that a 1 sat/vB fee still clears PQSB's relay check.
        return 1093 if self.positions == 8 else 1077


@dataclass(frozen=True)
class LegacyLevel:
    level: int
    lengths: str
    openings: str
    scalars: str
    signer_tries: str
    rtx_5090: str
    m3_gpu: str
    x86_4core: str

    @property
    def spend_bytes_hint(self) -> int:
        # README: a spend is about 1,748 to 1,754 bytes. Pad so the fee rate
        # is not under 1 sat/vB after PQSB builds the real transaction.
        return 1800


SEGWIT: dict[int, SegwitLevel] = {
    row.level: row
    for row in (
        SegwitLevel(64, 9, 79, 4, "58, 8×59", 1985, "2^15.79", "under a second", "under a second", "under a second"),
        SegwitLevel(72, 9, 79, 4, "57, 8×59", 1985, "2^23.79", "under a second", "under a second", "under a second"),
        SegwitLevel(80, 9, 79, 4, "56, 8×59", 1985, "2^31.79", "under a second", "73 s", "88 s"),
        SegwitLevel(87, 8, 88, 6, "55, 7×59", 2176, "2^37.79", "59 s", "77 min", "94 min"),
        SegwitLevel(88, 9, 79, 4, "55, 8×59", 1985, "2^39.79", "4 min", "5.2 hours", "6.3 hours"),
        SegwitLevel(95, 8, 88, 6, "55, 58, 6×59", 2176, "2^45.79", "4.2 hours", "14 days", "17 days"),
    )
}

LEGACY: dict[int, LegacyLevel] = {
    row.level: row
    for row in (
        LegacyLevel(92, "57×4", "206; 4, 4, 4", "30, 37, 40, 43", "2^19.80", "under a second", "under a second", "under a second"),
        LegacyLevel(100, "56, 57, 57, 57", "206; 4, 4, 4", "30, 37, 40, 43", "2^26.11", "under a second", "1 s", "2 s"),
        LegacyLevel(108, "56, 56, 57, 57", "206; 4, 4, 4", "30, 37, 40, 43", "2^27.25", "under a second", "7 s", "11 s"),
        LegacyLevel(116, "56, 56, 56, 57", "206; 4, 4, 4", "30, 37, 40, 43", "2^28.05", "under a second", "14 s", "24 s"),
        LegacyLevel(124, "56×4", "206; 4, 4, 4", "30, 37, 40, 43", "2^28.71", "under a second", "24 s", "41 s"),
        LegacyLevel(132, "55, 56, 56, 56", "222; 4, 4, 4", "48, 26, 26, 27", "2^35.15", "9 s", "12 min", "20 min"),
        LegacyLevel(140, "56, 56, 55, 55", "230; 3, 4, 5", "28, 29, 30, 28", "2^41.27", "14 min", "17 hours", "28 hours"),
    )
}

# PQSB's own network spellings. "test" is testnet.
NETWORKS = {
    "regtest": "regtest",
    "test": "test",
    "testnet": "test",
    "signet": "signet",
    "main": "main",
    "mainnet": "main",
}

DISPLAY_NETWORK = {"regtest": "regtest", "test": "testnet", "signet": "signet", "main": "mainnet"}


def spend_size_hint(kind: str, level: int) -> int:
    if kind == "segwit":
        return SEGWIT[level].spend_vbytes_hint
    return LEGACY[level].spend_bytes_hint


def format_tables() -> str:
    lines = [
        "SegWit PQSB (P2WSH). Any node relays the spend. For real value, use 80 bits or more.",
        "level  pos  commit  pins  lengths of T     script   signer tries   RTX 5090        M3 GPU        4 x86 cores",
    ]
    for level in sorted(SEGWIT):
        row = SEGWIT[level]
        lines.append(
            f"{row.level:<5}  {row.positions:<3}  {row.commitments:<6}  {row.pins:<4}  {row.lengths:<16}  "
            f"{row.script_bytes:<7}  {row.signer_tries:<13}  {row.rtx_5090:<14}  {row.m3_gpu:<12}  {row.x86_4core}"
        )
    lines += [
        "",
        "Legacy PQSB (bare script, four components). Both transactions are nonstandard.",
        "They are not relayed. A miner has to accept them directly.",
        "level  lengths of T     openings       scalars          signer tries   RTX 5090        M3 GPU        4 x86 cores",
    ]
    for level in sorted(LEGACY):
        row = LEGACY[level]
        lines.append(
            f"{row.level:<5}  {row.lengths:<16}  {row.openings:<13}  {row.scalars:<15}  "
            f"{row.signer_tries:<13}  {row.rtx_5090:<14}  {row.m3_gpu:<12}  {row.x86_4core}"
        )
    lines += [
        "",
        "Signer tries are the expected number of trials. A single search can finish sooner",
        "or, about one time in twenty, take around three times as long. GPU times are for one",
        "RTX 5090 and a MacBook M3 GPU. The 4-core times are an Intel Xeon with SHA extensions.",
        "Source: Espresso Systems, Practical Quantum Safe Bitcoin (PQSB README and BENCHMARKS.md).",
    ]
    return "\n".join(lines)
