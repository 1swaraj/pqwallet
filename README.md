# pqwallet

> [!WARNING]
> **WIP: unaudited, experimental, not safe for real funds.** This wallet is a work in progress. Neither it nor the PQSB tools it calls have been audited. A bug in a script, in key generation, or in handling a lock can lose coins permanently. Use regtest, or test amounts you can afford to lose.

A passphrase-protected post-quantum Bitcoin wallet built on Espresso Systems' PQSB.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: WIP](https://img.shields.io/badge/status-WIP-yellow.svg)](#security)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Network: regtest default](https://img.shields.io/badge/network-regtest%20default-lightgrey.svg)](#quick-start)

<p align="center">
  <img src="docs/social-preview.png" alt="pqwallet — post-quantum Bitcoin wallet on PQSB" width="840">
</p>

## What it is

A passphrase-protected wallet for **Practical Quantum Safe Bitcoin** (PQSB), the hash-based one-time lock from [Espresso Systems](https://github.com/EspressoSystems/PQSB).

PQSB spends bitcoin with hash-based one-time signatures plus a signing search, and it does not change the Bitcoin protocol. A SegWit v0 / P2WSH lock relays like any other standard spend. A Legacy lock is a bare script: both of its transactions are nonstandard and have to be given to a miner directly. This wallet does not reimplement that cryptography. It encrypts the secrets, refuses a second spend, and runs the PQSB tools from a checkout you clone yourself.

**Experimental and unaudited. Lock only amounts you can afford to lose.**

## License

PQSB has no `LICENSE` file. GitHub reports the repository license as null, and [issue #3](https://github.com/EspressoSystems/PQSB/issues/3) asks the authors to add one. Until they do, default copyright applies: the code may be read, and it may not be copied or redistributed.

This repository therefore does not vendor PQSB and does not add it as a git submodule. Either of those would republish Espresso Systems' work. `pqwallet` is a wrapper: it runs `python3 -m qsb2` inside a checkout you obtain from upstream. The code in this repository is original and is released under the [MIT License](LICENSE). That license covers this repository only. It does not, and cannot, license PQSB. If Espresso Systems publish a license, vendoring or a submodule can be reconsidered. Until then, keep their tree separate and point this wallet at it with `PQSB_HOME` or `--pqsb`.

MIT is the right license for our code because we do not incorporate their source, so there is no upstream license to pass on. MIT is also the terms downstream developers asked for, in that same issue, for wrappers that shell out to a user-cloned checkout.

## Security

This is experimental software. Nothing here, and nothing in the PQSB demo it calls, has been audited.

* A mistake in a script, in key generation, or in handling the lock can destroy the coins.
* The forgery figures are Espresso Systems' security arguments. Their Lean proofs check the paper's mathematics, not these scripts. See `docs/security.md` in the PQSB checkout.
* A lock is spent **once**. A second, different spend publishes more openings and the published bound no longer applies. This wallet refuses a second spend, including from a restored pre-spend backup on the same machine. A copy of that backup on a different machine, where the spent registry is absent, can still sign. After you spend, delete pre-spend backups.
* Secrets are encrypted at rest (scrypt + AES-256-GCM). They exist as plaintext `lock.json` only while a command is running, and that file is overwritten and removed when the command finishes. The passphrase is never taken as a command-line argument.
* SegWit hides the script behind the address until the spend. Legacy reveals the script as soon as you fund it, because the script is the output.
* For coins you care about, use SegWit at **80 bits or more**. Level 64 is for a first try on regtest.
* Mainnet requires `--i-accept-unaudited-mainnet`. The wallet prints a warning and will not create, fund, spend, or broadcast on mainnet without it. Mainnet also requires PQSB's consensus verifier to be built.

Run the regtest flow below before you lock anything else.

## Levels

A level is classical forgery work in bits: someone who already has the openings from one spend succeeds with probability at most about 2^(−level) per try. "Signer tries" is the expected number of trials to find a spend. One search often finishes sooner, and about one in twenty takes around three times as long. These figures are Espresso Systems' measurements and estimates (PQSB `README.md` and `BENCHMARKS.md`), not a new benchmark from this wallet. `pqwallet levels` prints the same table. `pqwallet levels --measure` times the SegWit search on your machine.

Computation is separate from the Bitcoin fee. A SegWit spend is about 1,060 vB (about 1,076 vB at levels 87 and 95). A Legacy spend is about 1,750 bytes, and the funding output itself is about 10 KB.

### SegWit PQSB (P2WSH with pins)

Any node relays the spend. Six levels, 64 to 95 bits.

| level | positions | commitments | pins | lengths of T | script bytes | signer tries | RTX 5090 | MacBook M3 GPU | 4 x86 cores |
|---|---|---|---|---|---|---|---|---|---|
| 64 | 9 | 79 | 4 | 58, 8×59 | 1,985 | 2^15.79 | under a second | under a second | under a second |
| 72 | 9 | 79 | 4 | 57, 8×59 | 1,985 | 2^23.79 | under a second | under a second | under a second |
| 80 | 9 | 79 | 4 | 56, 8×59 | 1,985 | 2^31.79 | under a second | 73 s | 88 s |
| 87 | 8 | 88 | 6 | 55, 7×59 | 2,176 | 2^37.79 | 59 s | 77 min | 94 min |
| 88 | 9 | 79 | 4 | 55, 8×59 | 1,985 | 2^39.79 | 4 min | 5.2 hours | 6.3 hours |
| 95 | 8 | 88 | 6 | 55, 58, 6×59 | 2,176 | 2^45.79 | 4.2 hours | 14 days | 17 days |

The README in PQSB gives about one second on an RTX 5090 at 80 bits, and about 72 seconds on an M3 GPU. The 4-core column is an Intel Xeon with SHA extensions. The paper reports a mainnet spend at 80 bits in block 978,456, at 88 bits in block 978,542, and at 91 bits in block 978,653.

### Legacy PQSB (four components)

Both transactions are nonstandard. Seven levels, 92 to 140 bits.

| level | lengths of T | list, openings | scalars | signer tries | RTX 5090 | MacBook M3 GPU | 4 x86 cores |
|---|---|---|---|---|---|---|---|
| 92 | 57×4 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^19.80 | under a second | under a second | under a second |
| 100 | 56, 57, 57, 57 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^26.11 | under a second | 1 s | 2 s |
| 108 | 56, 56, 57, 57 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^27.25 | under a second | 7 s | 11 s |
| 116 | 56, 56, 56, 57 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^28.05 | under a second | 14 s | 24 s |
| 124 | 56×4 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^28.71 | under a second | 24 s | 41 s |
| 132 | 55, 56, 56, 56 | 222; 4, 4, 4 | 48, 26, 26, 27 | 2^35.15 | 9 s | 12 min | 20 min |
| 140 | 56, 56, 55, 55 | 230; 3, 4, 5 | 28, 29, 30, 28 | 2^41.27 | 14 min | 17 hours | 28 hours |

The paper reports a mainnet spend at 124 bits in block 978,560, mined by a pool that accepted the nonstandard transactions.

## Quick start

You need Python 3.11 or later (3.12 if you want to match PQSB), `git`, a C++ compiler, and Bitcoin Core for regtest. The wallet itself depends only on `cryptography`.

```sh
git clone https://github.com/1swaraj/pqwallet.git
cd pqwallet
python3 -m pip install -e .

# PQSB stays a separate checkout. This repository does not contain it.
git clone https://github.com/EspressoSystems/PQSB.git "$HOME/src/PQSB"
cd "$HOME/src/PQSB/pqai-btc-everything/implementation-app"
solver/build.sh                          # CPU solver; CUDA if nvcc is present; Metal on Apple silicon
(cd verifier && cargo build --release)   # Bitcoin Core consensus check; required for mainnet
export PQSB_HOME=$PWD
cd -                                     # back to the pqwallet checkout
export BITCOIN_BIN=/path/to/bitcoin/bin  # directory that contains bitcoind
```

The solver PQSB will use, in order: `search` (NVIDIA), `search_metal` (Apple GPU), `search_armsha_cpu` or `search_shani_cpu` (CPU with SHA-256 instructions), then `search_cpu`. If none of those exist, or the only binary is the portable CPU build on a CPU that already has SHA extensions, this wallet asks PQSB to search in Python. `pqwallet doctor` names the one that will run.

Regtest, which is the default network:

```sh
pqwallet regtest up
pqwallet create demo --kind segwit --level 64
pqwallet fund demo --amount 100000          # pays from the regtest wallet and mines a block
pqwallet status demo
pqwallet spend demo --to "$(pqwallet regtest address)" --fee-rate 2
pqwallet broadcast demo                      # standard relay on the local node
pqwallet regtest mine 1
pqwallet status demo                         # spend confirmations: 1
```

The create command asks for a passphrase twice. A script can set `PQWALLET_PASSPHRASE` instead. That variable is visible to other users on a shared machine, so prefer the prompt when anyone else can see the process environment.

`artifacts/regtest-demo.txt` is a transcript of this flow, plus a Legacy level-92 spend, run against PQSB commit `d021ad902931f606430276268941856df11f1415`. On that machine both searches used `search_shani_cpu`. SegWit level 64 finished in under a second, Bitcoin Core's consensus library accepted it, the regtest mempool accepted it, and it confirmed in the next block. Legacy level 92 finished in 0.1 s, the mempool refused it as `scriptsig-size`, and `broadcast --mine` included it with `generateblock`. A second spend of each lock was refused, including after restoring a pre-spend backup.

Reproduce it with Bitcoin Core and a PQSB checkout on `PQSB_HOME` and `BITCOIN_BIN`:

```sh
python3 scripts/regtest_demo.py
python3 -m unittest tests.test_unit
```

## Commands

| command | what it does |
|---|---|
| `doctor` | PQSB checkout, solver, verifier, regtest node |
| `levels` | the tables above; `--measure` times this machine |
| `create NAME --kind segwit\|legacy --level N` | new one-time lock. Network defaults to regtest |
| `address NAME` | recompute a SegWit address from the encrypted vault |
| `status NAME` | local record, balance, and spend confirmations |
| `fund NAME` | on regtest, pay the lock from the local wallet. Elsewhere, `--hex-file` records a funding transaction you already have |
| `spend NAME --to ADDRESS` | signing search. Fee defaults to 2 sat/vB |
| `broadcast NAME` | relay a SegWit spend. For Legacy, print the raw transaction and the miner path |
| `backup` / `restore` | one encrypted file. Restore will not overwrite a lock, and will not re-enable a spent one |
| `regtest up\|down\|mine\|address` | a private bitcoind with a wallet of play coins |
| `ui` | read-only page on 127.0.0.1. It cannot spend and it never asks for the passphrase |

Networks: `regtest` (default), `testnet`, `signet`, `mainnet`. Testnet and signet share Bitcoin's `tb` address prefix. Mainnet example:

```sh
pqwallet create small --kind segwit --level 80 --network mainnet --i-accept-unaudited-mainnet
```

That still prints the unaudited-software warning. Build `verifier/` first or the command stops before it writes a lock.

### Spending

SegWit: the spend is standard P2WSH. `broadcast` sends it with the local regtest node, or, on testnet, signet, and mainnet, posts it to the public mempool.space relay. Any node can propagate it. Confirm with `regtest mine` locally, or wait for a block.

Legacy: there is no address. `fund` on regtest builds the bare-script funding transaction with PQSB, signs it with the regtest wallet, and includes it with `generateblock`, because a normal mempool will not take it. `broadcast` prints the raw spend and does not relay it. Give the funding transaction, then the spend, to a miner that accepts nonstandard transactions. [MARA Slipstream](https://slipstream.mara.com/) is one public path. The miner still has to choose to include them. On regtest only, `broadcast NAME --mine` submits the raw spend with `generateblock`. That is not how mainnet, testnet, or signet work.

### Files

Each lock lives in `~/.pqwallet/locks/<name>/` (override with `--home` or `PQWALLET_HOME`):

* `vault.pqw` — encrypted secrets, mode 600. This is what you back up.
* `meta.json` — kind, level, network, address. No secrets.
* `funding.hex`, `spend.hex` — the transactions. The spend is mode 600 until you broadcast it, because it contains the openings.
* `script.hex` — Legacy only. The script is the output, so it has to be visible to fund.

`~/.pqwallet/spent-registry.json` records spent locks by script hash, outside the vault, so restoring an older backup on this machine does not make the lock spendable again.

## Credit

Practical Quantum Safe Bitcoin is by Espresso Systems (December 2026): the paper *Practical Quantum Safe Bitcoin*, the implementation under `pqai-btc-everything/implementation-app`, the benchmarks, and the Lean formalization. This wallet was written against commit `d021ad902931f606430276268941856df11f1415` of <https://github.com/EspressoSystems/PQSB>. The signature scheme, the scripts, the solvers, and the security arguments are theirs.

## Limits

* Nothing here is audited. Mainnet is refused unless you pass `--i-accept-unaudited-mainnet`, and it still requires PQSB's consensus verifier.
* The regtest flow in `artifacts/regtest-demo.txt` is what was run end to end. Testnet, signet, and mainnet relay through mempool.space is implemented and was not exercised on the live network.
* The recorded regtest spends used the CPU solver with SHA extensions. `pqwallet doctor` will name an NVIDIA or Apple GPU solver when PQSB's build has produced one.
* A pre-spend backup copied to another machine can still sign. The spent registry stays on this machine. Delete pre-spend backups after you spend.
* `pqwallet ui` only lists locks. Spending stays on the command line, so the passphrase is never typed into a browser.
