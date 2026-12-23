# Waltz: Three-Round Maliciously Secure Two-Party ML-DSA with the Exact FIPS 204 Law

This repository is the artifact of the paper *Waltz: Three-Round Maliciously Secure Two-Party ML-DSA with the Exact FIPS 204 Law* by Jipeng Zhang and Jiaheng Zhang.

Waltz is a C11 library for two-party ML-DSA (FIPS 204) signing between, for example, a phone and a server. It is maliciously secure without a trusted helper or dealer, runs in three online rounds, and outputs signatures that follow the exact hedged FIPS 204 law and pass the unmodified FIPS 204 verifier.

## Citation

```bibtex
@misc{ZZ26waltz,
  author       = {Jipeng Zhang and Jiaheng Zhang},
  title        = {{Waltz}: Three-Round Maliciously Secure Two-Party {ML-DSA} with the Exact {FIPS} 204 Law},
  howpublished = {Cryptology {ePrint} Archive},
  year         = {2026},
  note         = {ePrint ID to be added}
}
```

## Overview

C11 prototype library (`tpc`) for two-party ML-DSA (FIPS 204) signing across
ML-DSA-44, ML-DSA-65, and ML-DSA-87, backed by vendored `mldsa-native`.

## Requirements

- CMake >= 3.16
- GCC (C11)
- POSIX threads (`pthreads`)
- For the authenticated Boolean triple backend (`TPC_BUILD_TINYOT=ON`, the
  default): a C++20 compiler (GCC >= 10), OpenSSL >= 3.0 development headers,
  CMake >= 3.25, and network access at configure time to fetch the pinned
  emp-tool and emp-ot sources (see `third_party/README.md`), unless using the
  container image (which pre-fetches and SHA-256 verifies them during build)

## Quick Start

### Container Path (Docker)

The image in `repro/Dockerfile` is based on Ubuntu 24.04 pinned by digest and
pre-fetches the pinned `emp-tool` and `emp-ot` archives during `docker build`,
so building, testing, and running experiments inside the container require no
network access:

```bash
docker build -f repro/Dockerfile -t waltz .
docker run --rm waltz   # print this quick-start

# Build, run the fast test suite, and execute the smoke pipeline offline:
mkdir -p results
docker run --rm --network=none -v "$PWD/results:/artifact/results" waltz bash -c '
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Release &&
  cmake --build build -j4 &&
  ctest --test-dir build -LE slow -j4 --output-on-failure &&
  repro/run_all.sh --smoke
'
```

By default (`INSTALL_TEX=0`), TeX Live is omitted to keep the image compact;
`repro/gen_tables.py` still writes `results/tex/*.tex`, `results/tex/*.dat`,
and `results/paper-results.tex`, which can be compiled on any host with TeX
Live (`cd results && pdflatex -synctex=1 paper-results.tex`). To compile the
PDF inside the container, pass `--build-arg INSTALL_TEX=1` to `docker build`.

To verify end-to-end reproducibility from a clean `git archive HEAD` snapshot
(without `.git`), run:

```bash
repro/container_test.sh
```

### No-Container Path (Native Linux)

```bash
repro/setup.sh --check
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build -LE slow -j4 --output-on-failure   # fast default suite
ctest --test-dir build -L slow --output-on-failure        # full-scale slow suite
repro/run_all.sh --smoke                                  # minimal end-to-end sanity check
```

## Build Options

The default build type is `Release` (`-O3`). Useful CMake options:

| Option | Default | Description |
| --- | --- | --- |
| `TPC_BUILD_TESTS` | `ON` | Build and register CTest targets |
| `TPC_BUILD_BENCH` | `ON` | Build the benchmarks in `bench/` |
| `TPC_MARCH_NATIVE` | `ON` | Pass `-march=native` in Release builds |
| `TPC_USE_MLDSA_NATIVE_BACKEND` | `ON` | Enable native x86-64 AVX2/BMI2 or AArch64 NEON backend in `mldsa-native` |
| `TPC_SANITIZE` | `""` | Optional sanitizer list (e.g. `address,undefined`) |
| `TPC_BUILD_TINYOT` | `ON` | Build the authenticated Boolean triple backend (`tpc_tinyot`), its tests and `bench_tinyot` |

## Emulated WAN Profiles

The transport layer (`src/net.c`) includes an optional user-space link
emulator applied on the receive side for both TCP connections and the
in-process loopback pipe pair. Each directed link enforces propagation delay,
serialisation delay, and optional seeded normal jitter while preserving FIFO
delivery order and reporting exact wire and payload byte counters separately.
Three named profiles can be selected programmatically or through the
`TPC_NET_PROFILE` environment variable: `lan` (no emulation), `wan50` (25 ms
one-way delay and 400 Mbps in each direction), and `mobile` (50 ms one-way
delay, 50 Mbps uplink from client P0 to P1, and 200 Mbps downlink from P1 to
P0). Latency and throughput measurements collected with this emulator should
be labelled as **emulated WAN**.

## Online signing

`tpc_sign` (`src/tpc.h`) runs the three-round online phase between two
parties over a `tpc_net_t` transport and outputs a standard FIPS 204
signature:

1. Round 1 opens the authenticated Boolean shares of `w1` with a digest
   bound to `mu`; both parties derive `c~` and `c`.
2. Round 2 opens the masked comparison-gate inputs as public linear
   combinations of committed mask and key shares, checked with Galois-ring
   MACs before any use.
3. Each party looks up its share of every gate output, hashes them into a
   release key, and in round 3 sends its share of `z` encrypted under that
   key with a direction-specific tag. The keys agree exactly when both
   FIPS 204 norm tests pass.

Local completion computes the hint and checks the signature with the
unmodified FIPS 204 verification. Any failed check retires the pairing; an
attempt is recorded as consumed before its first byte is sent and is never
used again. A request may use `K` attempts; the first signature in index
order is output.

At `s = 64` signing requires an attached state log
(`tpc_party_set_state_file`), an append-only file of checksummed records:
consumed attempts, the number of preparation groups started, the lifetime
counters of the reject-rate monitor, and retirement. A record is synced
before the bytes it guards are sent. A signing request writes the monitor
counters with its consumed records, counting all `K` attempts as rejected,
and writes the true counters when it returns, so a request cut short by a
crash is never counted as better than it was. The log survives crashes; it
does not detect being replaced by an older copy of itself. A deployment
must keep it on storage that cannot be rolled back or bind it to a
monotonic counter of the platform.

Online bytes per party per attempt (payload; each round adds a 37-byte
frame header and 4 bytes per attempt record):

| | round 1 | round 2 | round 3 | total |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 800 | 2,336 | 2,960 | 6,096 |
| ML-DSA-65 | 800 | 3,552 | 3,696 | 8,048 |
| ML-DSA-87 | 1,056 | 4,352 | 5,168 | 10,576 |

**Preprocessing stand-in.** `src/dealer.h` is a trusted in-process dealer
that produces the per-attempt material of the preprocessing phase (nonce
shares, authenticated `w1` bits, committed masks, comparison tables) and the
key shares from an mldsa-native key. It knows all secrets and exists only
for tests and benchmarks; it is not a secure preprocessing protocol.

## Two-party preprocessing and key generation

`src/offline/offline.h` (library `tpc_offline`, built with
`TPC_BUILD_TINYOT`) implements the full malicious-secure two-party key
generation and offline preprocessing protocol on the authenticated Boolean
backend (`tpc_tinyot` and `tpc_gmw`):

- **Distributed key generation (`tpc_off_keygen`).** Draws `rho` from a
  public coin, evaluates the key-generation circuit (`c_kg_keygen`) with
  batched rejection sampling and range flags on `P1`'s `Z_q` shares,
  commits to the secret shares modulo `2^n` (over `GR(2^n, 8)`) and modulo
  `q` (over `Z_q`) with subset-sum consistency proofs bound to the exact
  circuit wires, and performs a bound opening of `t^i = A s1^i + s2^i mod q`
  to derive `(pk, t0, tr)`.
- **Circuit evaluation per group (`tpc_off_prepare_group`).** Prepares
  attempts in groups (default 3 / 2 / 2 attempts for ML-DSA-44/65/87 at
  `s = 64` so each bucketing batch has at least `2^20` triples with bucket
  size 4): generates the AND triples once for the whole group, evaluates
  `z_coeff_nogate` and `w_coeff_nogate` with the malicious GMW evaluator
  (delivering `y0` to `P0` only, keeping `w1`, `alpha`, `K` and the range
  flags authenticated), and opens all range flags of the group (`flag(R)`,
  `flag(w^0)`, `flag(n^1)`) in a single checked opening before proceeding.
- **Commitments.** Mask shares and key shares are committed over the Galois
  ring `GR(2^n, 8)` by subspace VOLE from GGM trees (9 repetitions), and
  linked directly to the circuit's mask input wires by 68 masked subset
  sums proven in zero knowledge.
- **Table gates.** Per gate, the comparison table strings
  `sigma^i[x]` with `sigma^0[x] xor sigma^1[x] = F[x] Delta*` are built from
  authenticated bits: one-hot vectors of the high and low parts of `alpha`
  (GMW ANDs on the group's triple pool), 27 row triples per gate from
  correlated OTs, a check of every row keyed by `Delta*` over GF(2^68)
  whose results are compared through a 256-bit hash and an equality test,
  a random permutation of the rows, and a combination of 16 data rows into
  the table by a [27, 16, 6] binary code. Every failed check aborts and
  retires the pairing; batches are sequential.
- **Group limit.** A pairing starts at most `2^16` preparation groups
  (`TPC_MAX_PREP_GROUPS`), the lifetime the statistical error budget is
  computed for. Each party counts a group, and writes the count to its
  state log when one is attached, before the group sends its first byte.
  A request for a further group sends nothing and retires the pairing.

The dealer stand-in (`src/offline/standin.h`) remains only as a test option
for unit and fault-injection harnesses that inspect plaintext circuit
values.

## Tests and benchmark

The default CTest suite runs fast configurations covering every protocol path
and assertion; full-scale variants are registered with the CTest label `slow`:

```bash
ctest --test-dir build -LE slow -j4 --output-on-failure   # fast default suite
ctest --test-dir build -L slow --output-on-failure        # full-scale slow tests
```

- `test_online [--full] [n44] [n65_87]`: `n44` signatures at ML-DSA-44
  (default 40; `--full` 1,000), `n65_87` at ML-DSA-65 and ML-DSA-87
  (default 15; `--full` 100), plus `K = 4` at ML-DSA-44 (default 8;
  `--full` 20), all checked with mldsa-native's verification; rounds and
  per-round bytes checked against the table above.
- `test_attacks`: a deviating party. Out-of-range nonce share caught by the
  range flags (and the nonce hole it causes when the flags are skipped);
  tampered round 1 and round 2 openings abort; a wrong round 3 tag gives
  "rejected", never a signature; a consumed attempt is never reused.
- `bench_online [-l 44|65|87|all] [-n signatures] [-K attempts] [-t pipe|tcp] [-c out.csv]`:
  two parties in two threads over pipes or TCP loopback; online time and
  bytes per attempt and per signature (dealer time excluded).
- `test_tinyot_comm [--full] [log2_n]`: communication and correctness of
  authenticated triple generation at `s = 40` and `s = 64` (default
  `2^17` triples; `--full` `2^20` triples).
- `test_offline_units [44 65 87]`: GF(2^68) and GF(2^128) arithmetic, the
  distance of the code, the `s = 64` `2^20` triple-batch floor, the
  lifetime limit of `2^16` preparation groups, and for one two-party
  attempt per level every table string and every commitment against the
  circuit values.
- `test_offline [--full] [level] [signatures] [attempts per group]`: online
  signing on two-party preprocessed attempts; every outcome equal to
  direct FIPS 204 signing on the same nonce (default 2 signatures at
  ML-DSA-44 with `A = 3` and `s = 64`; `--full` 50 signatures).
- `test_offline_cheat [--full] [level]`: each check of the preprocessing
  against a deviating party (row products, keyed row check, hashed check
  value, opened rows, one-hot ANDs, commitment corrections, committed value,
  subset-sum openings and proofs), both parties as deviator; the honest
  party aborts and the pairing is retired (default `s = 40` with minimum
  triple batch; `--full` `s = 64` with `2^16` batch).
- `test_e2e [--full] [signatures]`: full end-to-end ML-DSA-44 test with
  distributed key generation (`C_kg`), real offline circuit evaluation,
  range-flag checked opening, commitments, table gates, and online signing
  (default 1 signature at `s = 64` with `A = 3` and test-only small
  keygen/cheat triple batches; `--full` 20 signatures with the production
  `2^20` batch floor on keygen), all verified by mldsa-native, plus a
  cheating test where `P1` inputs an out-of-range nonce share
  (`R = q + 5000`) and the group aborts at the flag check.
- `test_crosshost` (`TPC_CROSSHOST_FULL=1` for `--full` / `test_crosshost_full`):
  two-process loopback integration checks for `bench_sign` and
  `bench_offline` (exact byte-count agreement, per-party CPU time, and
  parameter-mismatch abort).
- `bench_offline [-l 44|65|87|all] [-s 40|64|both] [-n groups] [-A attempts] [-b log2 batch] [-c out.csv] [-S]`:
  per-attempt offline bytes and time split per phase across all levels at
  `s = 64` (groups 3 / 2 / 2) and `s = 40` (groups 2 / 2 / 2), compared
  against the cost model (`-S` selects the dealer stand-in test mode).
- `bench_sign [-l 44|65|87] [-s 64|40] [-p lan|wan50|mobile] [-M msgs] [-K attempts] [-T] [-D] [--fips-only] [-c rows.csv] [-S summary.csv]`:
  two parties as separate OS processes over TCP (or threads with `-T`)
  running the full malicious offline path (or seeded dealer with `-D`)
  followed by online signing of `M` messages with `K` parallel attempts
  under the selected WAN profile, emitting per-signature CSV rows, a
  median/p95/mean summary, and the single-party FIPS 204 `mldsa-native`
  baseline on the same machine.

## Reproduction Pipeline (`repro/`)

**Triptych has no public implementation. Its numbers are recomputed from the formulas published in its paper (communication per triple, bucket size, and optional edaBit accounting via `baselines/triptych/cost_model.py`), priced both at its assumed 0.2 bits/COT and at our measured Ferret COT cost. Trilithium, Mithril, and Pebble rows in `baselines/quoted.csv` are quoted from their papers.**

```bash
repro/setup.sh --check          # check toolchain and TeX prerequisites
repro/run_all.sh --quick        # ML-DSA-44, lan & wan50, ~10 min, no root
repro/run_all.sh --full         # 44/65/87, s=64 & 40, lan/wan50/mobile, >=1,000 sigs/pt
repro/run_all.sh --tex-only     # regenerate LaTeX tables and PDF from existing CSVs
repro/anon_check.sh             # verify artifact anonymity and self-containment
```

Individual experiment scripts live in `repro/exp_*.sh` (`verify`, `fips`,
`sign`, `online`, `offline`, `triptych`, `wan`) and can be selected via
`--only <group1,group2>`. Outputs are written to `results/csv/`,
`results/tex/`, `results/paper-results.tex` (compiled to
`results/paper-results.pdf` when `pdflatex` is available), and
`results/check_report.md`.

## Layout

- `src/` — Core `tpc` static library: `params`, `poly`, `net`, `prg`, `bshare`; FIPS 204 helpers (`fips204`), random oracles (`oracle`), party state and online signing (`tpc.h`, `party.c`, `sign.c`), trusted dealer (`dealer`), two-thread driver (`runner`)
- `src/bool/` — Authenticated Boolean bits, AND triples (`tpc_tinyot`, C API in `tinyot.h`, C++20 implementation on emp-ot Ferret correlated OT), and malicious-secure GMW circuit evaluator (`tpc_gmw`, `gmw.h`, `gmw.c`)
- `tests/` — Unit, FIPS 204 sanity, WAN emulation, end-to-end and deviating-party tests; triple correctness, cheating and communication tests
- `src/offline/` — Two-party preprocessing and key generation: circuit evaluation (`circuit.c`), distributed key generation (`keygen.c`), table gates (`table.c`), Galois-ring commitments (`grcom.c`), subset-sum consistency proofs (`link.c`), session, coins and checked openings (`session.c`), attempt assembly (`prep.c`), circuit stand-in for tests (`standin.c`)
- `bench/` — `bench_online` (online signing), `bench_tinyot` (triple communication and throughput), `bench_offline` (preprocessing bytes and time)
- `tools/bounds/` — Interval-arithmetic verification of every statistical bound, including the reject-rate monitor's lifetime false-alarm probability
- `tools/calib/` — Per-key FIPS 204 rejection statistics (`reject_stats`, optional CMake target; `--selftest` checks byte-identical signatures against `mldsa-native`) and their analysis (`analyze.py`), used to calibrate the reject-rate monitor
- `third_party/mldsa-native/` — Vendored `mldsa-native` (see `third_party/README.md`)
- `cmake/` — Cross-compilation toolchain files

## Authenticated Boolean Triples

`src/bool/tinyot.h` exposes a C API for two-party authenticated bits and AND
triples with malicious security: TinyOT with bucketed sacrifice and combining
(IACR ePrint 2015/901) over Ferret silent correlated OT. Shares carry
BDOZ-style MACs and keys over GF(2^128). Two optimisations keep the
communication at

    4 B^2 + 4 B (B - 1) + 2 (B - 1) + 6 B^2 c_cot   bits per triple (both directions),

with bucket size B and Ferret cost c_cot per correlated OT: the correlated OT
that authenticates the first factor also serves as the random OT of the
multiplication, and the sacrifice equations are checked against zero by one
random linear combination of MAC relations instead of being opened. The
bucket size is the smallest one whose combinatorial failure bound is at most
2^-s (B = 3 for s = 40 and B = 4 for s = 64 at n >= 2^20).

```bash
./build/bench_tinyot 20      # n = 2^20 triples at s = 40 and s = 64
```

The benchmark runs both parties as threads over TCP on the loopback
interface and prints bits per triple (both directions), the measured Ferret
cost per correlated OT, and triples per second.

## License

Apache License 2.0 (see `LICENSE`). Third-party licenses are documented in `third_party/README.md`.
