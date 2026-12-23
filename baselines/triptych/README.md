# Triptych Two-Party (`n = 2`) Communication Cost Model

Self-contained Python 3 script (`cost_model.py`) that recomputes the two-party
(`n = 2`, evaluator `P1` and garbler `P2`) offline and online communication of
the Triptych threshold ML-DSA signing protocol across ML-DSA-44, ML-DSA-65, and
ML-DSA-87.

## Source Formulas

All base formulas and circuit parameters are taken directly from:

- *Triptych: Scalable Threshold ML-DSA with Low Online Communication*
  (IACR ePrint 2026/3084): Appendix 8.1 (communication formulas), Tables 2–7
  (gate counts, ML-DSA parameters, reported communication, expected attempts),
  and Figures 7, 8, 11, and 12 (offline/online protocol steps and breakdowns).

For scaling beyond the paper's `s = 40` baseline and for optional edaBit
accounting:

- Two-stage TinyOT cut-and-choose bucketing: IACR ePrint 2015/901 and
  IACR ePrint 2017/214.
- Cut-and-choose edaBit / daBit communication estimates: IACR ePrint 2020/338
  (Figures 3–5 and Section 6.1) and IACR ePrint 2019/207.

## Model Summary

For `n = 2` parties (`g = n - 1 = 1` garbler), computational security
`lambda = 128` bits, statistical security `s` bits (`d_mac = 2s` bits per
checked-opening digest), and correlated OT cost `c_COT` bits (default `0.2`
bits/COT via Ferret):

1. **TinyOT bucket size `B`**:
   - `--bucket-rule exact` (default): smallest integer `B >= 2` such that the
     exact two-stage cut-and-choose union bound `P_sac + P_comb <= 2^(-s)` for
     batch size `N` (default `N = 2^20`) with `C = B` check openings. This
     yields `B = 3` at `s = 40` and `B = 4` at `s = 64`.
   - `--bucket-rule simple`: conservative asymptotic bound
     `B = 1 + ceil(s / log2(N))`, which yields `B = 3` at `(s = 40, N = 2^20)`
     and `B = 5` at `(s = 64, N = 2^20)` (or `B = 4` for `N >= 2^22`).
   - Authenticated Boolean triple cost at `n = 2` (both directions):
     `(8 + 6 * c_COT) * B^2 - 2B - 2` bits/triple (`74.8` bits at `B = 3`,
     `137.2` bits at `B = 4`, `218.0` bits at `B = 5`).

2. **Offline categories per attempt** (bytes summed over both directions,
   decimal MB = `10^6` B):
   - **Prep**: `(G1 + G2)` Boolean triples plus random authenticated bits
     (`(n_z + n_w) + 2(n_z + n_w)(b + 1) + G2`, at `2 * c_COT` bits each).
   - **Open** (Phase 1, Step 2): checked opening of `delta_w`.
   - **GMW** (Phase 1, Step 3): GMW evaluation of `C_pre` (`G1` ANDs, depth `D1`).
   - **Garble** (Phase 2, Step 4): WRK garbling of `C_post` (`G2` ANDs) and
     offline shared inputs.
   - **edaBits** (optional, off by default to match Table 6 of ePrint
     2026/3084): when `--charge-edabits` is passed, adds expected per-attempt
     edaBits from Figure 7 and Table 4 (`5,734.4` for ML-DSA-44, `8,362.7` for
     ML-DSA-65, `10,956.8` for ML-DSA-87) priced by
     `edabit_bytes(level, s, B, cot_bits)` (scaling with parameter-set width
     mix, statistical security `s`, bucket size `B`, and `cot_bits`; `~1,160`
     B/edaBit for ML-DSA-44 at `s = 64, B = 4, 0.2` b/COT and `~624` B/edaBit
     at `s = 40, B = 3, 0.2` b/COT), or a flat price when `--edabit-bytes` is
     given. Pass `--our-offline-mb` to compute the break-even per-edaBit price.
   - One-time correlated-OT setup (`247.5 KB` per ordered pair, `495 KB` at
     `n = 2`) is reported separately and excluded from the per-attempt total.

3. **Online communication per attempt** (4 rounds, conditional on `r = 1` by
   default; pass `--reject` for `r = 0`):
   - **Round 1** (`P1 <-> P2`): checked opening of `w1`.
   - **Round 2** (`P1 <-> P2`): checked opening of `(delta_H, epsilon)`.
   - **Round 3** (`P2 -> P1`): active public-input labels plus encrypted share
     of `z` and MAC digest.
   - **Round 4** (`P1 -> P2`): 16-byte output string plus `z` (omitted when
     `r = 0`).

## Usage

```bash
# Paper baseline (s = 40, all levels, edaBits excluded)
python3 baselines/triptych/cost_model.py -s 40

# Scaled to s = 64 (exact bucketing B = 4 at N = 2^20)
python3 baselines/triptych/cost_model.py -s 64

# Compare conservative simplified bucketing (B = 5 at N = 2^20)
python3 baselines/triptych/cost_model.py -s 64 --bucket-rule simple

# Include edaBit generation cost (derived per level/s/B/COT, or flat override)
python3 baselines/triptych/cost_model.py -s 64 --charge-edabits
python3 baselines/triptych/cost_model.py -s 64 --charge-edabits --edabit-bytes 1160

# Compute break-even edaBit price against target offline MB per attempt
python3 baselines/triptych/cost_model.py -s 64 --charge-edabits --our-offline-mb 44=11.07,65=16.01,87=18.59

# Machine-readable JSON for a single parameter set
python3 baselines/triptych/cost_model.py --level 44 -s 64 --json
```

## Verification

Run the test suite directly or via CTest:

```bash
python3 tests/test_triptych_model.py
```
