# Offline Boolean Circuits for Two-Party ML-DSA

Pure Python 3 (standard library only) gate-level Boolean circuit synthesizer,
Bristol Fashion netlist exporter, functional verifier against FIPS 204
arithmetic, and mechanical deviation checker for the offline preprocessing and
key-generation circuits of two-party ML-DSA signing across ML-DSA-44,
ML-DSA-65, and ML-DSA-87.

## Layout

- `params.py` — ML-DSA-44/65/87 parameters (`q = 8380417 = 2^23 - 2^13 + 1`,
  `N = 256`) and reference FIPS 204 arithmetic (`Decompose`, `HighBits`,
  `LowBits`, threshold/direction, comparison-table decomposition).
- `builder.py` — Gate-level circuit builder (`XOR`, `AND`, `INV`) with constant
  folding, owner/receiver port tags (`P0`, `P1`, `joint-random` for inputs;
  `P0`, `P1`, `both`, `secret` for outputs), phase AND-count tracking,
  bit-sliced Python evaluator, and Bristol Fashion netlist exporter/parser.
- `gadgets.py` — Circuit generators for every per-coefficient and per-level
  component:
  - Exact range flag `[x >= q]` on 23-bit inputs (`flag_23`, 22 ANDs).
  - Modular subtraction mod `q` (`subq_23`, 45 ANDs) and modular addition mod
    `q` (`addq_23`, 67 ANDs).
  - FIPS 204 `Decompose(w)` with the `w - r0 == q - 1` corner case and
    `u = gamma2 - w0` (`decompose_u`, 53 + 17 = 70 ANDs for `gamma2 = 95232`;
    22 + 18 = 40 ANDs for `gamma2 = 261888`).
  - Boundary case flags `hi = [u >= 2*gamma - 2*beta]` and `lo = [u <= 2*beta]`
    (`cases_z`, `cases_w`).
  - Threshold and direction computation (`thr_dir_z`, `thr_dir_w`,
    `2*(n - 1) - 1` ANDs).
  - Mask addition `alpha = (r0 + r1 + thr) mod 2^n` and polarity bit `K`
    (`alpha_k`, `2*(n - 1)` ANDs).
  - Comparison-table gate inputs: one-hot vectors `E`, `U` and suffix-XOR
    vectors `T_hi`, `T_lo` (`gate_inputs`, 22 ANDs for `D = 256`, 37 ANDs for
    `D = 512`).
  - 256-bit equality test (`feq_256`, 255 ANDs) and `n`-bit modular addition
    (`add_mod_2n`, `n - 1` ANDs).
  - Full per-coefficient preprocessing circuits (`z_coeff`, `w_coeff`), key
    generation and key import circuits (`c_kg_keygen`, `c_kg_import`), and
    per-level templates (`level_template`).
- `export.py` — Prints the AND-count report and exports Bristol Fashion
  netlists (`.bristol`) with companion metadata (`.meta.json`) and
  `manifest.json`.
- `netlists/` — Exported Bristol Fashion netlists for `shared/`, `mldsa44/`,
  `mldsa65/`, and `mldsa87/`, plus `manifest.json`.
- `test_functional.py` — Exhaustive and large-sample functional tests against
  FIPS 204 arithmetic plus Bristol Fashion parse/evaluation round-trip checks.
- `test_deviation.py` — Mechanical deviation check under authenticated-share
  evaluation (enumerating corrupted-party inputs, verifying constant additive
  shifts when range flags pass, and verifying nonce-dependent shifts when range
  flags are disabled).

## Usage

Run all commands from the repository root with Python 3.10+ (no external
packages required):

```bash
# Print AND-count tables and regenerate Bristol Fashion netlists
python3 tools/circuit/export.py --out-dir tools/circuit/netlists

# Run exhaustive and large-sample functional tests (~90 s)
python3 tools/circuit/test_functional.py

# Run mechanical deviation and disabled-flag attack checks (~9 s)
python3 tools/circuit/test_deviation.py
```

## Bristol Fashion Netlist Format

Each `.bristol` file follows the standard Bristol Fashion text netlist format:
- Header lines: `<num_gates> <num_wires>`, `<num_inputs> <w_in_1> ...`,
  `<num_outputs> <w_out_1> ...`, followed by a blank line.
- Gate lines use only `XOR`, `AND`, and `INV`; input wires occupy
  `0 .. total_in - 1` and output wires occupy `num_wires - total_out .. num_wires - 1`.
- Each companion `.meta.json` records input owner labels (`P0`, `P1`,
  `joint-random`), output receiver labels (`P0`, `P1`, `both`, `secret`),
  exact gate counts, multiplicative depth, and per-phase AND counts.

## Synthesized AND Counts vs. Reference Budgets

### Shared Sub-Circuits

| Sub-circuit | ANDs | XORs | INVs | AND depth | Notes |
|---|---:|---:|---:|---:|---|
| `flag_23` | 22 | 0 | 14 | 5 | Exact `[x >= q]` |
| `subq_23` | 45 | 140 | 23 | 45 | `(x - x') mod q` on `[0, q)` |
| `addq_23` | 67 | 149 | 25 | 45 | `(x + x') mod q` on `[0, q)` |
| `feq_256` | 255 | 256 | 256 | 8 | 256-bit equality test |

### Per-Coefficient AND Counts (Synthesized / Budget)

| Step | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---:|---:|---:|
| `z`: `SUBQ` | 45 / 46 (-1) | 45 / 46 (-1) | 45 / 46 (-1) |
| `z`: `flag(R)` | 22 / 22 | 22 / 22 | 22 / 22 |
| `z`: `cases` | 18 / 36 (-18) | 20 / 40 (-20) | 20 / 40 (-20) |
| `z`: `thr` | 15 / 15 | 17 / 17 | 15 / 15 |
| `z`: `alpha` | 16 / 16 | 18 / 18 | 16 / 16 |
| **`z` total** | **116 / 135 (-19)** | **122 / 143 (-21)** | **118 / 139 (-21)** |
| `w`: `SUBQ` | 45 / 46 (-1) | 45 / 46 (-1) | 45 / 46 (-1) |
| `w`: `flag(w0), flag(n1)` | 44 / 44 | 44 / 44 | 44 / 44 |
| `w`: `Decompose` | 53 / 100 (-47) | 22 / 43 (-21) | 22 / 43 (-21) |
| `w`: `u = gamma2 - w0` | 17 / 17 | 18 / 18 | 18 / 18 |
| `w`: `cases` | 18 / 36 (-18) | 19 / 38 (-19) | 19 / 38 (-19) |
| `w`: `thr` | 15 / 15 | 17 / 17 | 15 / 15 |
| `w`: `alpha` | 16 / 16 | 18 / 18 | 16 / 16 |
| **`w` total** | **208 / 274 (-66)** | **183 / 224 (-41)** | **179 / 220 (-41)** |
| Gate one-hot (`E`, `U`) | 22 / 22 | 37 / 37 | 22 / 22 |
| Key generation (`C_kg` / coeff) | 63 / 110 (-47) | 75 / 110 (-35) | 63 / 110 (-47) |

### Per-Attempt and Key-Generation Totals (Synthesized / Budget)

| Component | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---:|---:|---:|
| Preprocessing (without gate one-hot) | 331,776 / 418,816 | 437,248 / 527,104 | 578,048 / 699,648 |
| Gate one-hot vectors | 45,056 / 45,056 | 104,192 / 104,192 | 84,480 / 84,480 |
| Equality test (`feq_256`) | 255 / 255 | 255 / 255 | 255 / 255 |
| **Total AND triples per attempt** | **377,087 / 464,127** | **541,695 / 631,551** | **662,783 / 784,383** |
| Key generation (`C_kg`, once) | 129,024 / 225,280 | 211,200 / 309,760 | 241,920 / 422,400 |

Every exact formula (`flag`, `SUBQ` 45 ANDs, `u = gamma2 - w0`, `thr`, `alpha`,
one-hot `E`/`U`, `feq_256`) matches exactly; every budgeted component
(`SUBQ` budget 46, `Decompose`, `cases`, `C_kg`) is strictly below budget,
saving 87,040 / 89,856 / 121,600 AND triples per attempt (18.8% / 14.2% / 15.5%).

## Verification Results

### Functional Tests (`test_functional.py`)

| Test | Coverage | Result |
|---|---|---|
| AND counts & Bristol Fashion round-trip | All 49 exported circuits parsed and bit-sliced compared on 256 random vectors | PASS |
| Range flag `flag_23` | Exhaustive over all `2^23 = 8,388,608` inputs (`8,191` flagged) | PASS |
| `SUBQ` & `ADDQ` | 225 pairwise edge cases + 100,000 direct + `10,007,340` random canonical pairs | PASS |
| `Decompose` (`gamma2 = 95,232`) | Exhaustive over all `q = 8,380,417` inputs (`95,232` corner cases) | PASS |
| `Decompose` (`gamma2 = 261,888`) | Exhaustive over all `q = 8,380,417` inputs (`261,888` corner cases) | PASS |
| `cases`, `thr_dir`, `alpha_k`, `gate_inputs`, `feq_256` | Exhaustive `gate_inputs` (`D = 256, 512`), dense boundary + random checks, all 256 single-bit flips for `feq_256` | PASS |
| End-to-end `z_coeff` & `w_coeff` vs. FIPS 204 norms | 50,000 `z` + 50,000 `w` coefficients per level (44/65/87), 0 mismatches | PASS |
| Key generation & import (`C_kg`) | Exhaustive over `t'` with boundary and random `(R_q, R_n)` for 44/65/87 | PASS |

### Mechanical Deviation Checks (`test_deviation.py`)

| Check | Coverage | Result |
|---|---|---|
| Port control enumeration | All input/output owner/receiver tags across ML-DSA-44/65/87 | PASS |
| Same-shape modulus (`q = 1009`) | Exhaustive over all `2^20 = 1,048,576` pairs (`1,018,081` unflagged exact; `225` flagged wrong/non-canonical) | PASS |
| Corrupted `P1` (flags enabled) | 1,024 adversarial `(R', n')` choices (incl. `0, q-1, q, q+5000, 2^23-1`) x 10,000 nonces each, all 3 levels; plus mask-share invariance | PASS (every unflagged choice yields constant additive shift `b = -(A R' + n') mod q`; every out-of-range choice aborts) |
| Corrupted `P0` (flags enabled) | 1,024 adversarial `w'` choices (incl. `0, q-1, q, q+5000, 2^23-1`) x 10,000 nonces each conditioned on view `y0`, all 3 levels; plus mask-share invariance | PASS (every unflagged choice yields constant additive shift `b = (w' - A y^0) mod q`; every out-of-range choice aborts) |
| Range flags disabled (`T = 5000`) | `R = q + 5000`, `n^1 = q + 5000`, `w^0 = q + 5000` on 16,384 samples each | PASS (`R = q + T` yields nonce-dependent error `8191 mod q` iff `ubar < T` and 2 distinct shifts of `w`; `n^1 = q + T` yields error `8191` iff `w^0 < T` and 8,192 non-canonical outputs; `w^0 = q + T` yields 8,192 non-canonical outputs) |
