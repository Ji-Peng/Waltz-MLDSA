#!/usr/bin/env python3
"""Offline communication cost-model ablations for two-party ML-DSA signing.

Computes per-attempt two-party offline communication (bytes, both directions)
for ML-DSA-44, ML-DSA-65, and ML-DSA-87 at statistical security s = 64 using
the measured Ferret COT rate read from a results directory (csv/offline.csv)
and the cost formulas in this repository (baselines/triptych/cost_model.py
and tools/circuit/netlists/manifest.json).

Three protocol variants are compared:
  (a) as_implemented:
      Exact two-party protocol as implemented (Boolean range flags in C_pre,
      Galois-ring mask commitments with Pi_Dual consistency proof, and
      comparison tables for 3-round hash-based signature release).
  (b) fq_mac_edabit:
      Replaces the exact Boolean range flags (22 ANDs per z coefficient and
      44 ANDs per w coefficient, plus their checked opening) with F_q MACs
      on w (opening delta_w = w + R_w mod q) and edaBit conversions for the
      G = n_z + n_w converted coefficients (y and w), priced via the same
      derived edabit_bytes(level, s, B, cot_bits) function as the Triptych
      cost model.
  (c) gc_release_r4 (authenticated garbling, lower bound):
      Replaces the 3-round hash-based release (comparison tables plus their
      one-hot and equality-test triples) with a 4th-round garbled-circuit
      release using authenticated garbling (WRK: one authenticated triple,
      opened wire bits and 4 table rows of (1 + n * 16) B per AND) for the release
      circuit of size G_rel = G * n - 1 = MLDSALevel.g2 AND gates documented
      in baselines/triptych/cost_model.py.

Uses Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
import importlib.util
import json
import math
import os
from pathlib import Path
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
COST_MODEL_PATH = REPO_ROOT / "baselines" / "triptych" / "cost_model.py"
MANIFEST_PATH = REPO_ROOT / "tools" / "circuit" / "netlists" / "manifest.json"

RING_DIM = 256
CODE_LEN = 27
CODE_DIM = 16
MAC_REPS = 9
LINK_CHECKS = 68
F68_BITS = 68
EQ_ANDS = 255



def _load_triptych_cost_model() -> Any:
    spec = importlib.util.spec_from_file_location(
        "triptych_cost_model", str(COST_MODEL_PATH)
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {COST_MODEL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CM = _load_triptych_cost_model()


@dataclass(frozen=True)
class ProtocolLevel:
    level: int
    k: int
    l: int
    a: int
    n: int
    table_lo: int
    group_attempts: int
    and_z: int
    and_w: int
    and_oh: int
    flag_ands_z: int
    flag_ands_w: int

    @property
    def nz(self) -> int:
        return self.l * RING_DIM

    @property
    def nw(self) -> int:
        return self.k * RING_DIM

    @property
    def gates(self) -> int:
        return self.nz + self.nw

    @property
    def release_ands(self) -> int:
        # Matches MLDSALevel.g2 in baselines/triptych/cost_model.py:
        # (nz + nw) * (b + 1) - 1 = G * n - 1 (since n == b + 1 for 44/65/87).
        return self.gates * self.n - 1


def _load_protocol_levels() -> dict[int, ProtocolLevel]:
    # Fallback circuit counts matching tools/circuit/netlists/manifest.json
    defaults = {
        44: (116, 208, 22, 22, 44),
        65: (122, 183, 37, 22, 44),
        87: (118, 179, 22, 22, 44),
    }
    manifest: dict[str, Any] | None = None
    if MANIFEST_PATH.is_file():
        with MANIFEST_PATH.open(encoding="utf-8") as fp:
            manifest = json.load(fp)

    specs = {
        44: dict(k=4, l=4, a=18, n=9, table_lo=16, group_attempts=3),
        65: dict(k=6, l=5, a=20, n=10, table_lo=32, group_attempts=2),
        87: dict(k=8, l=7, a=20, n=9, table_lo=16, group_attempts=2),
    }
    out: dict[int, ProtocolLevel] = {}
    for lv, sp in specs.items():
        and_z, and_w, and_oh, flag_z, flag_w = defaults[lv]
        if manifest is not None and str(lv) in manifest.get("levels", {}):
            lv_m = manifest["levels"][str(lv)]
            zc = lv_m["z_coeff_nogate"]
            wc = lv_m["w_coeff_nogate"]
            gi = lv_m["gate_inputs"]
            and_z = int(zc["and_count"])
            and_w = int(wc["and_count"])
            and_oh = int(gi["and_count"])
            flag_z = int(zc["phase_and_counts"]["flag"])
            flag_w = int(wc["phase_and_counts"]["flag"])
        out[lv] = ProtocolLevel(
            level=lv,
            k=sp["k"],
            l=sp["l"],
            a=sp["a"],
            n=sp["n"],
            table_lo=sp["table_lo"],
            group_attempts=sp["group_attempts"],
            and_z=and_z,
            and_w=and_w,
            and_oh=and_oh,
            flag_ands_z=flag_z,
            flag_ands_w=flag_w,
        )
    return out


PROTOCOL_LEVELS: dict[int, ProtocolLevel] = _load_protocol_levels()


def read_offline_csv(
    results_dir: str | Path, s: int = 64
) -> dict[int, dict[str, float]]:
    """Read per-level measured COT rates and totals from <results_dir>/csv/offline.csv."""
    path = Path(results_dir) / "csv" / "offline.csv"
    if not path.is_file():
        raise FileNotFoundError(f"offline.csv not found at {path}")
    out: dict[int, dict[str, float]] = {}
    with path.open(newline="", encoding="utf-8") as fp:
        for row in csv.DictReader(fp):
            if int(row["s"]) != s:
                continue
            lv = int(row["level"])
            out[lv] = {
                "cot_bits": float(row["cot_bits"]),
                "total_bytes": float(row["total_bytes"]),
                "priced_bytes": float(row["priced_bytes"]),
                "triples_bytes": float(row["triples_bytes"]),
                "gmw_bytes": float(row["gmw_bytes"]),
                "flags_bytes": float(row["flags_bytes"]),
                "tables_bytes": float(row["tables_bytes"]),
                "commits_bytes": float(row["commits_bytes"]),
                "coins_bytes": float(row["coins_bytes"]),
            }
    if not out:
        raise ValueError(f"no s={s} rows found in {path}")
    return out


def compute_level_ablations(
    level: int,
    cot_bits: float,
    *,
    s: int = 64,
    measured_bytes: float | None = None,
) -> dict[str, Any]:
    """Compute offline bytes/attempt for variants (a), (b), and (c) at one level."""
    if level not in PROTOCOL_LEVELS:
        raise ValueError(f"unsupported level {level}")
    p = PROTOCOL_LEVELS[level]
    nz = p.nz
    nw = p.nw
    G = p.gates
    n = p.n
    l_lo = p.table_lo
    A = p.group_attempts
    q_bits = CM.Q_BITS

    bkt = CM.derive_bucket_size(s=s, batch_size=CM.DEFAULT_BATCH_SIZE, rule="exact")
    B = bkt.bucket_size
    u_bits, _, _ = CM.bits_per_triple(B, cot_bits)

    # --- Variant (a): As implemented ---
    # 1. Authenticated AND triples (C_pre + table one-hot + group EQ)
    cpre_ands = nz * p.and_z + nw * p.and_w
    onehot_eq_ands = G * p.and_oh + EQ_ANDS / A
    total_ands = cpre_ands + onehot_eq_ands
    triples_b = total_ands * u_bits / 8.0

    # 2. GMW circuit evaluation + range-flag checked opening
    gmw_abits = nz * (p.a + n + q_bits + n) + nw * (q_bits + n + q_bits + n)
    gmw_in_explicit = nz * (n + q_bits + n) + nw * (q_bits + n + q_bits + n)
    gmw_and_explicit = 4.0 * cpre_ands
    gmw_out_explicit = float(nz * q_bits)
    flags_open_b = (2.0 * (nz + 2 * nw)) / 8.0 + 64.0 / A
    gmw_b = (
        gmw_abits * 2.0 * cot_bits
        + gmw_in_explicit
        + gmw_and_explicit
        + gmw_out_explicit
    ) / 8.0 + flags_open_b

    # 3. Comparison table gates (one-hot openings + row COTs/prod/check/open)
    M = CODE_LEN * G
    onehot_open_b = (4.0 * G * p.and_oh) / 8.0
    row_cot_b = (M * (2 * l_lo + 1) * 2.0 * cot_bits) / 8.0
    row_prod_b = (4.0 * M * l_lo) / 8.0
    row_check_b = (2.0 * F68_BITS * M) / 8.0
    row_open_b = (2.0 * (M * l_lo + CODE_DIM * G)) / 8.0
    tables_b = onehot_open_b + row_cot_b + row_prod_b + row_check_b + row_open_b

    # 4. Galois-ring commitments on mask shares + Pi_Dual consistency proof
    commit_b = (2.0 * MAC_REPS * G * n) / 8.0
    link_proof_b = (LINK_CHECKS * G * (n - 1) * (1.0 + cot_bits)) / 8.0
    commits_b = commit_b + link_proof_b

    a_total_b = triples_b + gmw_b + tables_b + commits_b

    # --- Variant (b): F_q MACs on w + edaBit conversions instead of Boolean range flags ---
    flag_ands = nz * p.flag_ands_z + nw * p.flag_ands_w
    flag_saved_b = flag_ands * (u_bits + 4.0) / 8.0 + flags_open_b
    dmac_bytes = (2 * s + 7) // 8
    fq_open_w_b = 2.0 * (math.ceil(nw * q_bits / 8.0) + dmac_bytes)
    edabit_unit_b = CM.edabit_bytes(level, s, B, cot_bits)
    converted_coeffs = nz + nw
    edabit_conv_b = converted_coeffs * edabit_unit_b
    b_total_b = a_total_b - flag_saved_b + fq_open_w_b + edabit_conv_b

    # --- Variant (c): 4th-round authenticated garbled-circuit release ---
    # Replaces comparison tables and their one-hot + EQ triples with a garbled
    # release circuit of size G_rel = G * n - 1 (= MLDSALevel.g2 in cost_model.py)
    g_rel = p.release_ands
    assert g_rel == CM.LEVELS[level].g2
    table_and_triples_saved_b = tables_b + (onehot_eq_ands * u_bits) / 8.0
    # A malicious protocol cannot use semi-honest half-gates: charge
    # authenticated garbling (WRK) per AND as in the Triptych cost model,
    # i.e. one authenticated triple, the opened wire bits with their MAC
    # digests, and 4 table rows of (1 + n * 16) bytes per AND. The circuit
    # that the comparison tables evaluate (the norm comparisons) is not
    # charged here, so this variant is a lower bound on its cost.
    n_par = CM.PARTIES
    g_gar = CM.GARBLERS
    label_b = (CM.LAMBDA_BITS + 7) // 8
    wrk_per_and_b = (u_bits / 8.0) + n_par * g_gar * (2.0 / 8.0) \
        + g_gar * 4.0 * (1 + n_par * label_b)
    gc_release_b = g_rel * wrk_per_and_b
    c_total_b = a_total_b - table_and_triples_saved_b + gc_release_b

    return {
        "level": level,
        "s": s,
        "bucket_size": B,
        "cot_bits": cot_bits,
        "bits_per_triple": u_bits,
        "measured_bytes": measured_bytes,
        "breakdown_a": {
            "triples_bytes": triples_b,
            "gmw_flags_bytes": gmw_b,
            "tables_bytes": tables_b,
            "commits_link_bytes": commits_b,
            "total_bytes": a_total_b,
        },
        "details_b": {
            "flag_ands_removed": flag_ands,
            "flag_saved_bytes": flag_saved_b,
            "fq_open_w_bytes": fq_open_w_b,
            "converted_coeffs": converted_coeffs,
            "edabit_unit_bytes": edabit_unit_b,
            "edabit_conv_bytes": edabit_conv_b,
            "total_bytes": b_total_b,
        },
        "details_c": {
            "table_and_triples_saved_bytes": table_and_triples_saved_b,
            "release_circuit_ands": g_rel,
            "wrk_bytes_per_and": wrk_per_and_b,
            "gc_release_bytes": gc_release_b,
            "total_bytes": c_total_b,
        },
        "variants": [
            {
                "id": "a",
                "name": "as_implemented",
                "label": "(a) As implemented (exact flags + hash release)",
                "bytes": a_total_b,
                "mb": a_total_b / 1e6,
                "delta_bytes": 0.0,
                "delta_pct": 0.0,
            },
            {
                "id": "b",
                "name": "fq_mac_edabit",
                "label": "(b) F_q MACs on w + edaBits (no range flags)",
                "bytes": b_total_b,
                "mb": b_total_b / 1e6,
                "delta_bytes": b_total_b - a_total_b,
                "delta_pct": 100.0 * (b_total_b - a_total_b) / a_total_b,
            },
            {
                "id": "c",
                "name": "gc_release_r4",
                "label": "(c) Half-gates GC release (4th round, no tables)",
                "bytes": c_total_b,
                "mb": c_total_b / 1e6,
                "delta_bytes": c_total_b - a_total_b,
                "delta_pct": 100.0 * (c_total_b - a_total_b) / a_total_b,
            },
        ],
    }


def compute_all(
    *,
    results_dir: str | Path | None = None,
    cot_bits: float | None = None,
    s: int = 64,
) -> list[dict[str, Any]]:
    """Compute ablations for ML-DSA-44, 65, and 87."""
    off_map: dict[int, dict[str, float]] = {}
    fallback_cot = CM.DEFAULT_COT_BITS
    if results_dir is not None:
        off_map = read_offline_csv(results_dir, s=s)
        if 44 in off_map:
            fallback_cot = off_map[44]["cot_bits"]
        else:
            fallback_cot = next(iter(off_map.values()))["cot_bits"]

    results: list[dict[str, Any]] = []
    for lv in (44, 65, 87):
        row = off_map.get(lv)
        if cot_bits is not None:
            c = cot_bits
        elif row is not None:
            c = row["cot_bits"]
        else:
            c = fallback_cot
        meas = row["total_bytes"] if row is not None else None
        results.append(
            compute_level_ablations(lv, c, s=s, measured_bytes=meas)
        )
    return results


def format_text_table(results: list[dict[str, Any]]) -> str:
    """Format a plain-text (LaTeX-free) summary table and assumptions block."""
    lines: list[str] = []
    lines.append(
        "Two-Party ML-DSA Offline Cost-Model Ablations (s = 64, decimal MB = 10^6 B)"
    )
    lines.append("")
    hdr = (
        f"{'Level':<10} {'c_COT':>7} {'(a) Impl':>11} {'Meas':>11} "
        f"{'(b) edaBit':>12} {'b vs a':>9} {'(c) GC-R4':>11} {'c vs a':>9}"
    )
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for r in results:
        lv = f"ML-DSA-{r['level']}"
        va, vb, vc = r["variants"]
        meas = r["measured_bytes"]
        meas_s = f"{meas / 1e6:8.3f} MB" if meas is not None else f"{'n/a':>11}"
        lines.append(
            f"{lv:<10} {r['cot_bits']:>7.3f} "
            f"{va['mb']:>8.3f} MB {meas_s} "
            f"{vb['mb']:>9.3f} MB {vb['delta_pct']:>+8.1f}% "
            f"{vc['mb']:>8.3f} MB {vc['delta_pct']:>+8.1f}%"
        )

    lines.append("")
    lines.append("Detailed per-attempt bytes (both parties):")
    dhdr = (
        f"{'Level':<10} {'Variant':<16} {'Bytes/att':>12} {'MB/att':>9} "
        f"{'Delta (B)':>12} {'Delta (%)':>10}"
    )
    lines.append(dhdr)
    lines.append("-" * len(dhdr))
    for r in results:
        lv = f"ML-DSA-{r['level']}"
        for v in r["variants"]:
            lines.append(
                f"{lv:<10} {v['name']:<16} {round(v['bytes']):>12,} "
                f"{v['mb']:>9.3f} {round(v['delta_bytes']):>+12,} "
                f"{v['delta_pct']:>+9.1f}%"
            )

    lines.append("")
    lines.append("Model details and assumptions:")
    lines.append(
        "  - Statistical security s = 64, TinyOT bucket size B = 4 "
        "(N = 2^20; u(4, c_COT) = (8 + 6*c_COT)*16 - 10 bits/AND)."
    )
    lines.append(
        "  - Variant (a): exact C_pre AND counts from tools/circuit/netlists/manifest.json, "
        "GMW openings, comparison tables (27 rows/gate), and GR(2^n, 8) + Pi_Dual."
    )
    lines.append(
        "  - Variant (b): removes Boolean range flags (22*n_z + 44*n_w ANDs and checked "
        "opening), adds F_q MAC opening on w (2*(ceil(23*n_w/8) + 16) B) and G = n_z + n_w "
        "edaBit conversions priced with cost_model.edabit_bytes(level, 64, 4, c_COT)."
    )
    g_rel_str = ", ".join(
        f"ML-DSA-{r['level']}: {r['details_c']['release_circuit_ands']:,}"
        for r in results
    )
    lines.append(
        "  - Variant (c): removes comparison tables and their one-hot + 255-AND EQ triples, "
        f"and charges a 4th-round authenticated (WRK) garbled release circuit ({g_rel_str} AND gates, "
        "matching MLDSALevel.g2 = G*n - 1 in baselines/triptych/cost_model.py): one authenticated "
        "triple, opened wire bits and 4 rows of (1 + n*16) B per AND; the comparison circuit is not "
        "charged, so this is a lower bound (adds a 4th online round and active wire labels)."
    )
    return "\n".join(lines)


def write_csv(path: str | Path, results: list[dict[str, Any]]) -> None:
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "level",
        "s",
        "cot_bits",
        "variant",
        "offline_bytes_per_att",
        "offline_mb_per_att",
        "delta_bytes_vs_a",
        "delta_pct_vs_a",
        "measured_bytes_per_att",
    ]
    with out_path.open("w", newline="", encoding="utf-8") as fp:
        w = csv.DictWriter(fp, fieldnames=fieldnames)
        w.writeheader()
        for r in results:
            meas = r["measured_bytes"]
            meas_str = f"{meas:.1f}" if meas is not None else ""
            for v in r["variants"]:
                w.writerow(
                    {
                        "level": r["level"],
                        "s": r["s"],
                        "cot_bits": f"{r['cot_bits']:.4f}",
                        "variant": v["name"],
                        "offline_bytes_per_att": f"{v['bytes']:.1f}",
                        "offline_mb_per_att": f"{v['mb']:.4f}",
                        "delta_bytes_vs_a": f"{v['delta_bytes']:.1f}",
                        "delta_pct_vs_a": f"{v['delta_pct']:.2f}",
                        "measured_bytes_per_att": meas_str
                        if v["id"] == "a"
                        else "",
                    }
                )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=(
            "Compute offline bytes/attempt ablations for two-party ML-DSA "
            "at s = 64."
        )
    )
    ap.add_argument(
        "--results-dir",
        type=str,
        default=None,
        help="Results directory containing csv/offline.csv for measured COT rate.",
    )
    ap.add_argument(
        "--cot-bits",
        type=float,
        default=None,
        help="Optional override for COT rate in bits/COT.",
    )
    ap.add_argument(
        "--csv",
        type=str,
        default=None,
        help=(
            "Output CSV path (default: <results-dir>/csv/ablations.csv when "
            "--results-dir is given)."
        ),
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON to stdout instead of the text table.",
    )
    args = ap.parse_args(argv)

    if args.results_dir is None and args.cot_bits is None:
        default_dir = REPO_ROOT / "results"
        if (default_dir / "csv" / "offline.csv").is_file():
            args.results_dir = str(default_dir)

    results = compute_all(
        results_dir=args.results_dir,
        cot_bits=args.cot_bits,
        s=64,
    )

    csv_out = args.csv
    if csv_out is None and args.results_dir is not None:
        csv_out = os.path.join(args.results_dir, "csv", "ablations.csv")
    if csv_out is not None:
        write_csv(csv_out, results)

    if args.json:
        print(json.dumps({"results": results}, indent=2))
    else:
        print(format_text_table(results))
        if csv_out is not None:
            print(f"\nCSV written to: {csv_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
