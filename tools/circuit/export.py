#!/usr/bin/env python3
"""Export Bristol Fashion netlists and report AND-gate counts for ML-DSA-44/65/87."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from builder import BristolCircuit, Circuit
from gadgets import (
    make_add_mod_2n_circuit,
    make_addq_circuit,
    make_alpha_k_circuit,
    make_cases_circuit,
    make_decompose_circuit,
    make_feq_circuit,
    make_flag_circuit,
    make_gate_inputs_circuit,
    make_keygen_coeff_circuit,
    make_level_template_circuit,
    make_subq_circuit,
    make_thr_dir_circuit,
    make_w_coeff_circuit,
    make_z_coeff_circuit,
)
from params import PARAMS


def build_all_circuits() -> Tuple[Dict[str, Circuit], Dict[int, Dict[str, Circuit]]]:
    """Build all shared sub-circuits and all per-level circuits."""
    shared: Dict[str, Circuit] = {
        "flag_23": make_flag_circuit(),
        "subq_23": make_subq_circuit(),
        "addq_23": make_addq_circuit(),
        "feq_256": make_feq_circuit(),
    }
    per_level: Dict[int, Dict[str, Circuit]] = {}
    for lv in (44, 65, 87):
        per_level[lv] = {
            "decompose_u": make_decompose_circuit(lv),
            "cases_z": make_cases_circuit(lv, "z"),
            "cases_w": make_cases_circuit(lv, "w"),
            "thr_dir_z": make_thr_dir_circuit(lv, "z"),
            "thr_dir_w": make_thr_dir_circuit(lv, "w"),
            "alpha_k": make_alpha_k_circuit(lv),
            "gate_inputs": make_gate_inputs_circuit(lv),
            "add_mod_2n": make_add_mod_2n_circuit(lv),
            "z_coeff_nogate": make_z_coeff_circuit(lv, include_gate_inputs=False),
            "w_coeff_nogate": make_w_coeff_circuit(lv, include_gate_inputs=False),
            "z_coeff": make_z_coeff_circuit(lv, include_gate_inputs=True),
            "w_coeff": make_w_coeff_circuit(lv, include_gate_inputs=True),
            "c_kg_keygen": make_keygen_coeff_circuit(lv, mode="keygen"),
            "c_kg_import": make_keygen_coeff_circuit(lv, mode="import"),
            "level_template": make_level_template_circuit(lv),
        }
    return shared, per_level


def compute_level_summary(
    lv: int, shared: Dict[str, Circuit], level_circuits: Dict[str, Circuit]
) -> Dict[str, object]:
    """Compute per-coefficient and per-attempt AND counts vs reference budgets."""
    p = PARAMS[lv]
    zc = level_circuits["z_coeff_nogate"]
    wc = level_circuits["w_coeff_nogate"]
    gi = level_circuits["gate_inputs"]
    feq = shared["feq_256"]
    ckg = level_circuits["c_kg_keygen"]
    z_phases = zc.phase_and_counts()
    w_phases = wc.phase_and_counts()

    cpre_ands = p.num_z * zc.and_count + p.num_w * wc.and_count
    onehot_ands = p.num_gates * gi.and_count
    feq_ands = feq.and_count
    attempt_total = cpre_ands + onehot_ands + feq_ands
    keygen_total = p.num_gates * ckg.and_count

    return {
        "level": lv,
        "name": p.name,
        "num_z": p.num_z,
        "num_w": p.num_w,
        "num_gates": p.num_gates,
        "z_phases": z_phases,
        "w_phases": w_phases,
        "z_coeff_ands": zc.and_count,
        "z_coeff_budget": p.budget_z_coeff,
        "w_coeff_ands": wc.and_count,
        "w_coeff_budget": p.budget_w_coeff,
        "cpre_ands": cpre_ands,
        "cpre_budget": p.budget_cpre,
        "onehot_per_gate": gi.and_count,
        "onehot_per_gate_budget": p.budget_onehot_per_gate,
        "onehot_total": onehot_ands,
        "onehot_total_budget": p.budget_onehot_total,
        "feq_ands": feq_ands,
        "feq_budget": p.budget_feq,
        "attempt_total": attempt_total,
        "attempt_budget": p.budget_attempt_total,
        "keygen_coeff_ands": ckg.and_count,
        "keygen_coeff_budget": p.budget_keygen_coeff,
        "keygen_phases": ckg.phase_and_counts(),
        "keygen_total": keygen_total,
    }


def export_netlists(out_dir: Path, verify_parse: bool = True) -> Dict[str, object]:
    """Write Bristol Fashion netlists and metadata JSON files into out_dir."""
    shared, per_level = build_all_circuits()
    manifest: Dict[str, object] = {"shared": {}, "levels": {}, "summary": {}}

    shared_dir = out_dir / "shared"
    for name, circ in shared.items():
        b_path = shared_dir / f"{name}.bristol"
        m_path = shared_dir / f"{name}.meta.json"
        meta = circ.write_bristol(b_path, m_path)
        if verify_parse:
            parsed = BristolCircuit.from_file(b_path)
            assert parsed.and_count == circ.and_count
        manifest["shared"][name] = meta

    for lv in (44, 65, 87):
        lv_dir = out_dir / f"mldsa{lv}"
        lv_manifest: Dict[str, object] = {}
        for name, circ in per_level[lv].items():
            b_path = lv_dir / f"{name}.bristol"
            m_path = lv_dir / f"{name}.meta.json"
            meta = circ.write_bristol(b_path, m_path)
            if verify_parse:
                parsed = BristolCircuit.from_file(b_path)
                assert parsed.and_count == circ.and_count
            lv_manifest[name] = meta
        manifest["levels"][str(lv)] = lv_manifest
        manifest["summary"][str(lv)] = compute_level_summary(lv, shared, per_level[lv])

    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def print_report() -> None:
    shared, per_level = build_all_circuits()
    summaries = {lv: compute_level_summary(lv, shared, per_level[lv]) for lv in (44, 65, 87)}

    print("=== Shared Sub-Circuits ===")
    for name, circ in shared.items():
        print(
            f"  {name:12s}: AND={circ.and_count:4d}  XOR={circ.xor_count:4d}  "
            f"INV={circ.inv_count:4d}  depth={circ.and_depth:2d}"
        )

    print("\n=== Per-Coefficient AND Counts (Synthesised vs Budget) ===")
    print(f"{'Step':24s} | {'ML-DSA-44':>15s} | {'ML-DSA-65':>15s} | {'ML-DSA-87':>15s}")
    print("-" * 78)

    def fmt(val: int, bgt: int) -> str:
        diff = val - bgt
        sign = "" if diff == 0 else f" ({diff:+d})"
        return f"{val:d}/{bgt:d}{sign}"

    rows: List[Tuple[str, List[Tuple[int, int]]]] = [
        ("z: SUBQ", [(summaries[lv]["z_phases"]["subq"], PARAMS[lv].budget_subq) for lv in (44, 65, 87)]),
        ("z: flag(R)", [(summaries[lv]["z_phases"]["flag"], 22) for lv in (44, 65, 87)]),
        ("z: cases", [(summaries[lv]["z_phases"]["cases"], PARAMS[lv].budget_cases_z) for lv in (44, 65, 87)]),
        ("z: thr", [(summaries[lv]["z_phases"]["thr"], PARAMS[lv].budget_thr) for lv in (44, 65, 87)]),
        ("z: alpha", [(summaries[lv]["z_phases"]["alpha"], PARAMS[lv].budget_alpha) for lv in (44, 65, 87)]),
        ("z: TOTAL", [(summaries[lv]["z_coeff_ands"], summaries[lv]["z_coeff_budget"]) for lv in (44, 65, 87)]),
        ("w: SUBQ", [(summaries[lv]["w_phases"]["subq"], PARAMS[lv].budget_subq) for lv in (44, 65, 87)]),
        ("w: flags (w0, n1)", [(summaries[lv]["w_phases"]["flag"], 44) for lv in (44, 65, 87)]),
        ("w: Decompose", [(summaries[lv]["w_phases"]["decompose"], PARAMS[lv].budget_decompose) for lv in (44, 65, 87)]),
        ("w: u = gamma2 - w0", [(summaries[lv]["w_phases"]["u_from_w0"], PARAMS[lv].budget_u) for lv in (44, 65, 87)]),
        ("w: cases", [(summaries[lv]["w_phases"]["cases"], PARAMS[lv].budget_cases_w) for lv in (44, 65, 87)]),
        ("w: thr", [(summaries[lv]["w_phases"]["thr"], PARAMS[lv].budget_thr) for lv in (44, 65, 87)]),
        ("w: alpha", [(summaries[lv]["w_phases"]["alpha"], PARAMS[lv].budget_alpha) for lv in (44, 65, 87)]),
        ("w: TOTAL", [(summaries[lv]["w_coeff_ands"], summaries[lv]["w_coeff_budget"]) for lv in (44, 65, 87)]),
        ("gate: one-hot (E, U)", [(summaries[lv]["onehot_per_gate"], summaries[lv]["onehot_per_gate_budget"]) for lv in (44, 65, 87)]),
        ("keygen: C_kg/coeff", [(summaries[lv]["keygen_coeff_ands"], summaries[lv]["keygen_coeff_budget"]) for lv in (44, 65, 87)]),
    ]
    for label, vals in rows:
        cols = [fmt(v, b) for v, b in vals]
        print(f"{label:24s} | {cols[0]:>15s} | {cols[1]:>15s} | {cols[2]:>15s}")

    print("\n=== Per-Attempt AND Counts (Synthesised vs Budget) ===")
    print(f"{'Component':24s} | {'ML-DSA-44':>18s} | {'ML-DSA-65':>18s} | {'ML-DSA-87':>18s}")
    print("-" * 87)
    att_rows = [
        ("C_pre+ (no gate)", [(summaries[lv]["cpre_ands"], summaries[lv]["cpre_budget"]) for lv in (44, 65, 87)]),
        ("one-hot vectors", [(summaries[lv]["onehot_total"], summaries[lv]["onehot_total_budget"]) for lv in (44, 65, 87)]),
        ("F_Eq (256-bit)", [(summaries[lv]["feq_ands"], summaries[lv]["feq_budget"]) for lv in (44, 65, 87)]),
        ("TOTAL AND triples/att", [(summaries[lv]["attempt_total"], summaries[lv]["attempt_budget"]) for lv in (44, 65, 87)]),
        ("C_kg (once, all coeffs)", [(summaries[lv]["keygen_total"], PARAMS[lv].num_gates * PARAMS[lv].budget_keygen_coeff) for lv in (44, 65, 87)]),
    ]
    for label, vals in att_rows:
        cols = [f"{v:,}/{b:,}" for v, b in vals]
        print(f"{label:24s} | {cols[0]:>18s} | {cols[1]:>18s} | {cols[2]:>18s}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Directory to write Bristol Fashion netlists and metadata JSON files",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip re-parsing exported Bristol Fashion files",
    )
    args = parser.parse_args()
    print_report()
    if args.out_dir is not None:
        export_netlists(args.out_dir, verify_parse=not args.no_verify)
        print(f"\nExported Bristol Fashion netlists to {args.out_dir}")


if __name__ == "__main__":
    main()
