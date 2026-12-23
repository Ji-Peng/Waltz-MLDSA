#!/usr/bin/env bash
# Recompute Triptych (n = 2) offline and online communication costs via
# baselines/triptych/cost_model.py at both its paper-assumed Ferret COT cost
# (0.2 bits/COT) and the measured Ferret COT cost from our offline benchmark
# (when available), across ML-DSA-44/65/87, s = 40 and s = 64, and both
# reported scope (edaBits excluded) and all-in scope (edaBits charged).
#
# Outputs: results/csv/triptych_model.csv

set -euo pipefail

REPO_ROOT="${TPC_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
RESULTS_DIR="${TPC_RESULTS_DIR:-${REPO_ROOT}/results}"

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw/triptych"
OUT_CSV="${RESULTS_DIR}/csv/triptych_model.csv"

python3 - "${REPO_ROOT}" "${RESULTS_DIR}" "${OUT_CSV}" <<'PY'
import csv
import importlib.util
import os
import sys

repo_root, results_dir, out_csv = sys.argv[1:4]

# Load baselines/triptych/cost_model.py directly as a module
cm_path = os.path.join(repo_root, "baselines", "triptych", "cost_model.py")
spec = importlib.util.spec_from_file_location("triptych_cost_model", cm_path)
cm = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules[spec.name] = cm
spec.loader.exec_module(cm)

# Discover measured Ferret COT cost (bits/COT) and our offline bytes if available
measured_cot = None
measured_src = None
off_by_key = {}
found_ref_cot = False

off_csv = os.path.join(results_dir, "csv", "offline.csv")
if os.path.isfile(off_csv):
    with open(off_csv, newline="", encoding="utf-8") as fp:
        for row in csv.DictReader(fp):
            lv_k = int(row["level"])
            s_k = int(row["s"])
            off_by_key[(lv_k, s_k)] = row
            val = float(row.get("cot_bits") or 0.0)
            if val > 0.0 and not found_ref_cot:
                if lv_k == 44 and s_k == 64:
                    measured_cot = val
                    measured_src = "offline.csv (ML-DSA-44, s=64)"
                    found_ref_cot = True
                elif measured_cot is None:
                    measured_cot = val
                    measured_src = "offline.csv"

if measured_cot is None:
    tiny_csv = os.path.join(results_dir, "csv", "tinyot.csv")
    if os.path.isfile(tiny_csv):
        with open(tiny_csv, newline="", encoding="utf-8") as fp:
            for row in csv.DictReader(fp):
                val = float(row.get("cot_bits") or 0.0)
                if val > 0.0:
                    measured_cot = val
                    measured_src = "tinyot.csv"
                    if row.get("s") == "64":
                        break

if measured_cot is None:
    sign_csv = os.path.join(results_dir, "csv", "sign_e2e_summary.csv")
    if os.path.isfile(sign_csv):
        with open(sign_csv, newline="", encoding="utf-8") as fp:
            for row in csv.DictReader(fp):
                val = float(row.get("cot_bits") or 0.0)
                if val > 0.0:
                    measured_cot = val
                    measured_src = "sign_e2e_summary.csv"
                    break

cot_configs = [("model", cm.DEFAULT_COT_BITS)]
if measured_cot is not None:
    cot_configs.append(("measured", measured_cot))
    print(f"Triptych cost model: pricing at both model c_COT={cm.DEFAULT_COT_BITS:.3f} b/COT "
          f"and measured c_COT={measured_cot:.4f} b/COT (from {measured_src}).")
else:
    print(f"Triptych cost model: measured COT cost not available; pricing at model c_COT={cm.DEFAULT_COT_BITS:.3f} b/COT only.")

rows = []
for cot_mode, cot_bits in cot_configs:
    for s in (40, 64):
        for scope, charge_edabits in (("reported", False), ("allin", True)):
            for lv in (44, 65, 87):
                off_row = off_by_key.get((lv, s))
                our_mb = None
                if off_row is not None:
                    col = "priced_bytes" if cot_mode == "model" else "total_bytes"
                    raw_b = float(off_row.get(col) or 0.0)
                    if raw_b > 0.0:
                        our_mb = raw_b / 1e6
                r = cm.compute_cost(
                    lv,
                    s=s,
                    cot_bits=cot_bits,
                    charge_edabits=charge_edabits,
                    our_offline_mb=our_mb,
                )
                off = r["offline"]
                on = r["online"]
                bkt = r["bucketing"]
                be_val = off.get("break_even_edabit_bytes")
                rows.append({
                    "level": lv,
                    "s": s,
                    "scope": scope,
                    "cot_mode": cot_mode,
                    "cot_bits": f"{cot_bits:.4f}",
                    "bucket_size": bkt["bucket_size"],
                    "bits_per_triple": f"{bkt['bits_per_triple']:.2f}",
                    "prep_bytes": f"{off['prep_bytes']:.1f}",
                    "open_bytes": f"{off['open_bytes']:.1f}",
                    "gmw_bytes": f"{off['gmw_bytes']:.1f}",
                    "garble_bytes": f"{off['garble_bytes']:.1f}",
                    "edabits_bytes": f"{off['edabits_bytes']:.1f}",
                    "offline_total_bytes": f"{off['total_bytes']:.1f}",
                    "offline_total_mb": f"{off['total_mb']:.3f}",
                    "online_rounds": on["rounds"],
                    "online_p1_bytes": on["p1_sent_bytes"],
                    "online_p2_bytes": on["p2_sent_bytes"],
                    "online_total_bytes": on["total_bytes"],
                    "expected_attempts": f"{r['circuit']['expected_attempts']:.2f}",
                    "break_even_edabit_bytes": f"{be_val:.2f}" if be_val is not None else "",
                })

fieldnames = list(rows[0].keys())
with open(out_csv, "w", newline="", encoding="utf-8") as fp:
    w = csv.DictWriter(fp, fieldnames=fieldnames)
    w.writeheader()
    w.writerows(rows)

print("")
print(f"{'Level':<9} {'s':>2} {'Scope':<8} {'COT':<8} {'b/COT':>6} {'B':>2} {'b/AND':>6} {'Off(MB)':>8} {'Onl P2(B)':>10} {'BE(B)':>8}")
print("-" * 79)
for row in rows:
    be_s = f"{float(row['break_even_edabit_bytes']):>8.1f}" if row["break_even_edabit_bytes"] else f"{'--':>8}"
    print(
        f"ML-DSA-{row['level']:<2} {row['s']:>2} {row['scope']:<8} {row['cot_mode']:<8} "
        f"{float(row['cot_bits']):>6.3f} {row['bucket_size']:>2} {float(row['bits_per_triple']):>6.1f} "
        f"{float(row['offline_total_mb']):>8.3f} {int(row['online_p2_bytes']):>10,} {be_s}"
    )
PY
