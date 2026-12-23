#!/usr/bin/env bash
# Parallel-attempt (K) sweep for ML-DSA-44 under wan50 and mobile profiles.
#
# Runs bench_sign (-D) at ML-DSA-44 (s = 64) for K in {1, 2, 4, 6, 8} across
# wan50 and mobile with M signatures per point (default M = 1000).
#
# Outputs:
#   <results_dir>/csv/ksweep.csv
#   <results_dir>/raw/ksweep/ksweep_L44_<prof>_K<K>.csv
#
# Usage:
#   repro/exp_ksweep.sh [-M messages] [--results-dir DIR]
#                       [--build-dir DIR] [--seed N]

set -euo pipefail

REPO_ROOT="${TPC_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD_DIR="${TPC_BUILD_DIR:-${REPO_ROOT}/build}"
RESULTS_DIR="${TPC_RESULTS_DIR:-${REPO_ROOT}/results}"
SEED="${TPC_SEED:-20261204}"
MSGS="${TPC_KSWEEP_M:-1000}"

usage() {
    cat <<'EOF'
Usage: repro/exp_ksweep.sh [options]

Options:
  -M, --messages N     Signatures per (profile, K) point (default: 1000)
  --results-dir DIR    Output results directory (default: results)
  --build-dir DIR      CMake build directory (default: build)
  --seed N             Deterministic PRNG seed (default: 20261204)
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -M|--messages) MSGS="$2"; shift 2 ;;
        --results-dir) RESULTS_DIR="$2"; shift 2 ;;
        --build-dir) BUILD_DIR="$2"; shift 2 ;;
        --seed) SEED="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "${RESULTS_DIR}" != /* ]]; then
    RESULTS_DIR="${REPO_ROOT}/${RESULTS_DIR}"
fi
if [[ "${BUILD_DIR}" != /* ]]; then
    BUILD_DIR="${REPO_ROOT}/${BUILD_DIR}"
fi

if ! [[ "${MSGS}" =~ ^[1-9][0-9]*$ ]]; then
    echo "exp_ksweep.sh: -M must be a positive integer (got '${MSGS}')" >&2
    exit 2
fi

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw/ksweep"
OUT_CSV="${RESULTS_DIR}/csv/ksweep.csv"
RAW_SUM="${RESULTS_DIR}/raw/ksweep/ksweep_summary_raw.csv"
rm -f "${OUT_CSV}" "${RAW_SUM}"

PROFILES=("wan50" "mobile")
KS=(1 2 4 6 8)

cd "${REPO_ROOT}"
for prof in "${PROFILES[@]}"; do
    for K in "${KS[@]}"; do
        ROWS_CSV="${RESULTS_DIR}/raw/ksweep/ksweep_L44_${prof}_K${K}.csv"
        LOG="${RESULTS_DIR}/raw/ksweep/ksweep_L44_${prof}_K${K}.log"
        "${BUILD_DIR}/bench_sign" -D \
            -l 44 -s 64 -p "${prof}" -M "${MSGS}" -K "${K}" \
            --seed "${SEED}" \
            -c "${ROWS_CSV}" -S "${RAW_SUM}" \
            | tee "${LOG}"
    done
done

python3 - "${RAW_SUM}" "${RESULTS_DIR}/csv/offline.csv" "${OUT_CSV}" <<'PY'
import csv
import os
import sys

raw_sum, off_csv, out_csv = sys.argv[1:4]

offline_mb_per_att = None
if os.path.isfile(off_csv):
    with open(off_csv, newline="", encoding="utf-8") as fp:
        for row in csv.DictReader(fp):
            if row.get("level") == "44" and row.get("s") == "64":
                tot = float(row.get("total_bytes") or 0.0)
                if tot > 0.0:
                    offline_mb_per_att = tot / 1e6
                    break

rows = []
with open(raw_sum, newline="", encoding="utf-8") as fp:
    for row in csv.DictReader(fp):
        if row.get("kind") != "tpc":
            continue
        att_mean = float(row["attempts_mean"])
        if offline_mb_per_att is not None:
            off_sig = f"{att_mean * offline_mb_per_att:.4f}"
        else:
            off_sig = ""
        rows.append({
            "level": int(row["level"]),
            "profile": row["profile"],
            "K": int(row["K"]),
            "attempts_mean": f"{att_mean:.4f}",
            "online_ms_median": f"{float(row['online_ms_median']):.4f}",
            "online_ms_p95": f"{float(row['online_ms_p95']):.4f}",
            "online_bytes_per_sig_mean": f"{float(row['online_bytes_per_sig_mean']):.1f}",
            "offline_mb_per_sig": off_sig,
        })

fieldnames = [
    "level",
    "profile",
    "K",
    "attempts_mean",
    "online_ms_median",
    "online_ms_p95",
    "online_bytes_per_sig_mean",
    "offline_mb_per_sig",
]
with open(out_csv, "w", newline="", encoding="utf-8") as fp:
    w = csv.DictWriter(fp, fieldnames=fieldnames)
    w.writeheader()
    w.writerows(rows)

print("")
print(f"K-sweep summary written to {out_csv}:")
hdr = (
    f"{'Level':<9} {'Profile':<8} {'K':>2} {'Att.mean':>9} "
    f"{'Med(ms)':>9} {'p95(ms)':>9} {'Onl(B/sig)':>11} {'Off(MB/sig)':>12}"
)
print(hdr)
print("-" * len(hdr))
for r in rows:
    off_disp = r["offline_mb_per_sig"] if r["offline_mb_per_sig"] else "-"
    print(
        f"ML-DSA-{r['level']:<2} {r['profile']:<8} {r['K']:>2} "
        f"{float(r['attempts_mean']):>9.2f} "
        f"{float(r['online_ms_median']):>9.2f} "
        f"{float(r['online_ms_p95']):>9.2f} "
        f"{float(r['online_bytes_per_sig_mean']):>11.1f} "
        f"{off_disp:>12}"
    )
PY
