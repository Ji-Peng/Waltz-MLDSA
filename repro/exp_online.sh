#!/usr/bin/env bash
# Online signing communication and LAN CPU benchmark over two TCP processes.
# Uses seeded dealer stand-in for high-count statistical sampling of the exact
# three-round online protocol (real end-to-end preprocessing is measured in
# exp_sign.sh and exp_offline.sh).
#
# Outputs:
#   results/csv/online_bytes.csv
#   results/raw/online/online_L<lv>_K<K>.csv

set -euo pipefail

REPO_ROOT="${TPC_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD_DIR="${TPC_BUILD_DIR:-${REPO_ROOT}/build}"
RESULTS_DIR="${TPC_RESULTS_DIR:-${REPO_ROOT}/results}"
MODE="${TPC_MODE:-quick}"
SETS="${TPC_SETS:-44}"
SEED="${TPC_SEED:-20261204}"

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw/online"
OUT_CSV="${RESULTS_DIR}/csv/online_bytes.csv"
rm -f "${OUT_CSV}"

IFS=',' read -r -a LEVEL_ARR <<< "${SETS}"

default_k() {
    case "$1" in
        44) echo 4 ;;
        65) echo 5 ;;
        87) echo 4 ;;
        *)  echo 4 ;;
    esac
}

case "${MODE}" in
    smoke) MSGS=20 ;;
    quick) MSGS=100 ;;
    full)  MSGS=1000 ;;
esac

cd "${REPO_ROOT}"
for lv in "${LEVEL_ARR[@]}"; do
    K_PAR="$(default_k "${lv}")"
    for K in 1 "${K_PAR}"; do
        ROWS_CSV="${RESULTS_DIR}/raw/online/online_L${lv}_K${K}.csv"
        LOG="${RESULTS_DIR}/raw/online/online_L${lv}_K${K}.log"
        "${BUILD_DIR}/bench_sign" -D \
            -l "${lv}" -s 64 -p lan -M "${MSGS}" -K "${K}" \
            --seed "${SEED}" \
            -c "${ROWS_CSV}" -S "${OUT_CSV}" \
            | tee "${LOG}"
    done
done
