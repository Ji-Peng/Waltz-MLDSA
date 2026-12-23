#!/usr/bin/env bash
# Emulated WAN online signing latency across network profiles (lan, wan50,
# mobile) using two separate OS processes over TCP.
#
# Outputs:
#   results/csv/wan.csv
#   results/raw/wan/wan_L<lv>_<prof>_K<K>.csv

set -euo pipefail

REPO_ROOT="${TPC_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD_DIR="${TPC_BUILD_DIR:-${REPO_ROOT}/build}"
RESULTS_DIR="${TPC_RESULTS_DIR:-${REPO_ROOT}/results}"
MODE="${TPC_MODE:-quick}"
SETS="${TPC_SETS:-44}"
SEED="${TPC_SEED:-20261204}"

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw/wan"
OUT_CSV="${RESULTS_DIR}/csv/wan.csv"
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
    smoke)
        MSGS=10
        PROFILES=("lan" "wan50")
        ;;
    quick)
        MSGS=100
        PROFILES=("lan" "wan50")
        ;;
    full)
        MSGS=1000
        PROFILES=("lan" "wan50" "mobile")
        ;;
esac

cd "${REPO_ROOT}"
for lv in "${LEVEL_ARR[@]}"; do
    K_PAR="$(default_k "${lv}")"
    for prof in "${PROFILES[@]}"; do
        for K in 1 "${K_PAR}"; do
            ROWS_CSV="${RESULTS_DIR}/raw/wan/wan_L${lv}_${prof}_K${K}.csv"
            LOG="${RESULTS_DIR}/raw/wan/wan_L${lv}_${prof}_K${K}.log"
            "${BUILD_DIR}/bench_sign" -D \
                -l "${lv}" -s 64 -p "${prof}" -M "${MSGS}" -K "${K}" \
                --seed "${SEED}" \
                -c "${ROWS_CSV}" -S "${OUT_CSV}" \
                | tee "${LOG}"
        done
    done
done
