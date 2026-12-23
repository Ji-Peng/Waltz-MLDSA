#!/usr/bin/env bash
# End-to-end two-process TCP benchmark using the real offline path
# (distributed key generation + real circuit/table/commitment preprocessing)
# followed by online signing under lan and wan50 profiles.
#
# Outputs:
#   results/csv/sign_e2e_summary.csv
#   results/raw/sign/sign_e2e_L<lv>_s<s>_<prof>_K<K>.csv

set -euo pipefail

REPO_ROOT="${TPC_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD_DIR="${TPC_BUILD_DIR:-${REPO_ROOT}/build}"
RESULTS_DIR="${TPC_RESULTS_DIR:-${REPO_ROOT}/results}"
MODE="${TPC_MODE:-quick}"
SETS="${TPC_SETS:-44}"
SEED="${TPC_SEED:-20261204}"

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw/sign"
SUM_CSV="${RESULTS_DIR}/csv/sign_e2e_summary.csv"
rm -f "${SUM_CSV}"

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
        MSGS=2
        PROFILES=("lan")
        ;;
    quick)
        MSGS=4
        PROFILES=("lan" "wan50")
        ;;
    full)
        MSGS="${TPC_SIGN_E2E_M:-50}"
        PROFILES=("lan" "wan50" "mobile")
        ;;
esac

cd "${REPO_ROOT}"
for lv in "${LEVEL_ARR[@]}"; do
    K="$(default_k "${lv}")"
    for prof in "${PROFILES[@]}"; do
        ROWS_CSV="${RESULTS_DIR}/raw/sign/sign_e2e_L${lv}_s64_${prof}_K${K}.csv"
        LOG="${RESULTS_DIR}/raw/sign/sign_e2e_L${lv}_s64_${prof}_K${K}.log"
        "${BUILD_DIR}/bench_sign" \
            -l "${lv}" -s 64 -p "${prof}" -M "${MSGS}" -K "${K}" \
            --seed "${SEED}" \
            -c "${ROWS_CSV}" -S "${SUM_CSV}" \
            | tee "${LOG}"
    done
done
