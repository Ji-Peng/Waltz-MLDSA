#!/usr/bin/env bash
# Single-worker s=64 offline preprocessing benchmark using the traffic-minimal
# Ferret LPN parameter set (TPC_FERRET=b13).
#
# Outputs:
#   results/csv/offline_b13.csv
#   results/raw/offline_b13/offline_b13_L<lv>_s64.log

set -euo pipefail

REPO_ROOT="${TPC_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD_DIR="${TPC_BUILD_DIR:-${REPO_ROOT}/build}"
RESULTS_DIR="${TPC_RESULTS_DIR:-${REPO_ROOT}/results}"
MODE="${TPC_MODE:-quick}"
SETS="${TPC_SETS:-44,65,87}"

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw/offline_b13"
OFF_CSV="${RESULTS_DIR}/csv/offline_b13.csv"
rm -f "${OFF_CSV}"

IFS=',' read -r -a LEVEL_ARR <<< "${SETS}"

case "${MODE}" in
    smoke) NUM_GROUPS=1 ;;
    quick) NUM_GROUPS=2 ;;
    full)  NUM_GROUPS=4 ;;
    *)
        echo "exp_offline_b13.sh: unknown TPC_MODE '${MODE}'" >&2
        exit 2
        ;;
esac

cd "${REPO_ROOT}"

for lv in "${LEVEL_ARR[@]}"; do
    LOG="${RESULTS_DIR}/raw/offline_b13/offline_b13_L${lv}_s64.log"
    TPC_FERRET=b13 "${BUILD_DIR}/bench_offline" \
        -l "${lv}" -s 64 -n "${NUM_GROUPS}" -c "${OFF_CSV}" \
        | tee "${LOG}"
done
