#!/usr/bin/env bash
# Single-party FIPS 204 sign/verify baseline using vendored mldsa-native.
# Outputs results/csv/fips.csv.

set -euo pipefail

REPO_ROOT="${TPC_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD_DIR="${TPC_BUILD_DIR:-${REPO_ROOT}/build}"
RESULTS_DIR="${TPC_RESULTS_DIR:-${REPO_ROOT}/results}"
MODE="${TPC_MODE:-quick}"
SEED="${TPC_SEED:-20261204}"

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw/fips"
OUT_CSV="${RESULTS_DIR}/csv/fips.csv"
rm -f "${OUT_CSV}"

case "${MODE}" in
    smoke) ITERS=200 ;;
    quick) ITERS=1000 ;;
    full)  ITERS=10000 ;;
esac

for lv in 44 65 87; do
    "${BUILD_DIR}/bench_sign" --fips-only -l "${lv}" -F "${ITERS}" \
        --seed "${SEED}" -S "${OUT_CSV}" \
        | tee "${RESULTS_DIR}/raw/fips/fips_${lv}.log"
done
