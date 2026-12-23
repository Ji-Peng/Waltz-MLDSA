#!/usr/bin/env bash
# Verification and malicious-security negative tests -> results/csv/verify.csv

set -euo pipefail

REPO_ROOT="${TPC_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD_DIR="${TPC_BUILD_DIR:-${REPO_ROOT}/build}"
RESULTS_DIR="${TPC_RESULTS_DIR:-${REPO_ROOT}/results}"
MODE="${TPC_MODE:-quick}"

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw/verify"
OUT_CSV="${RESULTS_DIR}/csv/verify.csv"
echo "test_name,level,signatures,accepted,aborts_caught,status,seconds" > "${OUT_CSV}"

run_test() {
    local name="$1"
    local level="$2"
    local sigs="$3"
    local aborts="$4"
    shift 4
    local log="${RESULTS_DIR}/raw/verify/${name}.log"
    local t0 t1 dt status
    t0="$(date +%s)"
    if (cd "${REPO_ROOT}" && "$@" > "${log}" 2>&1); then
        status="PASS"
    else
        status="FAIL"
        echo "[verify] FAILED: ${name} (see ${log})" >&2
        tail -n 30 "${log}" >&2
        exit 1
    fi
    t1="$(date +%s)"
    dt=$((t1 - t0))
    local acc="${sigs}"
    printf "  [PASS] %-22s (%ds)\n" "${name}" "${dt}"
    echo "${name},${level},${sigs},${acc},${aborts},${status},${dt}" >> "${OUT_CSV}"
}

# Fast unit, transport, FIPS 204, primitive, and cost-model tests
run_test "test_params"         "all" 0 0 "${BUILD_DIR}/test_params"
run_test "test_net"            "all" 0 0 "${BUILD_DIR}/test_net"
run_test "test_wan"            "all" 0 0 "${BUILD_DIR}/test_wan"
run_test "test_fips"           "all" 3 0 "${BUILD_DIR}/test_fips"
run_test "test_primitives"     "all" 0 0 "${BUILD_DIR}/test_primitives"
run_test "test_triptych_model" "all" 0 0 python3 "${REPO_ROOT}/tests/test_triptych_model.py"
run_test "test_attacks"        "44"  0 6 "${BUILD_DIR}/test_attacks"

if [[ -x "${BUILD_DIR}/test_tinyot" ]]; then
    run_test "test_tinyot" "all" 0 2 "${BUILD_DIR}/test_tinyot"
fi

case "${MODE}" in
    smoke)
        run_test "test_online" "44" 20 0 "${BUILD_DIR}/test_online" 20 5
        if [[ -x "${BUILD_DIR}/test_e2e" ]]; then
            run_test "test_e2e" "44" 2 1 "${BUILD_DIR}/test_e2e" 2
        fi
        ;;
    quick)
        run_test "test_online" "44" 100 0 "${BUILD_DIR}/test_online" 100 20
        if [[ -x "${BUILD_DIR}/test_offline_units" ]]; then
            run_test "test_offline_units" "44" 0 0 "${BUILD_DIR}/test_offline_units" 44
        fi
        if [[ -x "${BUILD_DIR}/test_offline_cheat" ]]; then
            run_test "test_offline_cheat" "44" 0 18 "${BUILD_DIR}/test_offline_cheat" 44
        fi
        if [[ -x "${BUILD_DIR}/test_e2e" ]]; then
            run_test "test_e2e" "44" 5 1 "${BUILD_DIR}/test_e2e" 5
        fi
        ;;
    full)
        run_test "test_online" "all" 1000 0 "${BUILD_DIR}/test_online" 1000 1000
        if [[ -x "${BUILD_DIR}/test_offline_units" ]]; then
            run_test "test_offline_units" "all" 0 0 "${BUILD_DIR}/test_offline_units" 44 65 87
        fi
        if [[ -x "${BUILD_DIR}/test_offline_cheat" ]]; then
            run_test "test_offline_cheat" "44" 0 18 "${BUILD_DIR}/test_offline_cheat" 44
            run_test "test_offline_cheat_65" "65" 0 18 "${BUILD_DIR}/test_offline_cheat" 65
            run_test "test_offline_cheat_87" "87" 0 18 "${BUILD_DIR}/test_offline_cheat" 87
        fi
        if [[ -x "${BUILD_DIR}/test_e2e" ]]; then
            run_test "test_e2e" "44" 20 1 "${BUILD_DIR}/test_e2e" 20
        fi
        ;;
esac
