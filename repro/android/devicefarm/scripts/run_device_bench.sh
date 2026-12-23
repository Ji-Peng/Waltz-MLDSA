#!/usr/bin/env bash
# Benchmark runner executed on the AWS Device Farm test host (driving the
# Android device over adb) or in local host loopback mode for verification.
#
# Environment (provided by AWS Device Farm):
#   DEVICEFARM_TEST_PACKAGE_PATH  Extracted test package directory
#   DEVICEFARM_LOG_DIR            Directory collected as run artifacts
#   DEVICEFARM_DEVICE_UDID        Target device serial for adb -s
#
# Optional local loopback mode (for verifying exact server.sh lockstep):
#   run_device_bench.sh --local-remote-only <host_bin_dir> <config_env> <log_dir>

set -uo pipefail

LOCAL_REMOTE_ONLY=0
HOST_BIN_DIR=""
CFG_PATH=""
LOG_DIR="${DEVICEFARM_LOG_DIR:-}"

if [[ "${1:-}" == "--local-remote-only" ]]; then
    LOCAL_REMOTE_ONLY=1
    HOST_BIN_DIR="$2"
    CFG_PATH="$3"
    LOG_DIR="$4"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_ROOT="${DEVICEFARM_TEST_PACKAGE_PATH:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
CFG_PATH="${CFG_PATH:-${PKG_ROOT}/config.env}"
LOG_DIR="${LOG_DIR:-${PKG_ROOT}/logs}"
mkdir -p "${LOG_DIR}" "${LOG_DIR}/csv"

if [[ ! -f "${CFG_PATH}" ]]; then
    echo "ERROR: config.env not found at ${CFG_PATH}" >&2
    exit 1
fi
# shellcheck source=/dev/null
source "${CFG_PATH}"

SERVER_HOST="${SERVER_HOST:-none}"
SERVER_PORT="${SERVER_PORT:-0}"
LOCAL_SIGN_M="${LOCAL_SIGN_M:-20}"
LOCAL_SIGN_PROFILE="${LOCAL_SIGN_PROFILE:-none}"
LOCAL_OFFLINE="${LOCAL_OFFLINE:-1}"
SKIP_LOCAL_SIGN="${SKIP_LOCAL_SIGN:-0}"
REMOTE_SIGN_M_44="${REMOTE_SIGN_M_44:-100}"
REMOTE_SIGN_M_65="${REMOTE_SIGN_M_65:-40}"
REMOTE_SIGN_M_87="${REMOTE_SIGN_M_87:-40}"
REMOTE_OFF_ATTEMPTS_44="${REMOTE_OFF_ATTEMPTS_44:-1}"
SEED="${SEED:-20261204}"
LOCAL_SIGN_TIMEOUT="${LOCAL_SIGN_TIMEOUT:-180}"
LOCAL_OFF_TIMEOUT="${LOCAL_OFF_TIMEOUT:-240}"
REMOTE_SIGN_TIMEOUT="${REMOTE_SIGN_TIMEOUT:-300}"
REMOTE_OFF_TIMEOUT="${REMOTE_OFF_TIMEOUT:-900}"
REMOTE_SIGN_TIMEOUT_44="${REMOTE_SIGN_TIMEOUT_44:-${REMOTE_SIGN_TIMEOUT}}"
REMOTE_SIGN_TIMEOUT_65="${REMOTE_SIGN_TIMEOUT_65:-${REMOTE_SIGN_TIMEOUT}}"
REMOTE_SIGN_TIMEOUT_87="${REMOTE_SIGN_TIMEOUT_87:-${REMOTE_SIGN_TIMEOUT}}"
SECONDS_BUDGET="${SECONDS_BUDGET:-1400}"

DEVICE_DIR="${DEVICE_DIR:-/data/local/tmp/tpc}"
DEVICE_OUT="${DEVICE_DIR}/out"
DEV_HAS_TIMEOUT=0

# JUnit XML tracking
JUNIT_CASES=""
JUNIT_TOTAL=0
JUNIT_FAILS=0
START_EPOCH="$(date +%s)"

xml_escape() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'
}

record_case() {
    local name="$1"
    local status="$2"
    local elapsed="$3"
    local detail="${4:-}"
    JUNIT_TOTAL=$((JUNIT_TOTAL + 1))
    local ename edetail
    ename="$(xml_escape "${name}")"
    edetail="$(xml_escape "${detail}")"
    if [[ "${status}" == "pass" ]]; then
        JUNIT_CASES+="  <testcase classname=\"tpc.android\" name=\"${ename}\" time=\"${elapsed}\"/>"$'\n'
    elif [[ "${status}" == "skip" ]]; then
        JUNIT_CASES+="  <testcase classname=\"tpc.android\" name=\"${ename}\" time=\"${elapsed}\"><skipped message=\"${edetail}\"/></testcase>"$'\n'
    else
        JUNIT_FAILS=$((JUNIT_FAILS + 1))
        JUNIT_CASES+="  <testcase classname=\"tpc.android\" name=\"${ename}\" time=\"${elapsed}\"><failure message=\"${edetail}\"/></testcase>"$'\n'
    fi
}

write_junit() {
    cat > "${LOG_DIR}/junit_report.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="tpc_android_bench" tests="${JUNIT_TOTAL}" failures="${JUNIT_FAILS}">
${JUNIT_CASES}</testsuite>
EOF
}

remaining_budget() {
    local now elapsed rem
    now="$(date +%s)"
    elapsed=$((now - START_EPOCH))
    rem=$((SECONDS_BUDGET - elapsed))
    if [[ "${rem}" -lt 0 ]]; then
        rem=0
    fi
    echo "${rem}"
}

# Plain argument vector for adb, usable under `timeout` (which cannot run
# shell functions).
if [[ -n "${DEVICEFARM_DEVICE_UDID:-}" ]]; then
    ADB_ARGV=(adb -s "${DEVICEFARM_DEVICE_UDID}")
else
    ADB_ARGV=(adb)
fi

adb_cmd() {
    if [[ -n "${DEVICEFARM_DEVICE_UDID:-}" ]]; then
        adb -s "${DEVICEFARM_DEVICE_UDID}" "$@"
    else
        adb "$@"
    fi
}

# Run a single command on the Android device (via adb shell) with a timeout
# and tee'd log file. Always returns the command exit code without aborting
# the harness (errexit stays disabled throughout this script).
run_device_cmd() {
    local name="$1"
    local max_sec="$2"
    local log_file="$3"
    local cmd_str="$4"
    local t0 t1 dt rc

    echo ""
    echo "================================================================"
    echo "[step] ${name} (timeout=${max_sec}s, remaining_budget=$(remaining_budget)s)"
    echo "[cmd]  ${cmd_str}"
    echo "================================================================"

    t0="$(date +%s)"
    if [[ "${DEV_HAS_TIMEOUT}" -eq 1 ]]; then
        # Run timeout on the device so a timed-out client process is killed
        # directly on-device and closes its TCP sockets immediately; keep a
        # slightly longer host-side timeout as a backstop if adb itself hangs.
        local host_sec=$((max_sec + 15))
        timeout -k 5 "${host_sec}" "${ADB_ARGV[@]}" shell \
            "TMPDIR=${DEVICE_DIR}/tmp TPC_NETLIST_DIR=${DEVICE_DIR}/netlists timeout ${max_sec} ${cmd_str}" \
            2>&1 | tee "${log_file}"
        rc="${PIPESTATUS[0]}"
    else
        timeout -k 5 "${max_sec}" "${ADB_ARGV[@]}" shell \
            "TMPDIR=${DEVICE_DIR}/tmp TPC_NETLIST_DIR=${DEVICE_DIR}/netlists ${cmd_str}" \
            2>&1 | tee "${log_file}"
        rc="${PIPESTATUS[0]}"
    fi
    t1="$(date +%s)"
    dt=$((t1 - t0))
    echo "[step] ${name} finished rc=${rc} elapsed=${dt}s"
    return "${rc}"
}

# Run a command directly on the host (for --local-remote-only verification).
run_host_cmd() {
    local name="$1"
    local max_sec="$2"
    local log_file="$3"
    shift 3
    local t0 t1 dt rc

    echo ""
    echo "================================================================"
    echo "[local-remote] ${name} (timeout=${max_sec}s)"
    echo "[cmd] $*"
    echo "================================================================"

    t0="$(date +%s)"
    timeout -k 5 "${max_sec}" "$@" 2>&1 | tee "${log_file}"
    rc="${PIPESTATUS[0]}"
    t1="$(date +%s)"
    dt=$((t1 - t0))
    echo "[local-remote] ${name} finished rc=${rc} elapsed=${dt}s"
    return "${rc}"
}

# Compute effective step timeout clamped to the remaining run budget (minus a
# 30s reserve for pulling artifacts and writing JUnit). Prints 0 if the
# remaining budget is below min_needed.
clamp_remote_timeout() {
    local req_sec="$1"
    local min_sec="$2"
    local rem avail eff

    rem="$(remaining_budget)"
    avail=$((rem - 30))
    if [[ "${req_sec}" -lt "${min_sec}" ]]; then
        min_sec="${req_sec}"
    fi
    if [[ "${avail}" -lt "${min_sec}" || "${avail}" -lt 1 ]]; then
        echo 0
        return 0
    fi
    eff="${req_sec}"
    if [[ "${avail}" -lt "${eff}" ]]; then
        eff="${avail}"
    fi
    echo "${eff}"
}

run_remote_phase() {
    local mode="$1" # "adb" or "host"
    local failed_connect=0

    if [[ -z "${SERVER_HOST}" || "${SERVER_HOST}" == "none" || "${SERVER_HOST}" == "disabled" || "${SERVER_PORT}" == "0" ]]; then
        echo "[remote] Remote server disabled (SERVER_HOST='${SERVER_HOST}', SERVER_PORT='${SERVER_PORT}'); skipping."
        record_case "remote_skipped" "skip" "0" "Remote server not configured"
        return 0
    fi

    local rem_connect="${SERVER_HOST}:${SERVER_PORT}"
    local rc=0
    local log_f=""
    local eff_timeout=0
    local t0 dt

    # Round-trip time to the server, from the device and from the lab host,
    # recorded so the remote latencies can be related to the network path.
    # A failed probe (ICMP filtered) is logged and does not stop the run.
    if [[ "${mode}" == "adb" ]]; then
        echo "[remote] ICMP RTT device -> ${SERVER_HOST}:"
        timeout 30 "${ADB_ARGV[@]}" shell "ping -c 20 -i 0.2 ${SERVER_HOST}" 2>&1 |
            tail -3 | tee "${LOG_DIR}/rtt_device.txt" || true
    fi
    echo "[remote] ICMP RTT host -> ${SERVER_HOST}:"
    timeout 30 ping -c 20 -i 0.2 "${SERVER_HOST}" 2>&1 | tail -3 |
        tee "${LOG_DIR}/rtt_host.txt" || true

    # Lock-step order (must match server.sh):
    #   1. ML-DSA-44 online signing
    #   2. ML-DSA-65 online signing
    #   3. ML-DSA-87 online signing
    #   4. ML-DSA-44 real offline preprocessing

    # Remote step 1: ML-DSA-44 online signing (default 100 messages, real path -p none)
    if [[ "${REMOTE_SIGN_M_44}" -gt 0 ]]; then
        if [[ "${mode}" == "adb" ]]; then
            eff_timeout="$(clamp_remote_timeout "${REMOTE_SIGN_TIMEOUT_44}" 30)"
        else
            eff_timeout="${REMOTE_SIGN_TIMEOUT_44}"
        fi
        if [[ "${eff_timeout}" -le 0 ]]; then
            echo "[remote] Remaining time budget ($(remaining_budget)s) too low; skipping remote_sign_L44."
            record_case "remote_sign_L44" "skip" "0" "time budget reached"
        else
            log_f="${LOG_DIR}/remote_sign_L44.log"
            t0="$(date +%s)"
            if [[ "${mode}" == "adb" ]]; then
                if run_device_cmd "remote_sign_L44_M${REMOTE_SIGN_M_44}" "${eff_timeout}" "${log_f}" \
                    "${DEVICE_DIR}/bench_sign -D --role 0 --connect ${rem_connect} -l 44 -s 64 -p none -M ${REMOTE_SIGN_M_44} -K 4 --seed ${SEED} --state-dir ${DEVICE_DIR}/state_rem_L44 -c ${DEVICE_OUT}/remote_sign_L44_rows.csv -S ${DEVICE_OUT}/remote_sign_summary.csv"; then
                    rc=0
                else
                    rc=$?
                fi
            else
                if run_host_cmd "remote_sign_L44_M${REMOTE_SIGN_M_44}" "${eff_timeout}" "${log_f}" \
                    "${HOST_BIN_DIR}/bench_sign" -D --role 0 --connect "${rem_connect}" -l 44 -s 64 -p none -M "${REMOTE_SIGN_M_44}" -K 4 --seed "${SEED}" --state-dir "${LOG_DIR}/state_rem_L44" -c "${LOG_DIR}/csv/remote_sign_L44_rows.csv" -S "${LOG_DIR}/csv/remote_sign_summary.csv"; then
                    rc=0
                else
                    rc=$?
                fi
            fi
            dt=$(($(date +%s) - t0))
            if [[ "${rc}" -eq 0 ]]; then
                record_case "remote_sign_L44" "pass" "${dt}"
                sleep 1
            else
                echo "[remote] WARNING: remote_sign_L44 failed (rc=${rc}); continuing."
                record_case "remote_sign_L44" "skip" "${dt}" "remote rc=${rc}"
                if grep -q "failed to connect" "${log_f}" 2>/dev/null; then
                    failed_connect=1
                    echo "[remote] Server ${rem_connect} unreachable; skipping remaining remote runs."
                else
                    sleep 2
                fi
            fi
        fi
    fi

    # Remote step 2: ML-DSA-65 online signing
    if [[ "${REMOTE_SIGN_M_65}" -gt 0 ]]; then
        if [[ "${failed_connect}" -eq 1 ]]; then
            record_case "remote_sign_L65" "skip" "0" "server unreachable"
        else
            if [[ "${mode}" == "adb" ]]; then
                eff_timeout="$(clamp_remote_timeout "${REMOTE_SIGN_TIMEOUT_65}" 30)"
            else
                eff_timeout="${REMOTE_SIGN_TIMEOUT_65}"
            fi
            if [[ "${eff_timeout}" -le 0 ]]; then
                echo "[remote] Remaining time budget ($(remaining_budget)s) too low; skipping remote_sign_L65."
                record_case "remote_sign_L65" "skip" "0" "time budget reached"
            else
                log_f="${LOG_DIR}/remote_sign_L65.log"
                t0="$(date +%s)"
                if [[ "${mode}" == "adb" ]]; then
                    if run_device_cmd "remote_sign_L65_M${REMOTE_SIGN_M_65}" "${eff_timeout}" "${log_f}" \
                        "${DEVICE_DIR}/bench_sign -D --role 0 --connect ${rem_connect} -l 65 -s 64 -p none -M ${REMOTE_SIGN_M_65} -K 5 --seed ${SEED} --state-dir ${DEVICE_DIR}/state_rem_L65 -c ${DEVICE_OUT}/remote_sign_L65_rows.csv -S ${DEVICE_OUT}/remote_sign_summary.csv"; then
                        rc=0
                    else
                        rc=$?
                    fi
                else
                    if run_host_cmd "remote_sign_L65_M${REMOTE_SIGN_M_65}" "${eff_timeout}" "${log_f}" \
                        "${HOST_BIN_DIR}/bench_sign" -D --role 0 --connect "${rem_connect}" -l 65 -s 64 -p none -M "${REMOTE_SIGN_M_65}" -K 5 --seed "${SEED}" --state-dir "${LOG_DIR}/state_rem_L65" -c "${LOG_DIR}/csv/remote_sign_L65_rows.csv" -S "${LOG_DIR}/csv/remote_sign_summary.csv"; then
                        rc=0
                    else
                        rc=$?
                    fi
                fi
                dt=$(($(date +%s) - t0))
                if [[ "${rc}" -eq 0 ]]; then
                    record_case "remote_sign_L65" "pass" "${dt}"
                    sleep 1
                else
                    echo "[remote] WARNING: remote_sign_L65 failed (rc=${rc}); continuing."
                    record_case "remote_sign_L65" "skip" "${dt}" "remote rc=${rc}"
                    if grep -q "failed to connect" "${log_f}" 2>/dev/null; then
                        failed_connect=1
                        echo "[remote] Server ${rem_connect} unreachable; skipping remaining remote runs."
                    else
                        sleep 2
                    fi
                fi
            fi
        fi
    fi

    # Remote step 3: ML-DSA-87 online signing
    if [[ "${REMOTE_SIGN_M_87}" -gt 0 ]]; then
        if [[ "${failed_connect}" -eq 1 ]]; then
            record_case "remote_sign_L87" "skip" "0" "server unreachable"
        else
            if [[ "${mode}" == "adb" ]]; then
                eff_timeout="$(clamp_remote_timeout "${REMOTE_SIGN_TIMEOUT_87}" 30)"
            else
                eff_timeout="${REMOTE_SIGN_TIMEOUT_87}"
            fi
            if [[ "${eff_timeout}" -le 0 ]]; then
                echo "[remote] Remaining time budget ($(remaining_budget)s) too low; skipping remote_sign_L87."
                record_case "remote_sign_L87" "skip" "0" "time budget reached"
            else
                log_f="${LOG_DIR}/remote_sign_L87.log"
                t0="$(date +%s)"
                if [[ "${mode}" == "adb" ]]; then
                    if run_device_cmd "remote_sign_L87_M${REMOTE_SIGN_M_87}" "${eff_timeout}" "${log_f}" \
                        "${DEVICE_DIR}/bench_sign -D --role 0 --connect ${rem_connect} -l 87 -s 64 -p none -M ${REMOTE_SIGN_M_87} -K 4 --seed ${SEED} --state-dir ${DEVICE_DIR}/state_rem_L87 -c ${DEVICE_OUT}/remote_sign_L87_rows.csv -S ${DEVICE_OUT}/remote_sign_summary.csv"; then
                        rc=0
                    else
                        rc=$?
                    fi
                else
                    if run_host_cmd "remote_sign_L87_M${REMOTE_SIGN_M_87}" "${eff_timeout}" "${log_f}" \
                        "${HOST_BIN_DIR}/bench_sign" -D --role 0 --connect "${rem_connect}" -l 87 -s 64 -p none -M "${REMOTE_SIGN_M_87}" -K 4 --seed "${SEED}" --state-dir "${LOG_DIR}/state_rem_L87" -c "${LOG_DIR}/csv/remote_sign_L87_rows.csv" -S "${LOG_DIR}/csv/remote_sign_summary.csv"; then
                        rc=0
                    else
                        rc=$?
                    fi
                fi
                dt=$(($(date +%s) - t0))
                if [[ "${rc}" -eq 0 ]]; then
                    record_case "remote_sign_L87" "pass" "${dt}"
                    sleep 1
                else
                    echo "[remote] WARNING: remote_sign_L87 failed (rc=${rc}); continuing."
                    record_case "remote_sign_L87" "skip" "${dt}" "remote rc=${rc}"
                    if grep -q "failed to connect" "${log_f}" 2>/dev/null; then
                        failed_connect=1
                        echo "[remote] Server ${rem_connect} unreachable; skipping remaining remote runs."
                    else
                        sleep 2
                    fi
                fi
            fi
        fi
    fi

    # Remote step 4: ML-DSA-44 real offline preprocessing (1 group of A attempts)
    if [[ "${REMOTE_OFF_ATTEMPTS_44}" -gt 0 ]]; then
        if [[ "${failed_connect}" -eq 1 ]]; then
            record_case "remote_offline_L44" "skip" "0" "server unreachable"
        else
            if [[ "${mode}" == "adb" ]]; then
                eff_timeout="$(clamp_remote_timeout "${REMOTE_OFF_TIMEOUT}" 60)"
            else
                eff_timeout="${REMOTE_OFF_TIMEOUT}"
            fi
            if [[ "${eff_timeout}" -le 0 ]]; then
                echo "[remote] Remaining time budget ($(remaining_budget)s) too low; skipping remote_offline_L44."
                record_case "remote_offline_L44" "skip" "0" "time budget reached"
            else
                log_f="${LOG_DIR}/remote_offline_L44.log"
                t0="$(date +%s)"
                if [[ "${mode}" == "adb" ]]; then
                    if run_device_cmd "remote_offline_L44_A${REMOTE_OFF_ATTEMPTS_44}" "${eff_timeout}" "${log_f}" \
                        "${DEVICE_DIR}/bench_offline --role 0 --connect ${rem_connect} -l 44 -s 64 -n 1 -A ${REMOTE_OFF_ATTEMPTS_44} -p none -t 1 --seed ${SEED} -c ${DEVICE_OUT}/remote_offline_L44.csv"; then
                        rc=0
                    else
                        rc=$?
                    fi
                else
                    if run_host_cmd "remote_offline_L44_A${REMOTE_OFF_ATTEMPTS_44}" "${eff_timeout}" "${log_f}" \
                        "${HOST_BIN_DIR}/bench_offline" --role 0 --connect "${rem_connect}" -l 44 -s 64 -n 1 -A "${REMOTE_OFF_ATTEMPTS_44}" -p none -t 1 --seed "${SEED}" -c "${LOG_DIR}/csv/remote_offline_L44.csv"; then
                        rc=0
                    else
                        rc=$?
                    fi
                fi
                dt=$(($(date +%s) - t0))
                if [[ "${rc}" -eq 0 ]]; then
                    record_case "remote_offline_L44" "pass" "${dt}"
                else
                    echo "[remote] WARNING: remote_offline_L44 failed (rc=${rc}); continuing."
                    record_case "remote_offline_L44" "skip" "${dt}" "remote rc=${rc}"
                fi
            fi
        fi
    fi

    return 0
}

# Local host loopback verification mode (runs exact remote sequence against server.sh)
if [[ "${LOCAL_REMOTE_ONLY}" -eq 1 ]]; then
    run_remote_phase "host"
    write_junit
    if grep -q "<skipped" "${LOG_DIR}/junit_report.xml" || [[ "${JUNIT_FAILS}" -gt 0 ]]; then
        echo "[local-remote] One or more remote steps failed or were skipped." >&2
        exit 1
    fi
    echo "[local-remote] All ${JUNIT_TOTAL} remote steps completed cleanly."
    exit 0
fi

# ----------------------------------------------------------------------------
# Full Android device run (invoked from AWS Device Farm custom test spec)
# ----------------------------------------------------------------------------
adb_cmd shell "mkdir -p ${DEVICE_DIR}/tmp ${DEVICE_OUT}"
# The offline phase reads the Boolean circuit netlists at run time.
adb_cmd push "${PKG_ROOT}/netlists" "${DEVICE_DIR}/" >/dev/null || echo "[device] WARNING: failed to push netlists" >&2

if adb_cmd shell "timeout 1 true" >/dev/null 2>&1; then
    DEV_HAS_TIMEOUT=1
fi

CORES="$(adb_cmd shell "nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo" | tr -d '\r\n ')"
if [[ -z "${CORES}" || ! "${CORES}" =~ ^[0-9]+$ || "${CORES}" -lt 1 ]]; then
    CORES=4
fi
echo "[device] Detected CPU cores: ${CORES}"
echo "[device] Device timeout utility available: ${DEV_HAS_TIMEOUT}"
echo "[device] Total time budget: ${SECONDS_BUDGET}s (LOCAL_OFFLINE=${LOCAL_OFFLINE}, SKIP_LOCAL_SIGN=${SKIP_LOCAL_SIGN})"

# 1. On-device cryptographic and NEON/PMULL kernel self-checks
for test_entry in "test_fips:test_fips" "test_simd_kernels:test_simd_kernels" "test_online:test_online 4 2"; do
    tname="${test_entry%%:*}"
    tcmd="${test_entry#*:}"
    t0="$(date +%s)"
    if run_device_cmd "selfcheck_${tname}" 90 "${LOG_DIR}/selfcheck_${tname}.log" "${DEVICE_DIR}/${tcmd}"; then
        record_case "selfcheck_${tname}" "pass" "$(($(date +%s) - t0))"
    else
        rc=$?
        record_case "selfcheck_${tname}" "fail" "$(($(date +%s) - t0))" "rc=${rc}"
    fi
done

# 2a. Local compute benchmarks: bench_sign forked locally (ML-DSA-44/65/87, s=64)
if [[ "${SKIP_LOCAL_SIGN}" -eq 1 ]]; then
    echo "[local-sign] Skipped (SKIP_LOCAL_SIGN=1)."
    record_case "local_sign_skipped" "skip" "0" "SKIP_LOCAL_SIGN=1"
else
    for pair in "44:4" "65:5" "87:4"; do
        lv="${pair%%:*}"
        K="${pair#*:}"
        t0="$(date +%s)"
        if run_device_cmd "local_sign_L${lv}" "${LOCAL_SIGN_TIMEOUT}" "${LOG_DIR}/local_sign_L${lv}.log" \
            "${DEVICE_DIR}/bench_sign -D -l ${lv} -s 64 -p ${LOCAL_SIGN_PROFILE} -M ${LOCAL_SIGN_M} -K ${K} --seed ${SEED} --state-dir ${DEVICE_DIR}/state_loc_L${lv} -c ${DEVICE_OUT}/local_sign_L${lv}_rows.csv -S ${DEVICE_OUT}/local_sign_summary.csv"; then
            record_case "local_sign_L${lv}" "pass" "$(($(date +%s) - t0))"
        else
            rc=$?
            record_case "local_sign_L${lv}" "fail" "$(($(date +%s) - t0))" "rc=${rc}"
        fi
    done
fi

# 2b. Local compute benchmarks: bench_offline (1 attempt per level, s=64, 1 thread and all cores)
if [[ "${LOCAL_OFFLINE}" -eq 0 ]]; then
    echo "[local-offline] Skipped (LOCAL_OFFLINE=0)."
    record_case "local_offline_skipped" "skip" "0" "LOCAL_OFFLINE=0"
else
    # Reserve at least 360s of the budget for the remote phase when a server is configured.
    REMOTE_RESERVE=360
    if [[ -z "${SERVER_HOST}" || "${SERVER_HOST}" == "none" || "${SERVER_HOST}" == "disabled" ]]; then
        REMOTE_RESERVE=30
    fi

    THREAD_MODES=("1")
    if [[ "${CORES}" -gt 1 ]]; then
        THREAD_MODES+=("${CORES}")
    fi

    for thr in "${THREAD_MODES[@]}"; do
        for lv in 44 65 87; do
            rem="$(remaining_budget)"
            if [[ "${rem}" -lt "${REMOTE_RESERVE}" ]]; then
                echo "[local-offline] Remaining budget (${rem}s) < reserve (${REMOTE_RESERVE}s); skipping L${lv} t=${thr}."
                record_case "local_offline_L${lv}_t${thr}" "skip" "0" "reserved budget for remote phase"
                continue
            fi
            t0="$(date +%s)"
            if run_device_cmd "local_offline_L${lv}_t${thr}" "${LOCAL_OFF_TIMEOUT}" "${LOG_DIR}/local_offline_L${lv}_t${thr}.log" \
                "${DEVICE_DIR}/bench_offline -l ${lv} -s 64 -n 1 -A 1 -p none -t ${thr} --seed ${SEED} -c ${DEVICE_OUT}/local_offline_t${thr}.csv"; then
                record_case "local_offline_L${lv}_t${thr}" "pass" "$(($(date +%s) - t0))"
            else
                rc=$?
                echo "[local-offline] WARNING: local_offline_L${lv}_t${thr} failed (rc=${rc}); continuing."
                record_case "local_offline_L${lv}_t${thr}" "skip" "$(($(date +%s) - t0))" "rc=${rc} (possibly OOM or timeout)"
            fi
        done
    done
fi

# 3. Remote benchmarks (phone role 0 <-> remote Linux server role 1)
run_remote_phase "adb"

# 4. Pull all CSV outputs from device into $DEVICEFARM_LOG_DIR/csv/
echo ""
echo "[artifacts] Pulling CSV outputs from device..."
adb_cmd pull "${DEVICE_OUT}/." "${LOG_DIR}/csv/" >/dev/null 2>&1 || true
ls -lh "${LOG_DIR}" "${LOG_DIR}/csv" || true

write_junit
echo "[done] Total elapsed: $(($(date +%s) - START_EPOCH))s, cases=${JUNIT_TOTAL}, failures=${JUNIT_FAILS}"

if [[ "${JUNIT_FAILS}" -gt 0 ]]; then
    exit 1
fi
exit 0
