#!/usr/bin/env bash
# Remote server companion (role 1, listening on 0.0.0.0:<port>) for the
# AWS Device Farm Android client benchmark sequence. Runs on any Linux
# x86-64 or aarch64 host built with CMake (default build directory: build/).
#
# By default, loops forever (accept, run the full sequence, repeat) so the
# server can serve consecutive device runs without manual restarts. Pass
# --once to execute one full sequence and exit with status 0 on success.
#
# Lock-step order (must match scripts/run_device_bench.sh):
#   1. ML-DSA-44 online signing
#   2. ML-DSA-65 online signing
#   3. ML-DSA-87 online signing
#   4. ML-DSA-44 real offline preprocessing
#
# Usage:
#   repro/android/devicefarm/server.sh <port> [options]
#
# Options:
#   --once            Run the full remote sequence once and exit
#   --bind HOST       Bind address (default: 0.0.0.0)
#   --bin-dir DIR     Directory containing bench_sign and bench_offline
#                     (default: <repo>/build)
#   --log-dir DIR     Directory for server logs and CSVs
#                     (default: <repo>/results/android_server)
#
# Environment overrides (must match make_package.sh):
#   REMOTE_SIGN_M_44        (default: 100)
#   REMOTE_SIGN_M_65        (default: 40)
#   REMOTE_SIGN_M_87        (default: 40)
#   REMOTE_OFF_ATTEMPTS_44  (default: 1)
#   REMOTE_SIGN_TIMEOUT     Client sign timeout in s; server adds +60s (default: 300)
#   REMOTE_OFF_TIMEOUT      Client offline timeout in s; server adds +60s (default: 900)
#   SEED                    (default: 20261204)

set -uo pipefail

if [[ $# -lt 1 ]]; then
    sed -n '2,35p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
fi

PORT="$1"
shift

if [[ ! "${PORT}" =~ ^[0-9]+$ ]] || [[ "${PORT}" -lt 1 || "${PORT}" -gt 65535 ]]; then
    echo "ERROR: invalid port '${PORT}'" >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

RUN_ONCE=0
BIND_HOST="${BIND_HOST:-0.0.0.0}"
BIN_DIR="${BIN_DIR:-${REPO_ROOT}/build}"
LOG_DIR="${LOG_DIR:-${REPO_ROOT}/results/android_server}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --once) RUN_ONCE=1; shift ;;
        --bind) BIND_HOST="$2"; shift 2 ;;
        --bin-dir) BIN_DIR="$2"; shift 2 ;;
        --log-dir) LOG_DIR="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,35p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

REMOTE_SIGN_M_44="${REMOTE_SIGN_M_44:-100}"
REMOTE_SIGN_M_65="${REMOTE_SIGN_M_65:-40}"
REMOTE_SIGN_M_87="${REMOTE_SIGN_M_87:-40}"
REMOTE_OFF_ATTEMPTS_44="${REMOTE_OFF_ATTEMPTS_44:-1}"
REMOTE_SIGN_TIMEOUT="${REMOTE_SIGN_TIMEOUT:-300}"
REMOTE_OFF_TIMEOUT="${REMOTE_OFF_TIMEOUT:-900}"
SERVER_TIMEOUT_PAD="${SERVER_TIMEOUT_PAD:-60}"
SEED="${SEED:-20261204}"

SERVER_SIGN_TIMEOUT=$((REMOTE_SIGN_TIMEOUT + SERVER_TIMEOUT_PAD))
SERVER_OFF_TIMEOUT=$((REMOTE_OFF_TIMEOUT + SERVER_TIMEOUT_PAD))

for b in bench_offline bench_sign; do
    if [[ ! -x "${BIN_DIR}/${b}" ]]; then
        echo "ERROR: missing server executable ${BIN_DIR}/${b}" >&2
        exit 1
    fi
done

export TPC_NETLIST_DIR="${TPC_NETLIST_DIR:-${REPO_ROOT}/tools/circuit/netlists}"

mkdir -p "${LOG_DIR}" || exit 1
LISTEN_SPEC="${BIND_HOST}:${PORT}"

# Run one server step with its own timeout so a client failure or timeout
# never leaves the server blocked forever on that step. Always returns the
# step exit code without aborting the sequence.
run_server_step() {
    local label="$1"
    local max_sec="$2"
    local log_file="$3"
    shift 3
    local t0 t1 dt rc

    echo "[server] ${label} (timeout=${max_sec}s) on ${LISTEN_SPEC}..."
    t0="$(date +%s)"
    timeout -k 10 "${max_sec}" "$@" 2>&1 | tee "${log_file}"
    rc="${PIPESTATUS[0]}"
    t1="$(date +%s)"
    dt=$((t1 - t0))
    if [[ "${rc}" -eq 0 ]]; then
        echo "[server] ${label} finished rc=0 elapsed=${dt}s"
    elif [[ "${rc}" -eq 124 ]]; then
        echo "[server] WARNING: ${label} timed out after ${dt}s (rc=124); continuing to next step." >&2
    else
        echo "[server] WARNING: ${label} failed rc=${rc} elapsed=${dt}s; continuing to next step." >&2
    fi
    # tpc_net_tcp_listen() sets SO_REUSEADDR, and bench_sign closes its listen
    # fd before running the protocol; pause briefly so any peer FIN/RST settles
    # before the next step binds LISTEN_SPEC.
    sleep 1
    return "${rc}"
}

run_one_sequence() {
    local seq_id="$1"
    local sdir="${LOG_DIR}/run_${seq_id}"
    local failures=0
    mkdir -p "${sdir}" || return 1
    echo ""
    echo "================================================================"
    echo "[server] Sequence #${seq_id} listening on ${LISTEN_SPEC} ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
    echo "[server] Params: M44=${REMOTE_SIGN_M_44} M65=${REMOTE_SIGN_M_65} M87=${REMOTE_SIGN_M_87} off_A44=${REMOTE_OFF_ATTEMPTS_44} seed=${SEED}"
    echo "[server] Timeouts: sign=${SERVER_SIGN_TIMEOUT}s offline=${SERVER_OFF_TIMEOUT}s"
    echo "================================================================"

    # Step 1: ML-DSA-44 online signing
    if [[ "${REMOTE_SIGN_M_44}" -gt 0 ]]; then
        if ! run_server_step "[1/4] ML-DSA-44 online signing (M=${REMOTE_SIGN_M_44}, K=4)" \
            "${SERVER_SIGN_TIMEOUT}" "${sdir}/server_sign_L44.log" \
            "${BIN_DIR}/bench_sign" -D \
                --role 1 --listen "${LISTEN_SPEC}" \
                -l 44 -s 64 -p none -M "${REMOTE_SIGN_M_44}" -K 4 \
                --seed "${SEED}" \
                --state-dir "${sdir}/state_L44" \
                -c "${sdir}/server_sign_L44_rows.csv" \
                -S "${sdir}/server_sign_summary.csv"; then
            failures=$((failures + 1))
        fi
    fi

    # Step 2: ML-DSA-65 online signing
    if [[ "${REMOTE_SIGN_M_65}" -gt 0 ]]; then
        if ! run_server_step "[2/4] ML-DSA-65 online signing (M=${REMOTE_SIGN_M_65}, K=5)" \
            "${SERVER_SIGN_TIMEOUT}" "${sdir}/server_sign_L65.log" \
            "${BIN_DIR}/bench_sign" -D \
                --role 1 --listen "${LISTEN_SPEC}" \
                -l 65 -s 64 -p none -M "${REMOTE_SIGN_M_65}" -K 5 \
                --seed "${SEED}" \
                --state-dir "${sdir}/state_L65" \
                -c "${sdir}/server_sign_L65_rows.csv" \
                -S "${sdir}/server_sign_summary.csv"; then
            failures=$((failures + 1))
        fi
    fi

    # Step 3: ML-DSA-87 online signing
    if [[ "${REMOTE_SIGN_M_87}" -gt 0 ]]; then
        if ! run_server_step "[3/4] ML-DSA-87 online signing (M=${REMOTE_SIGN_M_87}, K=4)" \
            "${SERVER_SIGN_TIMEOUT}" "${sdir}/server_sign_L87.log" \
            "${BIN_DIR}/bench_sign" -D \
                --role 1 --listen "${LISTEN_SPEC}" \
                -l 87 -s 64 -p none -M "${REMOTE_SIGN_M_87}" -K 4 \
                --seed "${SEED}" \
                --state-dir "${sdir}/state_L87" \
                -c "${sdir}/server_sign_L87_rows.csv" \
                -S "${sdir}/server_sign_summary.csv"; then
            failures=$((failures + 1))
        fi
    fi

    # Step 4: ML-DSA-44 real offline preprocessing (1 group of A attempts)
    if [[ "${REMOTE_OFF_ATTEMPTS_44}" -gt 0 ]]; then
        if ! run_server_step "[4/4] ML-DSA-44 offline (A=${REMOTE_OFF_ATTEMPTS_44})" \
            "${SERVER_OFF_TIMEOUT}" "${sdir}/server_offline_L44.log" \
            "${BIN_DIR}/bench_offline" \
                --role 1 --listen "${LISTEN_SPEC}" \
                -l 44 -s 64 -n 1 -A "${REMOTE_OFF_ATTEMPTS_44}" -p none -t 1 \
                --seed "${SEED}" \
                -c "${sdir}/server_offline_L44.csv"; then
            failures=$((failures + 1))
        fi
    fi

    echo "[server] Sequence #${seq_id} complete (step_failures=${failures}). Logs in ${sdir}"
    return "${failures}"
}

if [[ "${RUN_ONCE}" -eq 1 ]]; then
    run_one_sequence 1
    exit $?
fi

SEQ=1
while true; do
    if ! run_one_sequence "${SEQ}"; then
        rc=$?
        echo "[server] Sequence #${SEQ} finished with ${rc} step failure(s); resetting listener for next run." >&2
    fi
    SEQ=$((SEQ + 1))
done
