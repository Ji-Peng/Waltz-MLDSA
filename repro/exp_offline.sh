#!/usr/bin/env bash
# Real two-party offline preprocessing benchmark across parameter sets,
# statistical security levels (s=64 and s=40), TinyOT triple microbenchmark,
# and multi-worker offline thread scaling.
#
# Outputs:
#   results/csv/offline.csv
#   results/csv/tinyot.csv
#   results/csv/offline_threads.csv

set -euo pipefail

REPO_ROOT="${TPC_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD_DIR="${TPC_BUILD_DIR:-${REPO_ROOT}/build}"
RESULTS_DIR="${TPC_RESULTS_DIR:-${REPO_ROOT}/results}"
MODE="${TPC_MODE:-quick}"
SETS="${TPC_SETS:-44}"
NPROC="${TPC_NPROC:-$(nproc 2>/dev/null || echo 4)}"

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw/offline"
OFF_CSV="${RESULTS_DIR}/csv/offline.csv"
TINY_CSV="${RESULTS_DIR}/csv/tinyot.csv"
THR_CSV="${RESULTS_DIR}/csv/offline_threads.csv"
rm -f "${OFF_CSV}" "${TINY_CSV}" "${THR_CSV}"

IFS=',' read -r -a LEVEL_ARR <<< "${SETS}"

case "${MODE}" in
    smoke)
        SECS=("64")
        NUM_GROUPS=1
        TINY_REPS=1
        WORKER_LIST=(1)
        THR_GROUPS=1
        ;;
    quick)
        SECS=("64" "40")
        NUM_GROUPS=2
        TINY_REPS=1
        WORKER_LIST=(1 2)
        if [[ "${NPROC}" -ge 8 ]]; then
            WORKER_LIST=(1 2 4)
        fi
        THR_GROUPS=1
        ;;
    full)
        SECS=("64" "40")
        NUM_GROUPS=4
        TINY_REPS=3
        WORKER_LIST=(1 2 4 8 16)
        THR_GROUPS=2
        ;;
esac

cd "${REPO_ROOT}"

# 1. Per-level, per-s real offline preprocessing breakdown
for s in "${SECS[@]}"; do
    for lv in "${LEVEL_ARR[@]}"; do
        LOG="${RESULTS_DIR}/raw/offline/offline_L${lv}_s${s}.log"
        "${BUILD_DIR}/bench_offline" \
            -l "${lv}" -s "${s}" -n "${NUM_GROUPS}" -c "${OFF_CSV}" \
            | tee "${LOG}"
    done
done

# 2. TinyOT authenticated AND triple microbenchmark (n = 2^20)
TINY_LOG="${RESULTS_DIR}/raw/offline/tinyot.log"
"${BUILD_DIR}/bench_tinyot" 20 "${TINY_REPS}" | tee "${TINY_LOG}"
python3 - "${TINY_LOG}" "${TINY_CSV}" <<'PY'
import csv, re, sys

log_path, csv_path = sys.argv[1], sys.argv[2]
lines = open(log_path, encoding="utf-8").read().splitlines()
rows = []
i = 0
while i < len(lines):
    m = re.match(
        r"^\s*(40|64)\s+(\d+)\s+(\d+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*$",
        lines[i],
    )
    if m:
        setup_b = 0
        if i + 1 < len(lines):
            m2 = re.search(r"one-time setup\s+(\d+)\s+bytes", lines[i + 1])
            if m2:
                setup_b = int(m2.group(1))
        rows.append([
            int(m.group(1)), int(m.group(2)), int(m.group(3)),
            float(m.group(4)), float(m.group(5)), float(m.group(6)),
            float(m.group(7)), float(m.group(8)), setup_b,
        ])
    i += 1

with open(csv_path, "w", newline="", encoding="utf-8") as fp:
    w = csv.writer(fp)
    w.writerow([
        "s", "bucket", "n", "bits_per_triple", "model_bits",
        "cot_bits", "seconds", "triples_per_sec", "setup_bytes",
    ])
    w.writerows(rows)
PY

# 3. Offline multi-worker thread scaling (independent parallel pairings, ML-DSA-44, s=64)
MEM_TOTAL_MB="$(awk '/^MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 16384)"
# Respect a container or batch-job memory limit when it is lower than the host total
# (cgroup v2 path of this process and its ancestors, then cgroup v1); TPC_MEM_LIMIT_MB overrides.
mem_limit_mb() {
    local rel dir lim best=0
    rel="$(awk -F: '$1 == "0" {print $3}' /proc/self/cgroup 2>/dev/null)"
    dir="/sys/fs/cgroup${rel}"
    while [ -n "$rel" ]; do
        if [ -r "$dir/memory.max" ]; then
            lim="$(cat "$dir/memory.max")"
            if [ "$lim" != "max" ]; then
                lim=$((lim / 1048576))
                if [ "$best" -eq 0 ] || [ "$lim" -lt "$best" ]; then best=$lim; fi
            fi
        fi
        case "$dir" in /sys/fs/cgroup | /sys/fs/cgroup/) break ;; esac
        dir="$(dirname "$dir")"
    done
    if [ -r /sys/fs/cgroup/memory/memory.limit_in_bytes ]; then
        lim=$(( $(cat /sys/fs/cgroup/memory/memory.limit_in_bytes) / 1048576 ))
        if [ "$best" -eq 0 ] || [ "$lim" -lt "$best" ]; then best=$lim; fi
    fi
    echo "$best"
}
LIM_MB="${TPC_MEM_LIMIT_MB:-$(mem_limit_mb)}"
if [ "${LIM_MB:-0}" -gt 0 ] && [ "$LIM_MB" -lt "$MEM_TOTAL_MB" ]; then
    MEM_TOTAL_MB="$LIM_MB"
fi
echo "[offline] Memory available for workers: ${MEM_TOTAL_MB} MB"
echo "level,s,workers,groups_per_worker,attempts_per_group,total_attempts,wall_ms_total,prep_ms_max,att_per_sec_prep,ms_per_att_amortised" > "${THR_CSV}"
for W in "${WORKER_LIST[@]}"; do
    # Skip worker counts exceeding available CPUs or ~5.2 GB RAM per two-party worker
    if [[ "${W}" -gt 1 && "${W}" -gt "${NPROC}" ]]; then
        echo "[offline] Skipping W=${W} workers (exceeds ${NPROC} available CPUs)."
        continue
    fi
    if [[ "${W}" -gt 1 && $((W * 5200)) -gt "${MEM_TOTAL_MB}" ]]; then
        echo "[offline] Skipping W=${W} workers (needs ~$((W * 5200)) MB, host has ${MEM_TOTAL_MB} MB)."
        continue
    fi
    WDIR="${RESULTS_DIR}/raw/offline/scale_w${W}"
    mkdir -p "${WDIR}"

    # A scaling point deliberately oversubscribes the host; if any worker
    # fails, keep its log and measure the point once more before giving up.
    SCALE_OK=0
    for TRY in 1 2; do
        rm -f "${WDIR}"/w_*.csv "${WDIR}"/w_*.log
        T0_NS="$(date +%s%N)"
        PIDS=()
        for ((w = 0; w < W; w++)); do
            "${BUILD_DIR}/bench_offline" -l 44 -s 64 -n "${THR_GROUPS}" \
                -c "${WDIR}/w_${w}.csv" > "${WDIR}/w_${w}.log" 2>&1 &
            PIDS+=($!)
        done
        NFAIL=0
        for pid in "${PIDS[@]}"; do
            wait "${pid}" || NFAIL=$((NFAIL + 1))
        done
        T1_NS="$(date +%s%N)"
        if [[ "${NFAIL}" -eq 0 ]]; then
            SCALE_OK=1
            break
        fi
        echo "[offline] W=${W}: ${NFAIL} worker(s) failed (attempt ${TRY}):"
        grep -h "failed" "${WDIR}"/w_*.log | sort | uniq -c || true
        mkdir -p "${WDIR}/failed_try${TRY}"
        cp "${WDIR}"/w_*.log "${WDIR}/failed_try${TRY}/"
    done
    if [[ "${SCALE_OK}" -ne 1 ]]; then
        echo "[offline] W=${W}: scaling point skipped after two failed attempts." >&2
        continue
    fi
    WALL_MS="$(python3 -c "print(f'{(${T1_NS} - ${T0_NS}) / 1e6:.2f}')")"

    python3 - "${WDIR}" "${W}" "${THR_GROUPS}" "${WALL_MS}" "${THR_CSV}" <<'PY'
import csv, glob, sys

wdir, w_str, g_str, wall_ms_str, out_csv = sys.argv[1:6]
W = int(w_str)
G = int(g_str)
wall_ms_total = float(wall_ms_str)

prep_totals = []
att_per_group = 3
for path in sorted(glob.glob(f"{wdir}/w_*.csv")):
    with open(path, newline="", encoding="utf-8") as fp:
        for row in csv.DictReader(fp):
            att_per_group = int(row["group_attempts"])
            # row["wall_ms"] is ms per attempt during prep groups
            prep_totals.append(float(row["wall_ms"]) * att_per_group * G)

prep_ms_max = max(prep_totals) if prep_totals else wall_ms_total
total_attempts = W * G * att_per_group
att_per_sec = total_attempts / (prep_ms_max / 1000.0) if prep_ms_max > 0 else 0.0
ms_per_att = prep_ms_max / total_attempts if total_attempts > 0 else 0.0

with open(out_csv, "a", newline="", encoding="utf-8") as fp:
    csv.writer(fp).writerow([
        44, 64, W, G, att_per_group, total_attempts,
        f"{wall_ms_total:.2f}", f"{prep_ms_max:.2f}",
        f"{att_per_sec:.4f}", f"{ms_per_att:.2f}",
    ])
print(f"  [scale] W={W} workers: {total_attempts} attempts, prep_max={prep_ms_max:.1f} ms, {att_per_sec:.3f} att/s ({ms_per_att:.1f} ms/att)")
PY
done
