#!/usr/bin/env bash
# Emit an anonymised hardware, OS, toolchain, and binary digest report.
# Never outputs host names, user names, absolute paths, or local time zones.
#
# Usage: repro/env_report.sh [build_dir]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${1:-${REPO_ROOT}/build}"

VERSION="unknown"
if [[ -f "${REPO_ROOT}/VERSION" ]]; then
    VERSION="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
fi

GIT_COMMIT="unknown"
if command -v git >/dev/null 2>&1 && [[ -e "${REPO_ROOT}/.git" ]]; then
    if HEAD_SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null)"; then
        GIT_COMMIT="${HEAD_SHA}"
        if [[ -n "$(git -C "${REPO_ROOT}" status --porcelain 2>/dev/null)" ]]; then
            GIT_COMMIT="${HEAD_SHA} dirty"
        fi
    fi
fi

echo "artifact_version: ${VERSION}"
echo "git_commit: ${GIT_COMMIT}"
echo "utc_timestamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "os_kernel: $(uname -s) $(uname -r) $(uname -m)"

echo ""
echo "[cpu]"
if command -v lscpu >/dev/null 2>&1; then
    lscpu | awk -F: '
        /^(Architecture|Model name|CPU\(s\)|Thread\(s\) per core|Core\(s\) per socket|Socket\(s\)|CPU max MHz|CPU min MHz|CPU MHz|L1d|L1i|L2|L3)/ {
            gsub(/^[ \t]+/, "", $2);
            printf "%s: %s\n", $1, $2;
        }
    '
    FLAGS="$(lscpu | awk -F: '/^Flags:/ {print $2; exit}')"
    SELECTED=""
    for f in avx2 bmi2 aes avx512f sha_ni pclmulqdq asimd neon; do
        if [[ " ${FLAGS} " == *" ${f} "* ]]; then
            SELECTED="${SELECTED} ${f}"
        fi
    done
    echo "Relevant flags:${SELECTED:- none}"
else
    echo "cpus: $(nproc 2>/dev/null || echo unknown)"
fi

if [[ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]]; then
    echo "cpufreq_governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
else
    echo "cpufreq_governor: unavailable"
fi

if [[ -r /sys/devices/system/cpu/intel_pstate/no_turbo ]]; then
    echo "intel_no_turbo: $(cat /sys/devices/system/cpu/intel_pstate/no_turbo)"
elif [[ -r /sys/devices/system/cpu/cpufreq/boost ]]; then
    echo "cpufreq_boost: $(cat /sys/devices/system/cpu/cpufreq/boost)"
else
    echo "turbo_state: unavailable"
fi

if [[ -r /proc/loadavg ]]; then
    echo "loadavg: $(awk '{print $1, $2, $3}' /proc/loadavg)"
fi

echo ""
echo "[memory]"
if [[ -r /proc/meminfo ]]; then
    awk '/^(MemTotal|MemAvailable):/ {print $1, $2, $3}' /proc/meminfo
fi

echo ""
echo "[toolchain]"
echo "gcc: $(gcc --version 2>/dev/null | head -n 1 || echo unavailable)"
echo "g++: $(g++ --version 2>/dev/null | head -n 1 || echo unavailable)"
echo "cmake: $(cmake --version 2>/dev/null | head -n 1 || echo unavailable)"
echo "openssl: $(openssl version 2>/dev/null || echo unavailable)"
echo "python3: $(python3 --version 2>/dev/null || echo unavailable)"
if command -v pdflatex >/dev/null 2>&1; then
    echo "pdflatex: $(pdflatex --version 2>/dev/null | head -n 1)"
else
    echo "pdflatex: unavailable"
fi

echo ""
echo "[binaries_sha256]"
for bin in bench_sign bench_online bench_offline bench_tinyot bench_gmw test_e2e test_online test_attacks; do
    if [[ -f "${BUILD_DIR}/${bin}" ]]; then
        HASH="$(sha256sum "${BUILD_DIR}/${bin}" | awk '{print $1}')"
        echo "${bin}: ${HASH}"
    fi
done
