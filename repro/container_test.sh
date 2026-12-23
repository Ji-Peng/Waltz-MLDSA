#!/usr/bin/env bash
# Clean-container reproducibility test from a `git archive` of HEAD.
#
# Exports only tracked files (matching an Anonymous GitHub archive without
# .git history), builds the Docker image from repro/Dockerfile, then runs
# inside an offline container (--network=none):
#   1. cmake configure + Release build
#   2. ctest -LE slow -j4
#   3. repro/run_all.sh --smoke
#   4. Verification of expected smoke CSVs, TeX tables, and check_report.md
#
# Usage: repro/container_test.sh [--ref REF] [--tag TAG] [--no-cache] [--jobs N]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

GIT_REF="HEAD"
IMAGE_TAG="waltz:container-test"
NO_CACHE=0
BUILD_JOBS="$(nproc 2>/dev/null || echo 4)"
if [[ "${BUILD_JOBS}" -gt 8 ]]; then
    BUILD_JOBS=8
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ref) GIT_REF="$2"; shift 2 ;;
        --tag) IMAGE_TAG="$2"; shift 2 ;;
        --no-cache) NO_CACHE=1; shift ;;
        --jobs) BUILD_JOBS="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 [--ref REF] [--tag TAG] [--no-cache] [--jobs N]"
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

TOTAL_T0="$(date +%s)"
STAGE="init"

if ! command -v docker >/dev/null 2>&1; then
    echo "[container_test] docker is required but not found in PATH." >&2
    echo "container_test: FAIL (stage=${STAGE}, exit=1, total=0s)" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d)"
cleanup() {
    local code=$?
    rm -rf "${WORK_DIR}"
    if [[ "${code}" -ne 0 ]]; then
        local total_t1
        total_t1="$(date +%s)"
        echo "container_test: FAIL (stage=${STAGE}, exit=${code}, total=$((total_t1 - TOTAL_T0))s)" >&2
    fi
}
trap cleanup EXIT

STAGE="archive"
echo "[container_test] Exporting tracked files from git archive (${GIT_REF})..."
git -C "${REPO_ROOT}" archive --format=tar "${GIT_REF}" | tar -xf - -C "${WORK_DIR}"

if [[ -e "${WORK_DIR}/.git" ]]; then
    echo "[container_test] Unexpected .git directory in archive." >&2
    exit 1
fi

STAGE="docker_build"
BUILD_T0="$(date +%s)"
echo "[container_test] Building container image ${IMAGE_TAG}..."
DOCKER_BUILD_ARGS=(-f repro/Dockerfile -t "${IMAGE_TAG}")
if [[ "${NO_CACHE}" -eq 1 ]]; then
    DOCKER_BUILD_ARGS+=(--no-cache)
fi
docker build "${DOCKER_BUILD_ARGS[@]}" "${WORK_DIR}"
BUILD_T1="$(date +%s)"
BUILD_SEC=$((BUILD_T1 - BUILD_T0))

IMAGE_BYTES="$(docker image inspect --format='{{.Size}}' "${IMAGE_TAG}")"
IMAGE_MB="$(( (IMAGE_BYTES + 524288) / 1048576 ))"
echo "[container_test] Image built in ${BUILD_SEC}s (${IMAGE_MB} MB)."

STAGE="default_cmd"
echo "[container_test] Checking default container command (README quick-start)..."
DEFAULT_OUT="$(docker run --rm --network=none "${IMAGE_TAG}")"
if [[ -z "${DEFAULT_OUT}" ]]; then
    echo "[container_test] Default container command produced empty output." >&2
    exit 1
fi
echo "${DEFAULT_OUT}" | head -n 5

STAGE="container_run"
RUN_T0="$(date +%s)"
TIMING_FILE="${WORK_DIR}/timings.env"

echo "[container_test] Running offline build, ctest, smoke pipeline, and output checks..."
docker run --rm --network=none \
    -e "BUILD_JOBS=${BUILD_JOBS}" \
    -v "${WORK_DIR}:/out:rw" \
    "${IMAGE_TAG}" bash -euo pipefail -c '
t_cfg0="$(date +%s)"
echo "[in-container] 1/4: cmake configure + Release build (j=${BUILD_JOBS})..."
repro/setup.sh --check
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"${BUILD_JOBS}"
t_cfg1="$(date +%s)"
echo "COMPILE_SEC=$((t_cfg1 - t_cfg0))" > /out/timings.env

echo "[in-container] 2/4: ctest -LE slow -j4..."
t_ct0="$(date +%s)"
ctest --test-dir build -LE slow -j4 --output-on-failure
t_ct1="$(date +%s)"
echo "CTEST_SEC=$((t_ct1 - t_ct0))" >> /out/timings.env

echo "[in-container] 3/4: repro/run_all.sh --smoke..."
t_sm0="$(date +%s)"
repro/run_all.sh --smoke
t_sm1="$(date +%s)"
echo "SMOKE_SEC=$((t_sm1 - t_sm0))" >> /out/timings.env

echo "[in-container] 4/4: Verifying smoke outputs..."
REQUIRED_CSVS=(
    results/csv/verify.csv
    results/csv/fips.csv
    results/csv/sign_e2e_summary.csv
    results/csv/online_bytes.csv
    results/csv/offline.csv
    results/csv/tinyot.csv
    results/csv/offline_threads.csv
    results/csv/triptych_model.csv
    results/csv/ablations.csv
    results/csv/wan.csv
)
REQUIRED_TEX=(
    results/paper-results.tex
    results/tex/numbers.tex
    results/tex/tab1_comparison.tex
    results/tex/tab2_online_offline.tex
    results/tex/tab3_cpu.tex
    results/tex/tab4_wan.tex
    results/tex/tab6_scaling.tex
    results/tex/fig_wan_latency.tex
)
REQUIRED_META=(
    results/env.txt
    results/check_report.md
)

for f in "${REQUIRED_CSVS[@]}"; do
    if [[ ! -s "${f}" ]]; then
        echo "[in-container] Missing or empty CSV: ${f}" >&2
        exit 1
    fi
    lines="$(wc -l < "${f}")"
    if [[ "${lines}" -lt 2 ]]; then
        echo "[in-container] CSV has no data rows: ${f} (${lines} lines)" >&2
        exit 1
    fi
done

for f in "${REQUIRED_TEX[@]}" "${REQUIRED_META[@]}"; do
    if [[ ! -s "${f}" ]]; then
        echo "[in-container] Missing or empty output: ${f}" >&2
        exit 1
    fi
done

if ! grep -q "\*\*0 FAIL\*\*" results/check_report.md || grep -q "| \*\*FAIL\*\* |" results/check_report.md; then
    echo "[in-container] check_report.md reported FAIL:" >&2
    cat results/check_report.md >&2
    exit 1
fi

echo "[in-container] Running anon_check on archive + generated results..."
bash repro/anon_check.sh --results-dir results

echo "[in-container] All container checks passed."
'

RUN_T1="$(date +%s)"
COMPILE_SEC=0
CTEST_SEC=0
SMOKE_SEC=0
if [[ -f "${TIMING_FILE}" ]]; then
    # shellcheck disable=SC1090
    source "${TIMING_FILE}"
fi

TOTAL_T1="$(date +%s)"
TOTAL_SEC=$((TOTAL_T1 - TOTAL_T0))
STAGE="done"

echo "container_test: PASS (image=${IMAGE_MB}MB, docker_build=${BUILD_SEC}s, compile=${COMPILE_SEC}s, ctest=${CTEST_SEC}s, smoke=${SMOKE_SEC}s, total=${TOTAL_SEC}s)"
