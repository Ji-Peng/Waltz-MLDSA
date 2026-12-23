#!/usr/bin/env bash
# Main reproduction entry point for the two-party ML-DSA signing artifact.
#
# Usage:
#   repro/run_all.sh [--smoke|--quick|--full] [--only g1,g2] [--skip g1,g2]
#                    [--sets 44,65,87] [--results-dir DIR] [--seed SEED]
#                    [--tex-only] [--no-build]
#
# Modes:
#   --smoke   Build, core tests, minimal ML-DSA-44 sanity check (~3 min).
#   --quick   ML-DSA-44 only, lan and wan50, small counts (~10-25 min on 2-4 cores).
#   --full    ML-DSA-44/65/87, s=64 and s=40, lan/wan50/mobile, >=1,000 sigs/point,
#             and offline thread scaling.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

MODE="quick"
ONLY_GROUPS=""
SKIP_GROUPS=""
SETS=""
RESULTS_DIR="${REPO_ROOT}/results"
SEED="20261204"
TEX_ONLY=0
NO_BUILD=0
RUN_KSWEEP=0
KSWEEP_M=""

usage() {
    cat <<'EOF'
Usage: repro/run_all.sh [options]

Options:
  --smoke              Minimal sanity check (ML-DSA-44, tiny counts)
  --quick              Quick reproduction (ML-DSA-44, lan & wan50, ~10-25 min)
  --full               Full reproduction (44/65/87, s=64 & 40, lan/wan50/mobile, >=1000 sigs)
  --only g1,g2,...     Run only listed groups:
                         tests,verify,fips,sign,online,offline,triptych,wan,tables
                         (optional: offline_b13 [on in --full], ksweep)
  --skip g1,g2,...     Skip listed groups
  --ksweep             Also run optional ML-DSA-44 K-sweep (repro/exp_ksweep.sh)
  --ksweep-m N         Override signature count per point for --ksweep (default: 1000)
  --sets 44,65,87      Override ML-DSA parameter sets
  --results-dir DIR    Output directory (default: results)
  --seed N             Deterministic PRNG seed (default: 20261204)
  --tex-only           Regenerate LaTeX tables and PDF from existing CSVs
  --no-build           Skip CMake configure/build step
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --smoke) MODE="smoke"; shift ;;
        --quick) MODE="quick"; shift ;;
        --full) MODE="full"; shift ;;
        --only) ONLY_GROUPS="$2"; shift 2 ;;
        --skip) SKIP_GROUPS="$2"; shift 2 ;;
        --sets) SETS="$2"; shift 2 ;;
        --results-dir) RESULTS_DIR="$2"; shift 2 ;;
        --seed) SEED="$2"; shift 2 ;;
        --tex-only) TEX_ONLY=1; shift ;;
        --no-build) NO_BUILD=1; shift ;;
        --ksweep) RUN_KSWEEP=1; shift ;;
        --ksweep-m) KSWEEP_M="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

# Convert relative results dir to path under repo root
if [[ "${RESULTS_DIR}" != /* ]]; then
    RESULTS_DIR="${REPO_ROOT}/${RESULTS_DIR}"
fi

if [[ -z "${SETS}" ]]; then
    case "${MODE}" in
        smoke|quick) SETS="44" ;;
        full) SETS="44,65,87" ;;
    esac
fi

mkdir -p "${RESULTS_DIR}/csv" "${RESULTS_DIR}/raw" "${RESULTS_DIR}/tex"

group_enabled() {
    local g="$1"
    if [[ -n "${ONLY_GROUPS}" ]]; then
        if [[ ",${ONLY_GROUPS}," != *",${g},"* ]]; then
            return 1
        fi
    fi
    if [[ -n "${SKIP_GROUPS}" ]]; then
        if [[ ",${SKIP_GROUPS}," == *",${g},"* ]]; then
            return 1
        fi
    fi
    return 0
}

BUILD_DIR="${REPO_ROOT}/build"
NPROC="$(nproc 2>/dev/null || echo 4)"
START_EPOCH="$(date +%s)"

export TPC_REPO_ROOT="${REPO_ROOT}"
export TPC_BUILD_DIR="${BUILD_DIR}"
export TPC_RESULTS_DIR="${RESULTS_DIR}"
export TPC_MODE="${MODE}"
export TPC_SETS="${SETS}"
export TPC_SEED="${SEED}"
export TPC_NPROC="${NPROC}"

echo "=== Two-Party ML-DSA Reproduction Pipeline ==="
echo "Mode:        ${MODE}"
echo "Sets:        ${SETS}"
echo "Seed:        ${SEED}"
echo "Cores:       ${NPROC}"

if [[ "${TEX_ONLY}" -eq 0 ]]; then
    if [[ -x "${SCRIPT_DIR}/setup.sh" ]]; then
        "${SCRIPT_DIR}/setup.sh" --check
    fi

    if [[ "${NO_BUILD}" -eq 0 ]]; then
        echo ""
        echo "[build] Configuring and building Release binaries..."
        cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release
        cmake --build "${BUILD_DIR}" -j"${NPROC}"
    fi

    if [[ -x "${SCRIPT_DIR}/env_report.sh" ]]; then
        "${SCRIPT_DIR}/env_report.sh" "${BUILD_DIR}" > "${RESULTS_DIR}/env.txt"
    fi

    run_step() {
        local name="$1"
        local script="$2"
        if group_enabled "${name}"; then
            if [[ -x "${script}" ]]; then
                local t0 t1
                t0="$(date +%s)"
                echo ""
                echo "[${name}] Running $(basename "${script}")..."
                "${script}"
                t1="$(date +%s)"
                echo "[${name}] Completed in $((t1 - t0))s."
            else
                echo "[${name}] Script not yet present: ${script}" >&2
                exit 1
            fi
        fi
    }

    run_step "verify"   "${SCRIPT_DIR}/exp_verify.sh"
    run_step "fips"     "${SCRIPT_DIR}/exp_fips.sh"
    run_step "sign"     "${SCRIPT_DIR}/exp_sign.sh"
    run_step "online"   "${SCRIPT_DIR}/exp_online.sh"
    run_step "offline"  "${SCRIPT_DIR}/exp_offline.sh"
    if [[ "${MODE}" == "full" || ",${ONLY_GROUPS}," == *",offline_b13,"* ]]; then
        run_step "offline_b13" "${SCRIPT_DIR}/exp_offline_b13.sh"
    fi
    run_step "triptych" "${SCRIPT_DIR}/exp_triptych.sh"
    run_step "wan"      "${SCRIPT_DIR}/exp_wan.sh"

    if [[ "${RUN_KSWEEP}" -eq 1 || ",${ONLY_GROUPS}," == *",ksweep,"* ]]; then
        if [[ -n "${KSWEEP_M}" ]]; then
            export TPC_KSWEEP_M="${KSWEEP_M}"
        fi
        if [[ ",${SKIP_GROUPS}," != *",ksweep,"* ]]; then
            t0="$(date +%s)"
            echo ""
            echo "[ksweep] Running exp_ksweep.sh..."
            "${SCRIPT_DIR}/exp_ksweep.sh"
            t1="$(date +%s)"
            echo "[ksweep] Completed in $((t1 - t0))s."
        fi
    fi
fi

if group_enabled "tables"; then
    echo ""
    echo "[tables] Generating LaTeX tables and figure data..."
    if [[ -f "${RESULTS_DIR}/csv/offline.csv" ]]; then
        # Cost-model ablations priced at the measured COT rate of this run.
        python3 "${REPO_ROOT}/baselines/ablations.py" --results-dir "${RESULTS_DIR}" >/dev/null
    fi
    python3 "${SCRIPT_DIR}/gen_tables.py" \
        --results-dir "${RESULTS_DIR}" \
        --quoted "${REPO_ROOT}/baselines/quoted.csv" \
        --mode "${MODE}"

    if [[ -f "${SCRIPT_DIR}/check_results.py" ]]; then
        python3 "${SCRIPT_DIR}/check_results.py" \
            --results-dir "${RESULTS_DIR}" \
            --manifest "${SCRIPT_DIR}/manifest.json" \
            --mode "${MODE}"
    fi

    if command -v pdflatex >/dev/null 2>&1; then
        echo "[tables] Compiling results/paper-results.tex with pdflatex..."
        (
            cd "${RESULTS_DIR}"
            pdflatex -interaction=nonstopmode -halt-on-error -synctex=1 paper-results.tex \
                > "${RESULTS_DIR}/raw/pdflatex_pass1.log" 2>&1
            pdflatex -interaction=nonstopmode -halt-on-error -synctex=1 paper-results.tex \
                > "${RESULTS_DIR}/raw/pdflatex_pass2.log" 2>&1
        )
        echo "[tables] Built ${RESULTS_DIR}/paper-results.pdf"
    else
        echo "[tables] pdflatex not found; skipping PDF compilation (paper-results.tex generated)."
    fi
fi

END_EPOCH="$(date +%s)"
echo ""
echo "=== Reproduction finished in $((END_EPOCH - START_EPOCH))s ==="
if [[ -f "${RESULTS_DIR}/check_report.md" ]]; then
    cat "${RESULTS_DIR}/check_report.md"
fi
