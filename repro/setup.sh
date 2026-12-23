#!/usr/bin/env bash
# Check build and reproduction prerequisites without requiring root.
#
# Usage: repro/setup.sh [--check]

set -euo pipefail

MODE="${1:---check}"
if [[ "${MODE}" != "--check" ]]; then
    echo "Usage: $0 [--check]" >&2
    exit 2
fi

MISSING=0
WARNINGS=0

check_cmd() {
    local cmd="$1"
    local desc="$2"
    local required="${3:-1}"
    if command -v "${cmd}" >/dev/null 2>&1; then
        printf "  [ok]   %-14s %s\n" "${cmd}" "${desc}"
    elif [[ "${required}" -eq 1 ]]; then
        printf "  [FAIL] %-14s missing (%s)\n" "${cmd}" "${desc}"
        MISSING=$((MISSING + 1))
    else
        printf "  [warn] %-14s missing (%s; optional)\n" "${cmd}" "${desc}"
        WARNINGS=$((WARNINGS + 1))
    fi
}

echo "Checking prerequisites..."
check_cmd cmake    "CMake >= 3.25 for build" 1
check_cmd gcc      "C11 compiler" 1
check_cmd g++      "C++20 compiler for OT backend" 1
check_cmd python3  "Python 3.10+ (standard library only)" 1
check_cmd taskset  "CPU pinning (util-linux)" 0
check_cmd pdflatex "LaTeX PDF generation" 0
check_cmd latexmk  "LaTeX build driver" 0

# Check OpenSSL 3 headers via pkg-config or standard include path
if pkg-config --exists openssl 2>/dev/null || [[ -f /usr/include/openssl/evp.h ]]; then
    printf "  [ok]   %-14s %s\n" "openssl-dev" "OpenSSL development headers"
else
    printf "  [FAIL] %-14s missing (install libssl-dev or set OPENSSL_ROOT_DIR)\n" "openssl-dev"
    MISSING=$((MISSING + 1))
fi

# Check Python version >= 3.10
if command -v python3 >/dev/null 2>&1; then
    if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
        printf "  [ok]   %-14s %s\n" "python>=3.10" "$(python3 --version)"
    else
        printf "  [FAIL] %-14s need Python 3.10+, found %s\n" "python>=3.10" "$(python3 --version)"
        MISSING=$((MISSING + 1))
    fi
fi

# Check optional SAT solver for formal netlist equivalence tests (test_equiv)
if command -v cadical >/dev/null 2>&1 || command -v kissat >/dev/null 2>&1 \
    || command -v minisat >/dev/null 2>&1 \
    || python3 -c 'import pysat' >/dev/null 2>&1; then
    printf "  [ok]   %-14s %s\n" "sat-solver" "SAT solver present for test_equiv"
else
    printf "  [warn] %-14s missing (install cadical or python-sat for test_equiv)\n" "sat-solver"
    WARNINGS=$((WARNINGS + 1))
fi

# Check optional TeX packages
if command -v kpsewhich >/dev/null 2>&1; then
    for pkg in tabularray.sty pgfplots.sty booktabs.sty; do
        if kpsewhich "${pkg}" >/dev/null 2>&1; then
            printf "  [ok]   %-14s TeX package present\n" "${pkg}"
        else
            printf "  [warn] %-14s missing (PDF build needs texlive-latex-extra, texlive-pictures)\n" "${pkg}"
            WARNINGS=$((WARNINGS + 1))
        fi
    done
fi

if [[ "${MISSING}" -gt 0 ]]; then
    echo "Setup check failed: ${MISSING} required item(s) missing." >&2
    exit 1
fi

echo "Setup check passed (${WARNINGS} optional warning(s))."
