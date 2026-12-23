#!/usr/bin/env bash
# Assemble the AWS Device Farm Appium Python test package zip and rendered
# custom test spec YAML, substituting remote server host/port, time budget,
# and benchmark counts with zero runtime environment dependencies.
#
# Usage:
#   repro/android/devicefarm/make_package.sh <server_host> <server_port> [<seconds_budget>]
#
# Arguments:
#   server_host      Remote Linux server hostname or IPv4/IPv6 address
#                    (pass "none" to disable the remote benchmark phase)
#   server_port      Remote server TCP port (e.g. 9000; 0 if disabled)
#   seconds_budget   Total device time budget in seconds (default: 1400, < 25 min)
#
# Configurable counts / paths (environment overrides):
#   BIN_DIR                Android arm64-v8a binaries dir (default: build-android-arm64/bin)
#   OUT_DIR                Output directory (default: build-android-arm64/devicefarm)
#   LOCAL_OFFLINE          Run local bench_offline sweeps: 0 or 1 (default: 1)
#   SKIP_LOCAL_SIGN        Skip local forked bench_sign runs: 0 or 1 (default: 0)
#   LOCAL_SIGN_M           Local forked bench_sign messages per level (default: 20)
#   LOCAL_SIGN_PROFILE     Local forked bench_sign net profile (default: none)
#   REMOTE_SIGN_M_44       Remote ML-DSA-44 online messages (default: 100)
#   REMOTE_SIGN_M_65       Remote ML-DSA-65 online messages (default: 40)
#   REMOTE_SIGN_M_87       Remote ML-DSA-87 online messages (default: 40)
#   REMOTE_OFF_ATTEMPTS_44 Remote ML-DSA-44 offline attempts (default: 1)
#   SEED                   Deterministic PRG seed (default: 20261204)
#   LOCAL_SIGN_TIMEOUT     Per-level timeout for local bench_sign (default: 180)
#   LOCAL_OFF_TIMEOUT      Per-run timeout for local bench_offline (default: 240)
#   REMOTE_SIGN_TIMEOUT    Per-level timeout for remote bench_sign (default: 300)
#   REMOTE_OFF_TIMEOUT     Timeout for remote bench_offline (default: 900)

set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
fi

SERVER_HOST="$1"
SERVER_PORT="$2"
SECONDS_BUDGET="${3:-1400}"

if [[ ! "${SERVER_PORT}" =~ ^[0-9]+$ ]] || [[ "${SERVER_PORT}" -gt 65535 ]]; then
    echo "ERROR: invalid server_port '${SERVER_PORT}'" >&2
    exit 2
fi
if [[ ! "${SECONDS_BUDGET}" =~ ^[0-9]+$ ]] || [[ "${SECONDS_BUDGET}" -lt 60 ]]; then
    echo "ERROR: invalid seconds_budget '${SECONDS_BUDGET}' (must be >= 60)" >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

BIN_DIR="${BIN_DIR:-${REPO_ROOT}/build-android-arm64/bin}"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/build-android-arm64/devicefarm}"

LOCAL_OFFLINE="${LOCAL_OFFLINE:-1}"
SKIP_LOCAL_SIGN="${SKIP_LOCAL_SIGN:-0}"
LOCAL_SIGN_M="${LOCAL_SIGN_M:-20}"
LOCAL_SIGN_PROFILE="${LOCAL_SIGN_PROFILE:-none}"
REMOTE_SIGN_M_44="${REMOTE_SIGN_M_44:-100}"
REMOTE_SIGN_M_65="${REMOTE_SIGN_M_65:-40}"
REMOTE_SIGN_M_87="${REMOTE_SIGN_M_87:-40}"
REMOTE_OFF_ATTEMPTS_44="${REMOTE_OFF_ATTEMPTS_44:-1}"
SEED="${SEED:-20261204}"
LOCAL_SIGN_TIMEOUT="${LOCAL_SIGN_TIMEOUT:-180}"
LOCAL_OFF_TIMEOUT="${LOCAL_OFF_TIMEOUT:-240}"
REMOTE_SIGN_TIMEOUT="${REMOTE_SIGN_TIMEOUT:-300}"
REMOTE_OFF_TIMEOUT="${REMOTE_OFF_TIMEOUT:-900}"

if [[ "${LOCAL_OFFLINE}" != "0" && "${LOCAL_OFFLINE}" != "1" ]]; then
    echo "ERROR: invalid LOCAL_OFFLINE '${LOCAL_OFFLINE}' (must be 0 or 1)" >&2
    exit 2
fi
if [[ "${SKIP_LOCAL_SIGN}" != "0" && "${SKIP_LOCAL_SIGN}" != "1" ]]; then
    echo "ERROR: invalid SKIP_LOCAL_SIGN '${SKIP_LOCAL_SIGN}' (must be 0 or 1)" >&2
    exit 2
fi

REQUIRED_BINS=(bench_sign bench_offline test_online test_simd_kernels test_fips)
for b in "${REQUIRED_BINS[@]}"; do
    if [[ ! -f "${BIN_DIR}/${b}" ]]; then
        echo "ERROR: missing Android binary ${BIN_DIR}/${b} (run repro/android/build.sh first)" >&2
        exit 1
    fi
done

mkdir -p "${OUT_DIR}"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

mkdir -p "${STAGE_DIR}/tests" "${STAGE_DIR}/wheelhouse" "${STAGE_DIR}/bin" "${STAGE_DIR}/scripts"

# 1. Appium Python package structure (tests/, requirements.txt, wheelhouse/)
cp "${SCRIPT_DIR}/tests/__init__.py" "${STAGE_DIR}/tests/__init__.py"
cp "${SCRIPT_DIR}/tests/test_bench.py" "${STAGE_DIR}/tests/test_bench.py"
# The device lab rejects a package whose wheelhouse holds no wheel, so ship
# one small pinned pure-Python wheel (unused by the benchmark itself).
WHEEL_NAME="six-1.16.0-py2.py3-none-any.whl"
WHEEL_SHA256="8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254"
WHEEL_CACHE="${WHEEL_CACHE:-${OUT_DIR}/wheel-cache}"
mkdir -p "${WHEEL_CACHE}"
if [[ ! -f "${WHEEL_CACHE}/${WHEEL_NAME}" ]]; then
    python3 -m pip download -q --only-binary=:all: --no-deps -d "${WHEEL_CACHE}" six==1.16.0
fi
echo "${WHEEL_SHA256}  ${WHEEL_CACHE}/${WHEEL_NAME}" | sha256sum -c --quiet -
cp "${WHEEL_CACHE}/${WHEEL_NAME}" "${STAGE_DIR}/wheelhouse/"
echo "six==1.16.0" > "${STAGE_DIR}/requirements.txt"

# 2. Android arm64-v8a executables and runner script
for b in "${REQUIRED_BINS[@]}"; do
    cp "${BIN_DIR}/${b}" "${STAGE_DIR}/bin/${b}"
    chmod 0755 "${STAGE_DIR}/bin/${b}"
done
cp "${SCRIPT_DIR}/scripts/run_device_bench.sh" "${STAGE_DIR}/scripts/run_device_bench.sh"
cp -r "${SCRIPT_DIR}/../../../tools/circuit/netlists" "${STAGE_DIR}/netlists"
chmod 0755 "${STAGE_DIR}/scripts/run_device_bench.sh"

# 3. Environment-free substituted config.env bundled inside the zip
cat > "${STAGE_DIR}/config.env" <<EOF
# Auto-generated by make_package.sh; sourced by scripts/run_device_bench.sh.
SERVER_HOST='${SERVER_HOST}'
SERVER_PORT='${SERVER_PORT}'
SECONDS_BUDGET='${SECONDS_BUDGET}'
LOCAL_OFFLINE='${LOCAL_OFFLINE}'
SKIP_LOCAL_SIGN='${SKIP_LOCAL_SIGN}'
LOCAL_SIGN_M='${LOCAL_SIGN_M}'
LOCAL_SIGN_PROFILE='${LOCAL_SIGN_PROFILE}'
REMOTE_SIGN_M_44='${REMOTE_SIGN_M_44}'
REMOTE_SIGN_M_65='${REMOTE_SIGN_M_65}'
REMOTE_SIGN_M_87='${REMOTE_SIGN_M_87}'
REMOTE_OFF_ATTEMPTS_44='${REMOTE_OFF_ATTEMPTS_44}'
SEED='${SEED}'
LOCAL_SIGN_TIMEOUT='${LOCAL_SIGN_TIMEOUT}'
LOCAL_OFF_TIMEOUT='${LOCAL_OFF_TIMEOUT}'
REMOTE_SIGN_TIMEOUT='${REMOTE_SIGN_TIMEOUT}'
REMOTE_OFF_TIMEOUT='${REMOTE_OFF_TIMEOUT}'
EOF

# 4. Render custom test spec YAML beside the zip
OUT_ZIP="${OUT_DIR}/test_package.zip"
OUT_SPEC="${OUT_DIR}/testspec.yml"

python3 - "${SCRIPT_DIR}/testspec.yml.in" "${OUT_SPEC}" \
    "${SERVER_HOST}" "${SERVER_PORT}" "${SECONDS_BUDGET}" \
    "${LOCAL_OFFLINE}" "${SKIP_LOCAL_SIGN}" "${LOCAL_SIGN_M}" \
    "${REMOTE_SIGN_M_44}" "${REMOTE_SIGN_M_65}" "${REMOTE_SIGN_M_87}" \
    "${REMOTE_OFF_ATTEMPTS_44}" "${REMOTE_SIGN_TIMEOUT}" "${REMOTE_OFF_TIMEOUT}" <<'PY'
import sys

(
    src, dst, host, port, budget,
    loc_off, skip_loc_sign, loc_m,
    m44, m65, m87, off44, sign_to, off_to,
) = sys.argv[1:15]
text = open(src, encoding="utf-8").read()
subs = {
    "@SERVER_HOST@": host,
    "@SERVER_PORT@": port,
    "@SECONDS_BUDGET@": budget,
    "@LOCAL_OFFLINE@": loc_off,
    "@SKIP_LOCAL_SIGN@": skip_loc_sign,
    "@LOCAL_SIGN_M@": loc_m,
    "@REMOTE_SIGN_M_44@": m44,
    "@REMOTE_SIGN_M_65@": m65,
    "@REMOTE_SIGN_M_87@": m87,
    "@REMOTE_OFF_ATTEMPTS_44@": off44,
    "@REMOTE_SIGN_TIMEOUT@": sign_to,
    "@REMOTE_OFF_TIMEOUT@": off_to,
}
for k, v in subs.items():
    text = text.replace(k, v)
if "@" in text:
    for line in text.splitlines():
        for k in subs:
            if k in line:
                raise SystemExit(f"Unsubstituted placeholder in {dst}: {line}")
open(dst, "w", encoding="utf-8").write(text)
PY

# 5. Zip with flat root layout (tests/, wheelhouse/, requirements.txt, bin/, scripts/, config.env)
rm -f "${OUT_ZIP}"
(
    cd "${STAGE_DIR}"
    zip -r -q "${OUT_ZIP}" tests wheelhouse requirements.txt bin scripts netlists config.env
)

# 6. Validate zip layout and YAML syntax locally
python3 - "${OUT_ZIP}" "${OUT_SPEC}" <<'PY'
import sys, zipfile

zip_path, spec_path = sys.argv[1], sys.argv[2]

with zipfile.ZipFile(zip_path, "r") as zf:
    bad = zf.testzip()
    if bad is not None:
        raise SystemExit(f"Corrupt zip entry: {bad}")
    names = set(zf.namelist())
    required = [
        "requirements.txt",
        "config.env",
        "tests/__init__.py",
        "tests/test_bench.py",
        "scripts/run_device_bench.sh",
        "bin/bench_sign",
        "bin/bench_offline",
        "bin/test_online",
        "bin/test_simd_kernels",
        "bin/test_fips",
    ]
    for r in required:
        if r not in names:
            raise SystemExit(f"Missing required zip entry: {r}")
    if not any(n.startswith("wheelhouse/") for n in names):
        raise SystemExit("Missing wheelhouse/ directory in zip")
    # Ensure flat root (no leading './' or parent directory wrapper)
    for n in names:
        if n.startswith("/") or n.startswith("./") or ".." in n.split("/"):
            raise SystemExit(f"Unsafe zip path: {n}")

spec_text = open(spec_path, encoding="utf-8").read()
if "\t" in spec_text:
    raise SystemExit("Tabs found in testspec.yml (AWS Device Farm requires spaces only)")

try:
    import yaml  # type: ignore
    doc = yaml.safe_load(spec_text)
    assert isinstance(doc, dict), "testspec.yml root must be a mapping"
    assert str(doc.get("version")) == "0.1", f"unexpected version: {doc.get('version')}"
    assert "phases" in doc and isinstance(doc["phases"], dict)
    for ph in ("install", "pre_test", "test", "post_test"):
        assert ph in doc["phases"], f"missing phase {ph}"
        assert isinstance(doc["phases"][ph].get("commands"), list)
    assert "artifacts" in doc and "$DEVICEFARM_LOG_DIR" in doc["artifacts"]
    print("[validate] YAML parsed cleanly with PyYAML and matches Device Farm v0.1 schema.")
except ImportError:
    # Minimal structural fallback when PyYAML is not installed
    for needle in ("version: 0.1", "phases:", "install:", "pre_test:", "test:", "post_test:", "artifacts:", "$DEVICEFARM_LOG_DIR"):
        if needle not in spec_text:
            raise SystemExit(f"Missing expected YAML key '{needle}' in {spec_path}")
    print("[validate] Structural YAML check passed (PyYAML not installed).")

print(f"[validate] Zip layout OK ({len(names)} entries).")
PY

echo "[package] Created:"
ls -lh "${OUT_ZIP}" "${OUT_SPEC}"
