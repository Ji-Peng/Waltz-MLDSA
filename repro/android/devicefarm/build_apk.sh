#!/usr/bin/env bash
# Build a minimal valid debug-signed Android APK (org.example.bench,
# one empty Activity) without Gradle, using aapt2, javac, d8, zipalign,
# keytool, and apksigner from the Android SDK.
#
# Usage:
#   ANDROID_SDK_ROOT=/path/to/sdk repro/android/devicefarm/build_apk.sh [output_apk]
#
# Environment overrides:
#   ANDROID_SDK_ROOT   Path to Android SDK (or ANDROID_HOME)
#   ANDROID_BUILD_TOOLS Build-tools version (auto-detected if unset)
#   ANDROID_PLATFORM   Platform directory name (default: android-34)
#   WORK_DIR           Scratch directory (default: build-android-arm64/apk-work)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
APK_SRC="${SCRIPT_DIR}/apk_src"

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "${SDK_ROOT}" || ! -d "${SDK_ROOT}" ]]; then
    echo "ERROR: ANDROID_SDK_ROOT (or ANDROID_HOME) must point to an Android SDK directory." >&2
    exit 1
fi

PLATFORM="${ANDROID_PLATFORM:-android-34}"
ANDROID_JAR="${SDK_ROOT}/platforms/${PLATFORM}/android.jar"
if [[ ! -f "${ANDROID_JAR}" ]]; then
    echo "ERROR: android.jar not found at ${ANDROID_JAR}" >&2
    exit 1
fi

if [[ -n "${ANDROID_BUILD_TOOLS:-}" ]]; then
    BT_DIR="${SDK_ROOT}/build-tools/${ANDROID_BUILD_TOOLS}"
else
    BT_DIR="$(ls -1d "${SDK_ROOT}/build-tools/"* 2>/dev/null | sort -V | tail -n 1 || true)"
fi
if [[ -z "${BT_DIR}" || ! -d "${BT_DIR}" ]]; then
    echo "ERROR: Android build-tools not found under ${SDK_ROOT}/build-tools" >&2
    exit 1
fi

for tool in aapt2 d8 zipalign apksigner; do
    if [[ ! -x "${BT_DIR}/${tool}" ]]; then
        echo "ERROR: ${tool} not found in ${BT_DIR}" >&2
        exit 1
    fi
done
for tool in javac keytool zip; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: ${tool} not found on PATH" >&2
        exit 1
    fi
done

OUT_APK="${1:-${REPO_ROOT}/build-android-arm64/devicefarm/bench-debug.apk}"
WORK_DIR="${WORK_DIR:-${REPO_ROOT}/build-android-arm64/apk-work}"

mkdir -p "$(dirname "${OUT_APK}")"
rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/gen" "${WORK_DIR}/classes" "${WORK_DIR}/dex"

echo "[apk] Linking manifest with aapt2..."
"${BT_DIR}/aapt2" link \
    -I "${ANDROID_JAR}" \
    --manifest "${APK_SRC}/AndroidManifest.xml" \
    --java "${WORK_DIR}/gen" \
    -o "${WORK_DIR}/unaligned.apk"

echo "[apk] Compiling MainActivity.java..."
javac --release 11 \
    -classpath "${ANDROID_JAR}" \
    -d "${WORK_DIR}/classes" \
    "${APK_SRC}/java/org/example/bench/MainActivity.java"

echo "[apk] Converting bytecode to DEX with d8..."
"${BT_DIR}/d8" \
    --min-api 29 \
    --lib "${ANDROID_JAR}" \
    --output "${WORK_DIR}/dex" \
    "${WORK_DIR}/classes/org/example/bench/MainActivity.class"

echo "[apk] Packaging classes.dex and aligning..."
zip -j -q "${WORK_DIR}/unaligned.apk" "${WORK_DIR}/dex/classes.dex"
"${BT_DIR}/zipalign" -f -p 4 "${WORK_DIR}/unaligned.apk" "${WORK_DIR}/aligned.apk"

echo "[apk] Generating ephemeral debug keystore and signing..."
keytool -genkeypair \
    -keystore "${WORK_DIR}/debug.keystore" \
    -storepass android \
    -keypass android \
    -alias androiddebugkey \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" \
    >/dev/null 2>&1

"${BT_DIR}/apksigner" sign \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --ks "${WORK_DIR}/debug.keystore" \
    --ks-pass pass:android \
    --key-pass pass:android \
    --ks-key-alias androiddebugkey \
    --out "${OUT_APK}" \
    "${WORK_DIR}/aligned.apk"

echo "[apk] Verifying signature with apksigner..."
"${BT_DIR}/apksigner" verify --verbose "${OUT_APK}"

echo "[apk] Built and verified: ${OUT_APK}"
ls -lh "${OUT_APK}"
