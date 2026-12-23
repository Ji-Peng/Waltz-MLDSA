#!/usr/bin/env bash
# Fetch, verify (SHA-256), and cross-build OpenSSL 3.x statically for
# Android arm64-v8a (API 29+ by default).
#
# Usage:
#   ANDROID_NDK_HOME=/path/to/ndk repro/android/build_openssl.sh [build_root]
#
# Environment overrides:
#   ANDROID_NDK_HOME  (required) Path to Android NDK (r27 or newer)
#   ANDROID_API       (default: 29) Android API level
#   OPENSSL_TARBALL   (optional) Path to an already-downloaded source tarball
#   JOBS              (default: nproc) Parallel build jobs
#
# Output:
#   <build_root>/openssl-install/{include,lib/libcrypto.a,lib/libssl.a}

set -euo pipefail

OPENSSL_VERSION="3.5.10"
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"

ANDROID_API="${ANDROID_API:-29}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
    echo "ERROR: ANDROID_NDK_HOME is not set." >&2
    exit 1
fi
if [[ ! -d "${ANDROID_NDK_HOME}" ]]; then
    echo "ERROR: ANDROID_NDK_HOME does not exist: ${ANDROID_NDK_HOME}" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BUILD_ROOT="${1:-${REPO_ROOT}/build-android-arm64}"
mkdir -p "${BUILD_ROOT}"
BUILD_ROOT="$(cd "${BUILD_ROOT}" && pwd)"

DL_DIR="${BUILD_ROOT}/downloads"
SRC_PARENT="${BUILD_ROOT}/openssl-src"
SRC_DIR="${SRC_PARENT}/openssl-${OPENSSL_VERSION}"
INSTALL_DIR="${BUILD_ROOT}/openssl-install"
TARBALL="${OPENSSL_TARBALL:-${DL_DIR}/openssl-${OPENSSL_VERSION}.tar.gz}"

if [[ -f "${INSTALL_DIR}/lib/libcrypto.a" && -f "${INSTALL_DIR}/lib/libssl.a" && -f "${INSTALL_DIR}/include/openssl/evp.h" ]]; then
    echo "[openssl] Reusing existing static build in ${INSTALL_DIR}"
    exit 0
fi

mkdir -p "${DL_DIR}"
if [[ ! -f "${TARBALL}" ]]; then
    echo "[openssl] Downloading OpenSSL ${OPENSSL_VERSION}..."
    curl -fsSL -o "${TARBALL}.tmp" "${OPENSSL_URL}"
    mv "${TARBALL}.tmp" "${TARBALL}"
fi

echo "[openssl] Verifying SHA-256 of ${TARBALL}..."
ACTUAL_SHA256="$(sha256sum "${TARBALL}" | awk '{print $1}')"
if [[ "${ACTUAL_SHA256}" != "${OPENSSL_SHA256}" ]]; then
    echo "ERROR: SHA-256 mismatch for ${TARBALL}" >&2
    echo "  expected: ${OPENSSL_SHA256}" >&2
    echo "  actual:   ${ACTUAL_SHA256}" >&2
    exit 1
fi

rm -rf "${SRC_PARENT}" "${INSTALL_DIR}"
mkdir -p "${SRC_PARENT}"
tar -xzf "${TARBALL}" -C "${SRC_PARENT}"

HOST_TAG=""
for cand in linux-x86_64 linux-aarch64 darwin-x86_64 darwin-arm64; do
    if [[ -d "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${cand}/bin" ]]; then
        HOST_TAG="${cand}"
        break
    fi
done
if [[ -z "${HOST_TAG}" ]]; then
    echo "ERROR: Cannot find LLVM prebuilt toolchain under ${ANDROID_NDK_HOME}" >&2
    exit 1
fi

export ANDROID_NDK_ROOT="${ANDROID_NDK_HOME}"
export PATH="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${HOST_TAG}/bin:${PATH}"

echo "[openssl] Configuring OpenSSL ${OPENSSL_VERSION} for android-arm64 (API ${ANDROID_API})..."
(
    cd "${SRC_DIR}"
    ./Configure android-arm64 \
        "-D__ANDROID_API__=${ANDROID_API}" \
        -march=armv8-a+crypto \
        no-shared \
        no-tests \
        no-docs \
        no-apps \
        no-dso \
        no-engine \
        no-legacy \
        "--prefix=${INSTALL_DIR}" \
        "--openssldir=${INSTALL_DIR}/ssl"
    make -j"${JOBS}" build_libs
    make install_dev
)

if [[ ! -f "${INSTALL_DIR}/lib/libcrypto.a" || ! -f "${INSTALL_DIR}/lib/libssl.a" ]]; then
    echo "ERROR: Expected static OpenSSL libraries not found in ${INSTALL_DIR}/lib" >&2
    exit 1
fi

echo "[openssl] Built static OpenSSL ${OPENSSL_VERSION} in ${INSTALL_DIR}"
ls -lh "${INSTALL_DIR}/lib/libcrypto.a" "${INSTALL_DIR}/lib/libssl.a"
