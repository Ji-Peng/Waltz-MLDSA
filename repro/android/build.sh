#!/usr/bin/env bash
# Cross-build the two-party ML-DSA signing benchmarks and self-check tests
# for Android arm64-v8a (API 29+, armv8-a+crypto NEON/PMULL) using the
# Android NDK and a pinned, statically built OpenSSL 3.x.
#
# Usage:
#   ANDROID_NDK_HOME=/path/to/ndk repro/android/build.sh [options]
#
# Options:
#   --build-dir DIR   Build output directory (default: build-android-arm64)
#   --api LEVEL       Android API level >= 29 (default: 29)
#   --jobs N          Parallel compile jobs (default: nproc)
#   --clean           Remove CMake build directory before configuring
#   --clean-all       Remove entire build directory (including OpenSSL)
#   --static          Link statically against Bionic libc.a/libm.a (for
#                     qemu-aarch64 user-mode testing only; real Android
#                     devices require the default PIE build)
#   -h, --help        Show this message

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

BUILD_ROOT="${REPO_ROOT}/build-android-arm64"
ANDROID_API="${ANDROID_API:-29}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"
CLEAN_CMAKE=0
CLEAN_ALL=0
STATIC_LINK=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build-dir) BUILD_ROOT="$2"; shift 2 ;;
        --api) ANDROID_API="$2"; shift 2 ;;
        --jobs|-j) JOBS="$2"; shift 2 ;;
        --clean) CLEAN_CMAKE=1; shift ;;
        --clean-all) CLEAN_ALL=1; shift ;;
        --static) STATIC_LINK=1; shift ;;
        -h|--help)
            sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
    echo "ERROR: ANDROID_NDK_HOME must be set to an Android NDK (r27+)." >&2
    exit 1
fi
TOOLCHAIN_FILE="${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake"
if [[ ! -f "${TOOLCHAIN_FILE}" ]]; then
    echo "ERROR: CMake toolchain not found at ${TOOLCHAIN_FILE}" >&2
    exit 1
fi
if [[ "${ANDROID_API}" -lt 29 ]]; then
    echo "ERROR: ANDROID_API must be >= 29 (got ${ANDROID_API})" >&2
    exit 1
fi

if [[ "${CLEAN_ALL}" -eq 1 ]]; then
    rm -rf "${BUILD_ROOT}"
fi
mkdir -p "${BUILD_ROOT}"
BUILD_ROOT="$(cd "${BUILD_ROOT}" && pwd)"

CMAKE_BUILD_DIR="${BUILD_ROOT}/cmake-build"
if [[ "${CLEAN_CMAKE}" -eq 1 ]]; then
    rm -rf "${CMAKE_BUILD_DIR}"
fi

# 1. Build static OpenSSL 3.x for android-arm64
ANDROID_API="${ANDROID_API}" JOBS="${JOBS}" \
    "${SCRIPT_DIR}/build_openssl.sh" "${BUILD_ROOT}"

OPENSSL_INSTALL="${BUILD_ROOT}/openssl-install"

# 2. Configure CMake with Android NDK toolchain (arm64-v8a, armv8-a+crypto)
ARCH_FLAGS="-march=armv8-a+crypto -ffunction-sections -fdata-sections"
ASM_ARCH_FLAGS="-march=armv8-a+crypto"
EXTRA_CMAKE_ARGS=()
if [[ "${STATIC_LINK}" -eq 1 ]]; then
    EXTRA_CMAKE_ARGS+=("-DCMAKE_EXE_LINKER_FLAGS=-static -Wl,--gc-sections")
else
    EXTRA_CMAKE_ARGS+=("-DCMAKE_EXE_LINKER_FLAGS=-Wl,--as-needed -Wl,--gc-sections")
fi

GENERATOR_ARGS=()
if command -v ninja >/dev/null 2>&1; then
    GENERATOR_ARGS=(-G Ninja)
fi

echo "[android-build] Configuring CMake in ${CMAKE_BUILD_DIR} (API ${ANDROID_API}, static=${STATIC_LINK})..."
cmake -S "${REPO_ROOT}" -B "${CMAKE_BUILD_DIR}" \
    "${GENERATOR_ARGS[@]}" \
    "-DCMAKE_TOOLCHAIN_FILE=${TOOLCHAIN_FILE}" \
    -DANDROID_ABI=arm64-v8a \
    "-DANDROID_PLATFORM=android-${ANDROID_API}" \
    -DANDROID_STL=c++_static \
    -DCMAKE_BUILD_TYPE=Release \
    -DTPC_MARCH_NATIVE=OFF \
    -DTPC_ASM=ON \
    -DTPC_USE_MLDSA_NATIVE_BACKEND=ON \
    -DTPC_BUILD_TINYOT=ON \
    -DTPC_BUILD_BENCH=ON \
    -DTPC_BUILD_TESTS=ON \
    "-DCMAKE_C_FLAGS=${ARCH_FLAGS}" \
    "-DCMAKE_CXX_FLAGS=${ARCH_FLAGS}" \
    "-DCMAKE_ASM_FLAGS=${ASM_ARCH_FLAGS}" \
    "-DCMAKE_FIND_ROOT_PATH=${OPENSSL_INSTALL}" \
    -DOPENSSL_USE_STATIC_LIBS=TRUE \
    "-DOPENSSL_ROOT_DIR=${OPENSSL_INSTALL}" \
    "-DOPENSSL_INCLUDE_DIR=${OPENSSL_INSTALL}/include" \
    "-DOPENSSL_CRYPTO_LIBRARY=${OPENSSL_INSTALL}/lib/libcrypto.a" \
    "-DOPENSSL_SSL_LIBRARY=${OPENSSL_INSTALL}/lib/libssl.a" \
    "${EXTRA_CMAKE_ARGS[@]}"

# 3. Build benchmark and self-check targets
TARGETS=(bench_sign bench_offline test_online test_simd_kernels test_fips)
echo "[android-build] Building targets: ${TARGETS[*]}..."
cmake --build "${CMAKE_BUILD_DIR}" --target "${TARGETS[@]}" -j "${JOBS}"

HOST_TAG=""
for cand in linux-x86_64 linux-aarch64 darwin-x86_64 darwin-arm64; do
    if [[ -d "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${cand}/bin" ]]; then
        HOST_TAG="${cand}"
        break
    fi
done
LLVM_BIN="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${HOST_TAG}/bin"

# Verify AArch64 NEON/PMULL assembly kernels were linked into bench_sign
if [[ -x "${LLVM_BIN}/llvm-nm" ]]; then
    BS_SYMS="$("${LLVM_BIN}/llvm-nm" "${CMAKE_BUILD_DIR}/bench_sign")"
    for sym in tpc_f128_horner_pmull_asm tpc_f68_row_checks_dot_pmull_asm tpc_chal_mul_acc_u16_neon_asm tpc_gmw_eval_and_p0_neon_asm; do
        if ! grep -q " ${sym}$" <<< "${BS_SYMS}"; then
            echo "ERROR: expected AArch64 assembly symbol '${sym}' missing from bench_sign" >&2
            exit 1
        fi
    done
fi

BIN_DIR="${BUILD_ROOT}/bin"
mkdir -p "${BIN_DIR}"
for tgt in "${TARGETS[@]}"; do
    cp -f "${CMAKE_BUILD_DIR}/${tgt}" "${BIN_DIR}/${tgt}"
    if [[ -x "${LLVM_BIN}/llvm-strip" ]]; then
        "${LLVM_BIN}/llvm-strip" --strip-unneeded "${BIN_DIR}/${tgt}"
    fi
done

# 4. Verify output ELF metadata and dynamic dependencies
echo ""
echo "[android-build] Verification:"
for tgt in "${TARGETS[@]}"; do
    bin="${BIN_DIR}/${tgt}"
    file "${bin}"
    if [[ "${STATIC_LINK}" -eq 0 ]] && command -v readelf >/dev/null 2>&1; then
        needed="$(readelf -d "${bin}" 2>/dev/null | awk -F'[][]' '/NEEDED/ {print $2}' | tr '\n' ' ')"
        echo "  NEEDED: ${needed}"
        for lib in ${needed}; do
            case "${lib}" in
                libc.so|libm.so|libdl.so) ;;
                *)
                    echo "ERROR: unexpected shared library dependency '${lib}' in ${bin}" >&2
                    exit 1
                    ;;
            esac
        done
    fi
done

echo ""
echo "[android-build] Done. Binaries are in ${BIN_DIR}"
ls -lh "${BIN_DIR}"
