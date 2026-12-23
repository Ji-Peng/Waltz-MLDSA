# Android arm64-v8a Cross-Build

This directory builds the two-party ML-DSA signing benchmarks and self-check
tests for Android `arm64-v8a` (API level 29+, `armv8-a+crypto`) with the
hand-written AArch64 NEON/PMULL kernels and `mldsa-native` AArch64 assembly
enabled.

## Prerequisites

- Android NDK r27 LTS (or newer), pointed to by `ANDROID_NDK_HOME`.
- CMake >= 3.25, Ninja (optional; Make works as well), Perl (for OpenSSL
  `Configure`), `curl`, `tar`, `sha256sum`.
- Internet access on the first configure to fetch OpenSSL 3.5.10 (SHA-256
  verified by `build_openssl.sh`) and the pinned `emp-tool` / `emp-ot`
  commits (SHA-256 verified by `cmake/emp.cmake`).

## Quick Start

From the repository root:

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r27d
repro/android/build.sh
```

Outputs are placed in `build-android-arm64/bin/`:

| Binary | Purpose |
| --- | --- |
| `bench_sign` | End-to-end two-party ML-DSA signing benchmark (local forked or `--role 0/1` remote TCP) |
| `bench_offline` | Full two-party malicious offline preprocessing benchmark (COT, TinyOT, GMW, tables, commitments) |
| `test_online` | Online signing correctness check against `mldsa-native` FIPS 204 verification |
| `test_simd_kernels` | Verification of AArch64 NEON and PMULL assembly kernels against scalar references |
| `test_fips` | Verification of `mldsa-native` AArch64 FIPS 204 keygen/sign/verify |

## How the Build Works

1. **`repro/android/build_openssl.sh`**: Downloads OpenSSL 3.5.10, verifies
   its SHA-256 digest, and cross-compiles static `libcrypto.a` and `libssl.a`
   for `android-arm64` (`-D__ANDROID_API__=29 -march=armv8-a+crypto`,
   `no-shared no-dso no-tests no-docs no-apps no-engine no-legacy`) into
   `<build-dir>/openssl-install`. Nothing is vendored into git.
2. **`repro/android/build.sh`**: Invokes CMake with the NDK toolchain
   (`android.toolchain.cmake`), `ANDROID_ABI=arm64-v8a`,
   `ANDROID_PLATFORM=android-29`, `ANDROID_STL=c++_static`,
   `-march=armv8-a+crypto`, `TPC_ASM=ON`, `TPC_USE_MLDSA_NATIVE_BACKEND=ON`,
   and static OpenSSL.
3. **Verification**: `build.sh` checks that the hand-written AArch64 NEON and
   PMULL symbols (`tpc_f128_horner_pmull_asm`, `tpc_f68_row_checks_dot_pmull_asm`,
   `tpc_chal_mul_acc_u16_neon_asm`, `tpc_gmw_eval_and_p0_neon_asm`) are linked
   into `bench_sign`, strips debug info into `bin/`, and asserts that every
   PIE executable links dynamically only against Android system libraries
   (`libc.so`, `libm.so`, `libdl.so`).

## Options

```bash
repro/android/build.sh --build-dir build-android-custom --api 30 --clean
```

- `--build-dir DIR`: Output directory (default: `build-android-arm64`).
- `--api LEVEL`: Android API level >= 29 (default: `29`).
- `--clean`: Rebuild CMake targets from a clean directory while reusing the
  static OpenSSL build.
- `--clean-all`: Remove the entire build directory including OpenSSL.
- `--static`: Link statically against Bionic `libc.a` / `libm.a` for
  user-mode `qemu-aarch64-static` self-testing on a Linux x86-64 host.
  **Do not deploy `--static` binaries to real Android devices**, which enforce
  PIE and ABI-stable dynamic `libc.so` (required for `netd` DNS resolution).

## Local Self-Check with QEMU User Mode

On a Linux x86-64 host with `qemu-aarch64-static` >= 7.2 (earlier QEMU 6.x
builds omit `madvise(MADV_DONTNEED)` page zeroing, which breaks Bionic
Scudo's secondary `calloc` cache):

```bash
repro/android/build.sh --build-dir build-android-arm64-static --static
TMPDIR=/tmp qemu-aarch64-static build-android-arm64-static/bin/test_fips
TMPDIR=/tmp qemu-aarch64-static build-android-arm64-static/bin/test_simd_kernels
TMPDIR=/tmp qemu-aarch64-static build-android-arm64-static/bin/test_online 4 2
TMPDIR=/tmp qemu-aarch64-static build-android-arm64-static/bin/bench_sign -D -l 44 -s 64 -p none -M 4 -K 4
```

## Device-Lab Packaging

See `repro/android/devicefarm/README.md` for building the minimal debug APK,
packaging the AWS Device Farm Appium Python bundle and custom test spec, and
running the matching remote Linux server (`server.sh`).
