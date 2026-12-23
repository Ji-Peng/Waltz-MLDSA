# AWS Device Farm Benchmark Package (Android arm64-v8a)

This directory packages the cross-built Android `arm64-v8a` binaries for
execution on real Android phones in AWS Device Farm using the **Appium Python**
test type in a **Custom test environment**.

## Directory Layout

| Path | Description |
| --- | --- |
| `apk_src/` | Minimal Android app source (`org.example.bench`, one empty `MainActivity`, `minSdkVersion=29`, `targetSdkVersion=34`) |
| `build_apk.sh` | Builds and debug-signs `bench-debug.apk` without Gradle (`aapt2`, `javac`, `d8`, `zipalign`, `keytool`, `apksigner`) |
| `tests/` | Minimal Python test package directory expected by Device Farm Appium Python upload validation |
| `scripts/run_device_bench.sh` | Host-side test runner invoked over `adb -s $DEVICEFARM_DEVICE_UDID` during the `test` phase |
| `testspec.yml.in` | Custom test environment YAML template (`version: 0.1`, `android_test_host: amazon_linux_2023`) |
| `make_package.sh` | Substitutes remote server host/port, time budget, and counts; builds and validates `test_package.zip` and `testspec.yml` |
| `server.sh` | Companion Linux server (`--role 1 --listen 0.0.0.0:<port>`) matching the remote client sequence |

## Step 1: Build Android Binaries and Minimal APK

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r27d
export ANDROID_SDK_ROOT=/path/to/android-sdk

# 1. Cross-build arm64-v8a PIE executables into build-android-arm64/bin/
repro/android/build.sh

# 2. Build and verify the minimal debug-signed APK
repro/android/devicefarm/build_apk.sh
```

This produces `build-android-arm64/devicefarm/bench-debug.apk` and verifies it
with `apksigner verify --verbose`.

## Step 2: Build the Device Farm Test Package and Custom Test Spec

```bash
repro/android/devicefarm/make_package.sh <server_host> <server_port> [seconds_budget]
```

Example (remote server reachable at `203.0.113.10:9000`, 23-minute budget):

```bash
repro/android/devicefarm/make_package.sh 203.0.113.10 9000 1400
```

Pass `none 0` to run only the local phone benchmarks without connecting to a
remote server. All parameters are baked into `config.env` inside
`test_package.zip` and into the rendered `testspec.yml`, so no runtime
environment variables are required on Device Farm.

### Configurable Counts (Environment Overrides)

Set any of these before calling `make_package.sh` (and use the same remote
values when starting `server.sh`):

| Variable | Default | Meaning |
| --- | --- | --- |
| `LOCAL_OFFLINE` | `1` | Run local forked `bench_offline` sweeps (`0` to skip and preserve budget for remote runs) |
| `SKIP_LOCAL_SIGN` | `0` | Skip local forked `bench_sign` runs (`1` to skip) |
| `LOCAL_SIGN_M` | `20` | Local forked `bench_sign` signatures per ML-DSA level |
| `LOCAL_SIGN_PROFILE` | `none` | Local forked `bench_sign` network profile (`none` or `lan`) |
| `REMOTE_SIGN_M_44` | `100` | Remote ML-DSA-44 online signing messages (`-p none`, `K=4`) |
| `REMOTE_SIGN_M_65` | `40` | Remote ML-DSA-65 online signing messages (`-p none`, `K=5`) |
| `REMOTE_SIGN_M_87` | `40` | Remote ML-DSA-87 online signing messages (`-p none`, `K=4`) |
| `REMOTE_OFF_ATTEMPTS_44` | `1` | Remote ML-DSA-44 real offline preprocessing attempts (`s=64`, 1 group) |
| `REMOTE_SIGN_TIMEOUT` | `300` | Per-level timeout in seconds for remote `bench_sign` (server adds `+60s`) |
| `REMOTE_OFF_TIMEOUT` | `900` | Timeout in seconds for remote `bench_offline` (server adds `+60s`) |
| `SEED` | `20261204` | Deterministic PRG seed shared by both roles |

Outputs:
- `build-android-arm64/devicefarm/test_package.zip` (flat root containing
  `tests/`, `wheelhouse/`, `requirements.txt`, `bin/`, `scripts/`, `config.env`)
- `build-android-arm64/devicefarm/testspec.yml` (validated YAML v0.1 spec)

## Step 3: Start the Matching Remote Linux Server

On a Linux `x86_64` or `aarch64` host with the normal CMake build in `build/`
and TCP port `<port>` open to inbound traffic from the device lab:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target bench_sign bench_offline -j "$(nproc)"
repro/android/devicefarm/server.sh <port>
```

`server.sh <port>` runs in a loop (`accept`, execute the full four-step
sequence, `repeat`) so multiple Device Farm phones can run sequentially. Pass
`--once` to run one complete sequence and exit.

### Exact Matching Server Commands

For default parameters (`SEED=20261204`, `REMOTE_SIGN_M_44=100`,
`REMOTE_SIGN_M_65=40`, `REMOTE_SIGN_M_87=40`, `REMOTE_OFF_ATTEMPTS_44=1`), each
sequence runs these four commands on the server in lock-step order (each guarded
by a server-side timeout equal to the client timeout plus 60 seconds, so a
failed or timed-out client step never blocks subsequent steps):

```bash
# 1. ML-DSA-44 online signing (100 messages, K=4, real network)
build/bench_sign -D --role 1 --listen 0.0.0.0:<port> \
    -l 44 -s 64 -p none -M 100 -K 4 --seed 20261204

# 2. ML-DSA-65 online signing (40 messages, K=5, real network)
build/bench_sign -D --role 1 --listen 0.0.0.0:<port> \
    -l 65 -s 64 -p none -M 40 -K 5 --seed 20261204

# 3. ML-DSA-87 online signing (40 messages, K=4, real network)
build/bench_sign -D --role 1 --listen 0.0.0.0:<port> \
    -l 87 -s 64 -p none -M 40 -K 4 --seed 20261204

# 4. ML-DSA-44 real offline preprocessing (1 group of 1 attempt, s=64)
build/bench_offline --role 1 --listen 0.0.0.0:<port> \
    -l 44 -s 64 -n 1 -A 1 -p none -t 1 --seed 20261204
```

Both `bench_offline` and `bench_sign` exchange a parameter-check hello on
connect and abort cleanly if any parameter (`-l`, `-s`, `-M`, `-K`, `-A`,
`-p`, `--seed`) differs between client and server.

## Step 4: Upload and Run on AWS Device Farm

Using the AWS Console or AWS CLI:

1. Upload `bench-debug.apk` as `ANDROID_APP`.
2. Upload `test_package.zip` as `APPIUM_PYTHON_TEST_PACKAGE`.
3. Upload `testspec.yml` as `APPIUM_PYTHON_TEST_SPEC`.
4. Schedule a run selecting **Appium Python** with **Custom environment**,
   choosing `arm64-v8a` Android 10+ (API 29+) devices, and setting the device
   job timeout to at least 30 minutes (the test phase budgets ~23 minutes).

After completion, download the `$DEVICEFARM_LOG_DIR` artifacts archive.

## Measurements and Artifacts

Every log and CSV written during the test phase is saved under
`$DEVICEFARM_LOG_DIR`:

| Artifact | Contents |
| --- | --- |
| `device_facts.txt` | `ro.product.model`, `ro.soc.model`, `ro.board.platform`, Android release/SDK, CPU ABI, `nproc`, `MemTotal`, per-core `cpuinfo_max_freq`, `/proc/cpuinfo` |
| `selfcheck_*.log` | Outputs of `test_fips`, `test_simd_kernels` (AArch64 PMULL/NEON), and `test_online 4 2` |
| `local_sign_L{44,65,87}.log`, `csv/local_sign_*` | Local forked two-party `bench_sign` (`s=64`, `M=20`) latency (median/p95/mean), durable state sync time, framed and payload byte counts, and single-party FIPS 204 baseline on the phone |
| `local_offline_L{44,65,87}_t{1,N}.log`, `csv/local_offline_t*.csv` | Local forked real malicious offline preprocessing (`s=64`, 1 attempt) with `-t 1` and `-t <cores>`: per-phase bytes and wall time (`wall_ms`), per-party CPU time (`p0_cpu_ms`, `p1_cpu_ms`), peak RSS (`peak_rss_kb`, `p0_peak_rss_kb`, `p1_peak_rss_kb` from `getrusage(RUSAGE_SELF)`, equal to `/proc/self/status` `VmHWM` on Linux/Android), and per-attempt per-party storage (`storage_bytes_per_att_party`). Note: the per-party offline backend is single-threaded, so `-t <cores>` logs a notice and runs 1 thread per party while recording both runs for comparison. |
| `remote_offline_L44.log`, `csv/remote_offline_L44.csv` | Real offline preprocessing between the phone (`role 0`) and remote server (`role 1`) over the live network |
| `remote_sign_L{44,65,87}.log`, `csv/remote_sign_*` | End-to-end online signing latency (including real network RTT and phone durable state writes), attempt counts, and exact wire bytes per round |
| `junit_report.xml` | Per-step pass/skip/fail summary for Device Farm Test Insights |

If the remote server is unreachable from the device lab, the remote phase
logs the connection error, marks remote cases skipped, and exits cleanly so
all local phone benchmarks and device facts are still returned as artifacts.
