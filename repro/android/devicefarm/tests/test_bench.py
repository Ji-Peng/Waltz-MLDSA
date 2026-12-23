"""Placeholder test module for AWS Device Farm Appium Python package layout.

The custom test spec drives the native arm64-v8a benchmark executables on the
device over adb via scripts/run_device_bench.sh and collects logs and CSV files
under $DEVICEFARM_LOG_DIR.
"""

import os


def test_package_layout() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert os.path.isfile(os.path.join(root, "config.env"))
    assert os.path.isfile(os.path.join(root, "bin", "bench_sign"))
    assert os.path.isfile(os.path.join(root, "bin", "bench_offline"))
