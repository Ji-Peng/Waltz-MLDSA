#!/usr/bin/env python3
"""Loopback integration tests for single-role cross-host bench_sign and bench_offline.

Verifies:
  - Two-process loopback runs via --role 0|1 --listen / --connect verify all
    signatures and reproduce the exact byte counts of forked mode.
  - Both listen/connect role assignments (role 0 listening, role 1 listening).
  - Real-network-only profile (-p none) and emulated profile (-p wan50).
  - Parameter hello mismatch detection aborts both sides cleanly.
  - bench_offline cross-host mode, single-thread enforcement (-t 1), and
    per-party CPU time reporting.
"""

from __future__ import annotations

import csv
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent


def _find_binary(name: str, env_var: str) -> Path:
    env_val = os.environ.get(env_var)
    if env_val and Path(env_val).is_file():
        return Path(env_val)
    for cand in (
        REPO_ROOT / "build" / name,
        Path.cwd() / name,
        Path.cwd() / "build" / name,
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"cannot locate binary {name}; set {env_var}")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as fp:
        reader = csv.DictReader(fp)
        assert reader.fieldnames is not None
        return list(reader.fieldnames), list(reader)


def _run_pair(
    cmd_listen: list[str],
    cmd_connect: list[str],
    timeout: float = 120.0,
) -> tuple[subprocess.CompletedProcess[str], subprocess.CompletedProcess[str]]:
    p_listen = subprocess.Popen(
        cmd_listen,
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p_connect = subprocess.Popen(
        cmd_connect,
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        out_c, err_c = p_connect.communicate(timeout=timeout)
        out_l, err_l = p_listen.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p_listen.kill()
        p_connect.kill()
        p_listen.communicate()
        p_connect.communicate()
        raise
    res_l = subprocess.CompletedProcess(
        cmd_listen, p_listen.returncode, out_l, err_l
    )
    res_c = subprocess.CompletedProcess(
        cmd_connect, p_connect.returncode, out_c, err_c
    )
    return res_l, res_c


class TestCrossHostBench(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bench_sign = _find_binary("bench_sign", "TPC_BENCH_SIGN")
        cls.bench_offline = _find_binary("bench_offline", "TPC_BENCH_OFFLINE")

    def test_bench_sign_two_roles_match_forked_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_xh_sign_") as tmp:
            td = Path(tmp)
            fork_rows = td / "fork_rows.csv"
            fork_sum = td / "fork_sum.csv"
            p0_rows = td / "p0_rows.csv"
            p0_sum = td / "p0_sum.csv"
            p1_rows = td / "p1_rows.csv"
            p1_sum = td / "p1_sum.csv"

            common = [
                str(self.bench_sign),
                "-D",
                "-l",
                "44",
                "-s",
                "64",
                "-p",
                "lan",
                "-M",
                "6",
                "-K",
                "2",
                "--seed",
                "20261204",
            ]
            subprocess.run(
                common + ["-c", str(fork_rows), "-S", str(fork_sum)],
                cwd=str(REPO_ROOT),
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            )

            port = _free_port()
            r0, r1 = _run_pair(
                common
                + [
                    "--role",
                    "0",
                    "--listen",
                    f"127.0.0.1:{port}",
                    "-c",
                    str(p0_rows),
                    "-S",
                    str(p0_sum),
                ],
                common
                + [
                    "--role",
                    "1",
                    "--connect",
                    f"127.0.0.1:{port}",
                    "-c",
                    str(p1_rows),
                    "-S",
                    str(p1_sum),
                ],
            )
            self.assertEqual(r0.returncode, 0, f"role 0 failed: {r0.stderr}")
            self.assertEqual(r1.returncode, 0, f"role 1 failed: {r1.stderr}")

            fhdr, frows = _read_csv(fork_rows)
            h0, rows0 = _read_csv(p0_rows)
            h1, rows1 = _read_csv(p1_rows)
            self.assertEqual(h0, fhdr + ["role"])
            self.assertEqual(h1, fhdr + ["role"])

            ftpc = [r for r in frows if r["kind"] == "tpc"]
            self.assertEqual(len(ftpc), 6)
            self.assertEqual(len(rows0), 6)
            self.assertEqual(len(rows1), 6)

            exact_cols = (
                "level",
                "s",
                "profile",
                "offline_mode",
                "K",
                "sig_idx",
                "requests",
                "attempts",
                "rounds",
                "p0_r1_bytes",
                "p0_r2_bytes",
                "p0_r3_bytes",
                "p1_r1_bytes",
                "p1_r2_bytes",
                "p1_r3_bytes",
                "online_total_bytes",
                "verified",
            )
            for idx in range(6):
                self.assertEqual(rows0[idx]["role"], "0")
                self.assertEqual(rows1[idx]["role"], "1")
                self.assertEqual(rows0[idx]["verified"], "1")
                self.assertEqual(rows1[idx]["verified"], "1")
                for col in exact_cols:
                    self.assertEqual(
                        rows0[idx][col],
                        ftpc[idx][col],
                        f"role 0 sig {idx} {col} mismatch",
                    )
                    self.assertEqual(
                        rows1[idx][col],
                        ftpc[idx][col],
                        f"role 1 sig {idx} {col} mismatch",
                    )

            fshdr, fsrows = _read_csv(fork_sum)
            s0hdr, s0rows = _read_csv(p0_sum)
            s1hdr, s1rows = _read_csv(p1_sum)
            self.assertEqual(s0hdr, fshdr + ["role"])
            self.assertEqual(s1hdr, fshdr + ["role"])
            fs = next(r for r in fsrows if r["kind"] == "tpc")
            self.assertEqual(s0rows[0]["role"], "0")
            self.assertEqual(s1rows[0]["role"], "1")
            for col in (
                "verified_count",
                "attempts_mean",
                "p0_r1_per_att",
                "p0_r2_per_att",
                "p0_r3_per_att",
                "p1_r1_per_att",
                "p1_r2_per_att",
                "p1_r3_per_att",
                "online_bytes_per_sig_mean",
                "online_bytes_per_sig_median",
                "online_bytes_per_sig_p95",
            ):
                self.assertEqual(s0rows[0][col], fs[col], f"sum0 {col}")
                self.assertEqual(s1rows[0][col], fs[col], f"sum1 {col}")

    def test_bench_sign_role1_listens_and_profile_none(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_xh_none_") as tmp:
            td = Path(tmp)
            fork_rows = td / "fork.csv"
            p0_rows = td / "p0.csv"
            p1_rows = td / "p1.csv"

            common = [
                str(self.bench_sign),
                "-D",
                "-l",
                "44",
                "-s",
                "64",
                "-p",
                "none",
                "-M",
                "4",
                "-K",
                "4",
                "--seed",
                "9999",
            ]
            subprocess.run(
                common + ["-c", str(fork_rows)],
                cwd=str(REPO_ROOT),
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            )

            port = _free_port()
            r1, r0 = _run_pair(
                common
                + [
                    "--role",
                    "1",
                    "--listen",
                    f"127.0.0.1:{port}",
                    "-c",
                    str(p1_rows),
                ],
                common
                + [
                    "--role",
                    "0",
                    "--connect",
                    f"127.0.0.1:{port}",
                    "-c",
                    str(p0_rows),
                ],
            )
            self.assertEqual(r1.returncode, 0, f"role 1 listen failed: {r1.stderr}")
            self.assertEqual(r0.returncode, 0, f"role 0 connect failed: {r0.stderr}")

            _, frows = _read_csv(fork_rows)
            _, rows0 = _read_csv(p0_rows)
            _, rows1 = _read_csv(p1_rows)
            ftpc = [r for r in frows if r["kind"] == "tpc"]
            for idx in range(4):
                self.assertEqual(rows0[idx]["profile"], "none")
                self.assertEqual(rows1[idx]["profile"], "none")
                self.assertEqual(rows0[idx]["verified"], "1")
                self.assertEqual(rows1[idx]["verified"], "1")
                self.assertEqual(
                    rows0[idx]["online_total_bytes"],
                    ftpc[idx]["online_total_bytes"],
                )
                self.assertEqual(
                    rows1[idx]["online_total_bytes"],
                    ftpc[idx]["online_total_bytes"],
                )

    def test_bench_sign_emulated_wan50_crosshost(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_xh_wan_") as tmp:
            td = Path(tmp)
            p0_sum = td / "p0_sum.csv"
            p1_sum = td / "p1_sum.csv"
            port = _free_port()
            common = [
                str(self.bench_sign),
                "-D",
                "-l",
                "44",
                "-s",
                "64",
                "-p",
                "wan50",
                "-M",
                "2",
                "-K",
                "4",
                "--seed",
                "20261204",
            ]
            r0, r1 = _run_pair(
                common
                + [
                    "--role",
                    "0",
                    "--listen",
                    f"127.0.0.1:{port}",
                    "-S",
                    str(p0_sum),
                ],
                common
                + [
                    "--role",
                    "1",
                    "--connect",
                    f"127.0.0.1:{port}",
                    "-S",
                    str(p1_sum),
                ],
            )
            self.assertEqual(r0.returncode, 0, r0.stderr)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            _, s0 = _read_csv(p0_sum)
            _, s1 = _read_csv(p1_sum)
            self.assertEqual(s0[0]["verified_count"], "2")
            self.assertEqual(s1[0]["verified_count"], "2")
            # Three rounds at 25 ms one-way delay >= 75 ms per request
            self.assertGreaterEqual(float(s0[0]["online_ms_median"]), 65.0)
            self.assertGreaterEqual(float(s1[0]["online_ms_median"]), 65.0)

    def test_bench_sign_hello_mismatch_aborts(self) -> None:
        mismatches = [
            (["-l", "44"], ["-l", "65"]),
            (["--seed", "1"], ["--seed", "2"]),
            (["-K", "1"], ["-K", "2"]),
            (["-M", "2"], ["-M", "3"]),
            (["-p", "lan"], ["-p", "none"]),
        ]
        for extra0, extra1 in mismatches:
            port = _free_port()
            base = [str(self.bench_sign), "-D", "-M", "2", "-K", "1"]
            r0, r1 = _run_pair(
                base
                + extra0
                + ["--role", "0", "--listen", f"127.0.0.1:{port}"],
                base
                + extra1
                + ["--role", "1", "--connect", f"127.0.0.1:{port}"],
                timeout=30,
            )
            self.assertNotEqual(
                r0.returncode, 0, f"role 0 should fail on mismatch {extra0} vs {extra1}"
            )
            self.assertNotEqual(
                r1.returncode, 0, f"role 1 should fail on mismatch {extra0} vs {extra1}"
            )

        # Duplicate role must also abort
        port = _free_port()
        base = [str(self.bench_sign), "-D", "-l", "44", "-M", "2", "-K", "1"]
        r0, r1 = _run_pair(
            base + ["--role", "0", "--listen", f"127.0.0.1:{port}"],
            base + ["--role", "0", "--connect", f"127.0.0.1:{port}"],
            timeout=30,
        )
        self.assertNotEqual(r0.returncode, 0)
        self.assertNotEqual(r1.returncode, 0)

    def test_bench_offline_crosshost_and_cpu_time(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_xh_off_") as tmp:
            td = Path(tmp)
            fork_csv = td / "fork_off.csv"
            p0_csv = td / "p0_off.csv"
            p1_csv = td / "p1_off.csv"

            # Small s=40 batch (-b 14) runs quickly while exercising full protocol
            attempts = (
                "2" if os.environ.get("TPC_CROSSHOST_FULL") == "1" else "1"
            )
            common = [
                str(self.bench_offline),
                "-l",
                "44",
                "-s",
                "40",
                "-n",
                "1",
                "-A",
                attempts,
                "-b",
                "14",
                "-t",
                "1",
                "-p",
                "none",
            ]
            subprocess.run(
                common + ["-c", str(fork_csv)],
                cwd=str(REPO_ROOT),
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )

            port = _free_port()
            r0, r1 = _run_pair(
                common
                + [
                    "--role",
                    "0",
                    "--listen",
                    f"127.0.0.1:{port}",
                    "-c",
                    str(p0_csv),
                ],
                common
                + [
                    "--role",
                    "1",
                    "--connect",
                    f"127.0.0.1:{port}",
                    "-c",
                    str(p1_csv),
                ],
                timeout=120,
            )
            self.assertEqual(r0.returncode, 0, f"off role 0 failed: {r0.stderr}")
            self.assertEqual(r1.returncode, 0, f"off role 1 failed: {r1.stderr}")

            fhdr, frows = _read_csv(fork_csv)
            h0, rows0 = _read_csv(p0_csv)
            h1, rows1 = _read_csv(p1_csv)
            self.assertIn("threads", fhdr)
            self.assertIn("p0_cpu_ms", fhdr)
            self.assertIn("p1_cpu_ms", fhdr)
            self.assertEqual(h0, fhdr + ["role"])
            self.assertEqual(h1, fhdr + ["role"])
            self.assertEqual(rows0[0]["role"], "0")
            self.assertEqual(rows1[0]["role"], "1")
            self.assertEqual(rows0[0]["threads"], "1")
            self.assertEqual(rows1[0]["threads"], "1")

            # Per-party CPU times are positive and reported on the respective role
            self.assertGreater(float(frows[0]["p0_cpu_ms"]), 0.0)
            self.assertGreater(float(frows[0]["p1_cpu_ms"]), 0.0)
            self.assertGreater(float(rows0[0]["p0_cpu_ms"]), 0.0)
            self.assertEqual(float(rows0[0]["p1_cpu_ms"]), 0.0)
            self.assertEqual(float(rows1[0]["p0_cpu_ms"]), 0.0)
            self.assertGreater(float(rows1[0]["p1_cpu_ms"]), 0.0)

            # Both sides of the same cross-host run agree exactly on every byte total
            for col in (
                "triples_bytes",
                "gmw_bytes",
                "flags_bytes",
                "tables_bytes",
                "commits_bytes",
                "coins_bytes",
                "total_bytes",
                "setup_bytes",
            ):
                self.assertEqual(
                    rows0[0][col],
                    rows1[0][col],
                    f"offline role 0 vs role 1 {col} mismatch",
                )
            # And deterministic phase totals match forked mode closely
            for col in ("triples_bytes", "gmw_bytes", "flags_bytes", "setup_bytes"):
                self.assertEqual(
                    rows0[0][col],
                    frows[0][col],
                    f"offline cross-host vs forked {col} mismatch",
                )

            # Parameter mismatch in bench_offline aborts both sides
            port_bad = _free_port()
            rb0, rb1 = _run_pair(
                [
                    str(self.bench_offline),
                    "-l",
                    "44",
                    "-s",
                    "40",
                    "-n",
                    "1",
                    "-p",
                    "lan",
                    "--role",
                    "0",
                    "--listen",
                    f"127.0.0.1:{port_bad}",
                ],
                [
                    str(self.bench_offline),
                    "-l",
                    "44",
                    "-s",
                    "40",
                    "-n",
                    "1",
                    "-p",
                    "none",
                    "--role",
                    "1",
                    "--connect",
                    f"127.0.0.1:{port_bad}",
                ],
                timeout=30,
            )
            self.assertNotEqual(rb0.returncode, 0)
            self.assertNotEqual(rb1.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
