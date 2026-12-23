#!/usr/bin/env python3
"""Unit and integration tests for Triptych table and macro generation.

Verifies:
  - repro/exp_triptych.sh writes break_even_edabit_bytes for every
    (level, s, scope, cot_mode) row when offline.csv is present.
  - repro/gen_tables.py emits \\tpcBreakEvenEdabit{FF,SF,ES},
    \\tpcBreakEvenEdabitSForty{FF,SF,ES}, and \\tpcEdabitPriceAllIn both when
    break_even_edabit_bytes is present in triptych_model.csv and when it is
    absent (falling back to baselines/triptych/cost_model.py).
  - Table 2 (tab:online) includes both Triptych P2 and Triptych two-party
    total online bytes and their reduction ratios.
  - Existing Triptych online macros stay intact and --macro-suffix propagates.
  - baselines/quoted.csv records Triptych's WAN per-attempt and per-signature
    latencies, emitting \\tpcTripWanSigMs*, \\tpcTripWanAttMsFF, and
    \\tpcTripWanSigRatio* (plus Lo/Hi) against sequential WAN means.
  - \\tpcWanFiftyKOneMean* (plus Lo/Hi) is emitted from wan.csv (wan50, K=1).
  - Ferret b13 offline macros (\\tpcOffMbBThirteen*, \\tpcOffSecBThirteen*,
    \\tpcOffBThirteenSavePct*, \\tpcOffBThirteenTimePct*, plus Lo/Hi) are
    emitted only when csv/offline_b13.csv is present.
"""

from __future__ import annotations

import csv
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
EXP_TRIPTYCH_SCRIPT = REPO_ROOT / "repro" / "exp_triptych.sh"
EXP_OFFLINE_B13_SCRIPT = REPO_ROOT / "repro" / "exp_offline_b13.sh"
GEN_TABLES_SCRIPT = REPO_ROOT / "repro" / "gen_tables.py"
COST_MODEL_SCRIPT = REPO_ROOT / "baselines" / "triptych" / "cost_model.py"
QUOTED_CSV = REPO_ROOT / "baselines" / "quoted.csv"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cost_model = _load_module("tpc_cost_model_trip_test", COST_MODEL_SCRIPT)


def _parse_macros(numbers_tex: str) -> dict[str, str]:
    macros: dict[str, str] = {}
    for line in numbers_tex.splitlines():
        m = re.match(r"^\\newcommand\{\\([A-Za-z]+)\}\{(.*)\}$", line.strip())
        if m:
            name, val = m.group(1), m.group(2)
            assert name not in macros, f"Duplicate macro definition: \\{name}"
            macros[name] = val
    return macros


SAMPLE_OFFLINE_ROWS = [
    {
        "level": "44",
        "s": "64",
        "group_attempts": "3",
        "groups": "4",
        "bucket": "4",
        "triples_bytes": "7328094.0",
        "gmw_bytes": "227370.7",
        "flags_bytes": "789.3",
        "tables_bytes": "1823777.3",
        "commits_bytes": "251933.3",
        "coins_bytes": "128.0",
        "total_bytes": "9631303.3",
        "priced_bytes": "8587002.8",
        "spec_mb": "9.88",
        "cot_bits": "0.4032",
        "triple_bits": "156.71",
        "triples_ms": "2199.51",
        "gmw_ms": "92.43",
        "tables_ms": "351.51",
        "commits_ms": "97.22",
        "coins_ms": "0.19",
        "wall_ms": "2773.11",
        "setup_bytes": "938940",
        "keygen_bytes": "22362980",
        "keygen_ms": "7058.00",
        "peak_rss_kb": "4195900",
    },
    {
        "level": "65",
        "s": "64",
        "group_attempts": "2",
        "groups": "4",
        "bucket": "4",
        "triples_bytes": "10533837.0",
        "gmw_bytes": "308672.0",
        "flags_bytes": "1120.0",
        "tables_bytes": "3671522.0",
        "commits_bytes": "414999.0",
        "coins_bytes": "192.0",
        "total_bytes": "14929222.0",
        "priced_bytes": "13288404.5",
        "spec_mb": "14.29",
        "cot_bits": "0.4056",
        "triple_bits": "156.94",
        "triples_ms": "3160.02",
        "gmw_ms": "125.73",
        "tables_ms": "834.83",
        "commits_ms": "160.57",
        "coins_ms": "0.45",
        "wall_ms": "4382.26",
        "setup_bytes": "938940",
        "keygen_bytes": "23051362",
        "keygen_ms": "7445.02",
        "peak_rss_kb": "4153464",
    },
    {
        "level": "87",
        "s": "64",
        "group_attempts": "2",
        "groups": "4",
        "bucket": "4",
        "triples_bytes": "12864781.0",
        "gmw_bytes": "390784.0",
        "flags_bytes": "1504.0",
        "tables_bytes": "3412562.0",
        "commits_bytes": "465395.2",
        "coins_bytes": "192.0",
        "total_bytes": "17133714.2",
        "priced_bytes": "15322496.8",
        "spec_mb": "16.61",
        "cot_bits": "0.3988",
        "triple_bits": "156.29",
        "triples_ms": "3878.99",
        "gmw_ms": "183.12",
        "tables_ms": "648.16",
        "commits_ms": "176.94",
        "coins_ms": "4.53",
        "wall_ms": "4959.18",
        "setup_bytes": "938940",
        "keygen_bytes": "23791116",
        "keygen_ms": "7836.98",
        "peak_rss_kb": "4912840",
    },
    {
        "level": "44",
        "s": "40",
        "group_attempts": "2",
        "groups": "4",
        "bucket": "3",
        "triples_bytes": "4024336.0",
        "gmw_bytes": "245504.0",
        "flags_bytes": "800.0",
        "tables_bytes": "1839710.0",
        "commits_bytes": "261258.5",
        "coins_bytes": "192.0",
        "total_bytes": "6371000.5",
        "priced_bytes": "5648007.0",
        "spec_mb": "5.71",
        "cot_bits": "0.4287",
        "triple_bits": "87.15",
        "triples_ms": "1227.20",
        "gmw_ms": "80.06",
        "tables_ms": "355.94",
        "commits_ms": "99.85",
        "coins_ms": "0.56",
        "wall_ms": "1790.37",
        "setup_bytes": "938940",
        "keygen_bytes": "6335828",
        "keygen_ms": "2184.03",
        "peak_rss_kb": "1808324",
    },
    {
        "level": "65",
        "s": "40",
        "group_attempts": "2",
        "groups": "4",
        "bucket": "3",
        "triples_bytes": "5757840.0",
        "gmw_bytes": "308672.0",
        "flags_bytes": "1120.0",
        "tables_bytes": "3671474.0",
        "commits_bytes": "387979.5",
        "coins_bytes": "192.0",
        "total_bytes": "10126157.5",
        "priced_bytes": "9064298.7",
        "spec_mb": "8.51",
        "cot_bits": "0.4067",
        "triple_bits": "85.96",
        "triples_ms": "1775.48",
        "gmw_ms": "100.95",
        "tables_ms": "828.97",
        "commits_ms": "143.53",
        "coins_ms": "0.19",
        "wall_ms": "2951.12",
        "setup_bytes": "938940",
        "keygen_bytes": "6969902",
        "keygen_ms": "2512.93",
        "peak_rss_kb": "2747988",
    },
    {
        "level": "87",
        "s": "40",
        "group_attempts": "2",
        "groups": "4",
        "bucket": "3",
        "triples_bytes": "7060288.0",
        "gmw_bytes": "390592.0",
        "flags_bytes": "1504.0",
        "tables_bytes": "3412610.0",
        "commits_bytes": "465275.5",
        "coins_bytes": "192.0",
        "total_bytes": "11328957.5",
        "priced_bytes": "10153697.8",
        "spec_mb": "9.64",
        "cot_bits": "0.4087",
        "triple_bits": "86.07",
        "triples_ms": "2176.24",
        "gmw_ms": "133.17",
        "tables_ms": "649.86",
        "commits_ms": "177.61",
        "coins_ms": "4.34",
        "wall_ms": "3193.16",
        "setup_bytes": "938940",
        "keygen_bytes": "7803418",
        "keygen_ms": "2871.20",
        "peak_rss_kb": "3131388",
    },
]

SAMPLE_ONLINE_ROWS = [
    {
        "kind": "tpc",
        "level": "44",
        "profile": "lan",
        "K": "1",
        "offline_mode": "dealer",
        "M": "1000",
        "verified_count": "1000",
        "attempts_mean": "4.32",
        "online_bytes_per_sig_mean": "53670",
        "online_ms_median": "6.5",
        "online_ms_p95": "15.0",
        "online_ms_mean": "7.0",
    },
    {
        "kind": "tpc",
        "level": "65",
        "profile": "lan",
        "K": "1",
        "offline_mode": "dealer",
        "M": "1000",
        "verified_count": "1000",
        "attempts_mean": "5.10",
        "online_bytes_per_sig_mean": "83344",
        "online_ms_median": "14.2",
        "online_ms_p95": "30.0",
        "online_ms_mean": "15.0",
    },
    {
        "kind": "tpc",
        "level": "87",
        "profile": "lan",
        "K": "1",
        "offline_mode": "dealer",
        "M": "1000",
        "verified_count": "1000",
        "attempts_mean": "3.87",
        "online_bytes_per_sig_mean": "82896",
        "online_ms_median": "11.9",
        "online_ms_p95": "25.0",
        "online_ms_mean": "12.5",
    },
]


def _write_csv(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fp:
        w = csv.DictWriter(fp, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


class TestGenTablesTriptych(unittest.TestCase):
    def _setup_results_dir(self, rdir: Path) -> None:
        csv_dir = rdir / "csv"
        csv_dir.mkdir(parents=True, exist_ok=True)
        _write_csv(csv_dir / "offline.csv", SAMPLE_OFFLINE_ROWS)
        _write_csv(csv_dir / "online_bytes.csv", SAMPLE_ONLINE_ROWS)

        env = os.environ.copy()
        env["TPC_REPO_ROOT"] = str(REPO_ROOT)
        env["TPC_RESULTS_DIR"] = str(rdir)
        proc = subprocess.run(
            ["bash", str(EXP_TRIPTYCH_SCRIPT)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_exp_triptych_writes_break_even_for_model_and_measured(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_trip_csv_") as tmp:
            rdir = Path(tmp) / "results"
            self._setup_results_dir(rdir)

            trip_csv = rdir / "csv" / "triptych_model.csv"
            self.assertTrue(trip_csv.is_file())
            with trip_csv.open(newline="", encoding="utf-8") as fp:
                rows = list(csv.DictReader(fp))
            self.assertEqual(len(rows), 24)
            self.assertIn("break_even_edabit_bytes", rows[0])

            off_by_key = {(int(r["level"]), int(r["s"])): r for r in SAMPLE_OFFLINE_ROWS}
            for row in rows:
                lv = int(row["level"])
                s = int(row["s"])
                cot_mode = row["cot_mode"]
                cot_bits = float(row["cot_bits"])
                col = "priced_bytes" if cot_mode == "model" else "total_bytes"
                ours_mb = float(off_by_key[(lv, s)][col]) / 1e6
                expected_be = cost_model.break_even_edabit_bytes(
                    lv, s, ours_mb, cot_bits=cot_bits
                )
                self.assertAlmostEqual(
                    float(row["break_even_edabit_bytes"]),
                    expected_be,
                    places=2,
                    msg=f"Mismatch at level={lv} s={s} cot_mode={cot_mode}",
                )

    def test_gen_tables_macros_from_csv_and_missing_column_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_trip_gen_") as tmp:
            rdir = Path(tmp) / "results"
            self._setup_results_dir(rdir)

            out_with_col = Path(tmp) / "out_with_col"
            proc1 = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                    "--mode",
                    "full",
                    "--out-dir",
                    str(out_with_col),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc1.returncode, 0, proc1.stderr)
            macros_with = _parse_macros((out_with_col / "numbers.tex").read_text(encoding="utf-8"))

            expected_macros = {
                "tpcBreakEvenEdabitFF": "32",
                "tpcBreakEvenEdabitSF": "247",
                "tpcBreakEvenEdabitES": "93",
                "tpcBreakEvenEdabitSFortyFF": "-45",
                "tpcBreakEvenEdabitSFortySF": "113",
                "tpcBreakEvenEdabitSFortyES": "-9",
                "tpcEdabitPriceAllIn": "1,160",
                "tpcTriptychOnlineFF": "300,958",
                "tpcOnlineRatioFF": "49.4",
                "tpcTriptychOnlineSF": "458,558",
                "tpcOnlineRatioSF": "57.0",
                "tpcTriptychOnlineES": "563,486",
                "tpcOnlineRatioES": "53.3",
                "tpcOnlineTotalBytesFF": "12,192",
                "tpcOnlineTotalRatioFF": "25.1",
                "tpcOnlineTotalBytesSF": "16,096",
                "tpcOnlineTotalRatioSF": "29.0",
                "tpcOnlineTotalBytesES": "21,152",
                "tpcOnlineTotalRatioES": "27.1",
            }
            for k, v in expected_macros.items():
                self.assertEqual(macros_with.get(k), v, f"Macro \\{k} mismatch")

            # Remove break_even_edabit_bytes from triptych_model.csv and verify fallback
            trip_csv = rdir / "csv" / "triptych_model.csv"
            with trip_csv.open(newline="", encoding="utf-8") as fp:
                orig_rows = list(csv.DictReader(fp))
            stripped_rows = [
                {k: v for k, v in row.items() if k != "break_even_edabit_bytes"}
                for row in orig_rows
            ]
            _write_csv(trip_csv, stripped_rows)

            out_fallback = Path(tmp) / "out_fallback"
            proc2 = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                    "--mode",
                    "full",
                    "--out-dir",
                    str(out_fallback),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertEqual(
                (out_with_col / "numbers.tex").read_text(encoding="utf-8"),
                (out_fallback / "numbers.tex").read_text(encoding="utf-8"),
            )

            # Verify --macro-suffix propagates to new macros
            out_sfx = Path(tmp) / "out_sfx"
            proc3 = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                    "--out-dir",
                    str(out_sfx),
                    "--macro-suffix",
                    "Arm",
                    "--numbers-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc3.returncode, 0, proc3.stderr)
            macros_sfx = _parse_macros((out_sfx / "numbers.tex").read_text(encoding="utf-8"))
            self.assertEqual(macros_sfx.get("tpcBreakEvenEdabitFFArm"), "32")
            self.assertEqual(macros_sfx.get("tpcBreakEvenEdabitSFortySFArm"), "113")
            self.assertEqual(macros_sfx.get("tpcEdabitPriceAllInArm"), "1,160")

    def test_tab2_online_columns_and_quoted_wan_lat_macros(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_trip_tab2_") as tmp:
            rdir = Path(tmp) / "results"
            self._setup_results_dir(rdir)

            proc = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                    "--mode",
                    "full",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            tab2 = (rdir / "tex" / "tab2_online_offline.tex").read_text(encoding="utf-8")
            self.assertIn(
                "Level & R1 (B) & R2 (B) & R3 (B) & Tot./att & 2-pty/sig & "
                "T.\\ P2 & P2 rat. & T.\\ tot. & Tot.\\ rat. \\\\",
                tab2,
            )
            self.assertIn(
                "ML-DSA-44 & 800 & 2,336 & 2,960 & 6,096 & 53,670 & "
                "300,958 & 49.4$\\times$ & 306,370 & 25.1$\\times$ \\\\",
                tab2,
            )
            self.assertIn(
                "ML-DSA-65 & 800 & 3,552 & 3,696 & 8,048 & 83,344 & "
                "458,558 & 57.0$\\times$ & 466,082 & 29.0$\\times$ \\\\",
                tab2,
            )
            self.assertIn(
                "ML-DSA-87 & 1,056 & 4,352 & 5,168 & 10,576 & 82,896 & "
                "563,486 & 53.3$\\times$ & 573,346 & 27.1$\\times$ \\\\",
                tab2,
            )
            self.assertIn("label = {tab:online}", tab2)
            self.assertIn("label = {tab:offline}", tab2)

            # Quoted CSV records per-attempt and per-signature WAN latencies
            with QUOTED_CSV.open(newline="", encoding="utf-8") as fp:
                q_reader = csv.DictReader(fp)
                assert q_reader.fieldnames is not None
                self.assertIn("wan50_ms_per_att", q_reader.fieldnames)
                self.assertIn("wan50_ms_per_sig", q_reader.fieldnames)
            macros = _parse_macros((rdir / "tex" / "numbers.tex").read_text(encoding="utf-8"))
            self.assertEqual(macros.get("tpcTripWanSigMsFF"), "467")
            self.assertEqual(macros.get("tpcTripWanSigMsSF"), "581")
            self.assertEqual(macros.get("tpcTripWanSigMsES"), "451")
            self.assertEqual(macros.get("tpcTripWanSigMsLo"), "451")
            self.assertEqual(macros.get("tpcTripWanSigMsHi"), "581")
            self.assertEqual(macros.get("tpcTripWanAttMsFF"), "110.0")
            self.assertNotIn("tpcTripWanAttMsSF", macros)
            self.assertNotIn("tpcTripWanAttMsES", macros)
            # Without wan.csv, sequential mean and ratio macros are omitted
            self.assertFalse(any(k.startswith("tpcWanFiftyKOneMean") for k in macros))
            self.assertFalse(any(k.startswith("tpcTripWanSigRatio") for k in macros))
            # Without offline_b13.csv, b13 macros are omitted
            self.assertFalse(any("BThirteen" in k for k in macros))

    def test_wan_sequential_mean_and_triptych_wan_macros(self) -> None:
        wan_rows = [
            {
                "kind": "tpc",
                "level": "44",
                "profile": "wan50",
                "K": "1",
                "offline_mode": "dealer",
                "M": "1000",
                "verified_count": "1000",
                "attempts_mean": "4.3150",
                "online_bytes_per_sig_mean": "53670.0",
                "online_ms_median": "237.0771",
                "online_ms_p95": "947.7974",
                "online_ms_mean": "340.9944",
            },
            {
                "kind": "tpc",
                "level": "65",
                "profile": "wan50",
                "K": "1",
                "offline_mode": "dealer",
                "M": "1000",
                "verified_count": "1000",
                "attempts_mean": "5.1000",
                "online_bytes_per_sig_mean": "83344.2",
                "online_ms_median": "321.8147",
                "online_ms_p95": "1128.4063",
                "online_ms_mean": "411.3657",
            },
            {
                "kind": "tpc",
                "level": "87",
                "profile": "wan50",
                "K": "1",
                "offline_mode": "dealer",
                "M": "1000",
                "verified_count": "1000",
                "attempts_mean": "3.8740",
                "online_bytes_per_sig_mean": "82895.9",
                "online_ms_median": "245.1376",
                "online_ms_p95": "898.5635",
                "online_ms_mean": "316.8744",
            },
        ]
        with tempfile.TemporaryDirectory(prefix="tpc_wan_mean_") as tmp:
            rdir = Path(tmp) / "results"
            self._setup_results_dir(rdir)
            _write_csv(rdir / "csv" / "wan.csv", wan_rows)

            out_dir = Path(tmp) / "out"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                    "--out-dir",
                    str(out_dir),
                    "--numbers-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            macros = _parse_macros((out_dir / "numbers.tex").read_text(encoding="utf-8"))
            expected = {
                "tpcWanFiftyKOneMeanFF": "341.0",
                "tpcWanFiftyKOneMeanSF": "411.4",
                "tpcWanFiftyKOneMeanES": "316.9",
                "tpcWanFiftyKOneMeanLo": "316.9",
                "tpcWanFiftyKOneMeanHi": "411.4",
                "tpcTripWanSigMsFF": "467",
                "tpcTripWanSigMsSF": "581",
                "tpcTripWanSigMsES": "451",
                "tpcTripWanSigMsLo": "451",
                "tpcTripWanSigMsHi": "581",
                "tpcTripWanAttMsFF": "110.0",
                "tpcTripWanSigRatioFF": "1.37",
                "tpcTripWanSigRatioSF": "1.41",
                "tpcTripWanSigRatioES": "1.42",
                "tpcTripWanSigRatioLo": "1.37",
                "tpcTripWanSigRatioHi": "1.42",
            }
            for k, v in expected.items():
                self.assertEqual(macros.get(k), v, f"Macro \\{k} mismatch")

            out_arm = Path(tmp) / "out_arm"
            proc_arm = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                    "--out-dir",
                    str(out_arm),
                    "--macro-suffix",
                    "Arm",
                    "--numbers-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_arm.returncode, 0, proc_arm.stderr)
            macros_arm = _parse_macros((out_arm / "numbers.tex").read_text(encoding="utf-8"))
            for k, v in expected.items():
                self.assertEqual(macros_arm.get(f"{k}Arm"), v, f"Macro \\{k}Arm mismatch")

    def test_offline_b13_macros_absent_and_present(self) -> None:
        # Synthetic b13 rows (s=64) compared against SAMPLE_OFFLINE_ROWS (b12):
        # 44: 8.600000 MB vs 9.6313033 MB -> 10.7% saved; 3200.0 ms vs 2773.11 ms -> +15% time
        # 65: 13.300000 MB vs 14.929222 MB -> 10.9% saved; 5200.0 ms vs 4382.26 ms -> +19% time
        # 87: 15.200000 MB vs 17.1337142 MB -> 11.3% saved; 5600.0 ms vs 4959.18 ms -> +13% time
        b13_rows = []
        overrides = {
            44: ("8600000.0", "3200.00"),
            65: ("13300000.0", "5200.00"),
            87: ("15200000.0", "5600.00"),
        }
        for row in SAMPLE_OFFLINE_ROWS:
            if row["s"] != "64":
                continue
            lv = int(row["level"])
            r_copy = dict(row)
            r_copy["total_bytes"], r_copy["wall_ms"] = overrides[lv]
            b13_rows.append(r_copy)

        with tempfile.TemporaryDirectory(prefix="tpc_b13_") as tmp:
            rdir = Path(tmp) / "results"
            self._setup_results_dir(rdir)

            # 1. Absent offline_b13.csv -> emit nothing for b13
            out_no = Path(tmp) / "out_no"
            proc_no = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                    "--out-dir",
                    str(out_no),
                    "--numbers-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_no.returncode, 0, proc_no.stderr)
            macros_no = _parse_macros((out_no / "numbers.tex").read_text(encoding="utf-8"))
            self.assertFalse(any("BThirteen" in k for k in macros_no))

            # 2. Present offline_b13.csv -> emit all four families + Lo/Hi
            _write_csv(rdir / "csv" / "offline_b13.csv", b13_rows)
            out_yes = Path(tmp) / "out_yes"
            proc_yes = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                    "--out-dir",
                    str(out_yes),
                    "--numbers-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_yes.returncode, 0, proc_yes.stderr)
            macros_yes = _parse_macros((out_yes / "numbers.tex").read_text(encoding="utf-8"))
            expected = {
                "tpcOffMbBThirteenFF": "8.60",
                "tpcOffMbBThirteenSF": "13.30",
                "tpcOffMbBThirteenES": "15.20",
                "tpcOffMbBThirteenLo": "8.60",
                "tpcOffMbBThirteenHi": "15.20",
                "tpcOffSecBThirteenFF": "3.20",
                "tpcOffSecBThirteenSF": "5.20",
                "tpcOffSecBThirteenES": "5.60",
                "tpcOffSecBThirteenLo": "3.20",
                "tpcOffSecBThirteenHi": "5.60",
                "tpcOffBThirteenSavePctFF": "10.7",
                "tpcOffBThirteenSavePctSF": "10.9",
                "tpcOffBThirteenSavePctES": "11.3",
                "tpcOffBThirteenSavePctLo": "10.7",
                "tpcOffBThirteenSavePctHi": "11.3",
                "tpcOffBThirteenTimePctFF": "15",
                "tpcOffBThirteenTimePctSF": "19",
                "tpcOffBThirteenTimePctES": "13",
                "tpcOffBThirteenTimePctLo": "13",
                "tpcOffBThirteenTimePctHi": "19",
            }
            for k, v in expected.items():
                self.assertEqual(macros_yes.get(k), v, f"Macro \\{k} mismatch")

            # 3. Verify --macro-suffix propagates to b13 families and Lo/Hi
            out_arm = Path(tmp) / "out_arm"
            proc_arm = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                    "--out-dir",
                    str(out_arm),
                    "--macro-suffix",
                    "Arm",
                    "--numbers-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_arm.returncode, 0, proc_arm.stderr)
            macros_arm = _parse_macros((out_arm / "numbers.tex").read_text(encoding="utf-8"))
            for k, v in expected.items():
                self.assertEqual(macros_arm.get(f"{k}Arm"), v, f"Macro \\{k}Arm mismatch")

    def test_exp_offline_b13_script_invokes_ferret_b13(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_exp_b13_") as tmp:
            bdir = Path(tmp) / "build"
            rdir = Path(tmp) / "results"
            bdir.mkdir(parents=True)
            stub = bdir / "bench_offline"
            stub.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "lv=''; s=''; n=''; csv=''\n"
                "while [[ $# -gt 0 ]]; do\n"
                "  case \"$1\" in\n"
                "    -l) lv=\"$2\"; shift 2 ;;\n"
                "    -s) s=\"$2\"; shift 2 ;;\n"
                "    -n) n=\"$2\"; shift 2 ;;\n"
                "    -c) csv=\"$2\"; shift 2 ;;\n"
                "    *) shift ;;\n"
                "  esac\n"
                "done\n"
                "if [[ ! -f \"$csv\" ]]; then\n"
                "  echo 'level,s,groups,ferret' > \"$csv\"\n"
                "fi\n"
                "echo \"${lv},${s},${n},${TPC_FERRET:-unset}\" >> \"$csv\"\n"
                "echo \"stub L${lv} s=${s} n=${n} ferret=${TPC_FERRET:-unset}\"\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)

            env = os.environ.copy()
            env["TPC_REPO_ROOT"] = str(REPO_ROOT)
            env["TPC_BUILD_DIR"] = str(bdir)
            env["TPC_RESULTS_DIR"] = str(rdir)
            env["TPC_MODE"] = "full"
            env["TPC_SETS"] = "44,65,87"
            proc = subprocess.run(
                ["bash", str(EXP_OFFLINE_B13_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out_csv = rdir / "csv" / "offline_b13.csv"
            self.assertTrue(out_csv.is_file())
            with out_csv.open(newline="", encoding="utf-8") as fp:
                rows = list(csv.DictReader(fp))
            self.assertEqual(
                rows,
                [
                    {"level": "44", "s": "64", "groups": "4", "ferret": "b13"},
                    {"level": "65", "s": "64", "groups": "4", "ferret": "b13"},
                    {"level": "87", "s": "64", "groups": "4", "ferret": "b13"},
                ],
            )
            for lv in (44, 65, 87):
                log = rdir / "raw" / "offline_b13" / f"offline_b13_L{lv}_s64.log"
                self.assertTrue(log.is_file())
                self.assertIn("ferret=b13", log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
