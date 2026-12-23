#!/usr/bin/env python3
"""Unit and integration tests for real-deployment support in repro/gen_tables.py.

Verifies:
  - Committed real-deployment CSVs and meta.csv files under repro/expected/real/
    load cleanly and satisfy initiator >= responder and 100% verification.
  - repro/gen_tables.py generates tex/tab5_real.tex (single-column talltblr)
    and valid ASCII-only \\tpcReal... macros in numbers.tex from the committed
    data, both with the default --real-dir and an explicit --real-dir.
  - Passing --real-dir "" disables tab5_real.tex and real-deployment macros.
  - Passing --macro-suffix propagates cleanly to all \\tpcReal... macros.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
GEN_TABLES_SCRIPT = REPO_ROOT / "repro" / "gen_tables.py"
QUOTED_CSV = REPO_ROOT / "baselines" / "quoted.csv"
REAL_DIR = REPO_ROOT / "repro" / "expected" / "real"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gen_tables = _load_module("tpc_gen_tables", GEN_TABLES_SCRIPT)


def _parse_macros(numbers_tex: str) -> dict[str, str]:
    macros: dict[str, str] = {}
    for line in numbers_tex.splitlines():
        m = re.match(r"^\\newcommand\{\\([A-Za-z]+)\}\{(.*)\}$", line.strip())
        if m:
            name, val = m.group(1), m.group(2)
            assert name not in macros, f"Duplicate macro definition: \\{name}"
            macros[name] = val
    return macros


class TestGenTablesReal(unittest.TestCase):
    def test_load_committed_real_deployments(self) -> None:
        self.assertTrue(REAL_DIR.is_dir(), f"Missing {REAL_DIR}")
        data = gen_tables.load_real_deployments(str(REAL_DIR))
        self.assertIsNotNone(data)
        assert data is not None

        for key in ("wan_x86", "phone_pixel8a", "phone_pixel6pro"):
            self.assertIn(key, data)
            meta = data[key]["meta"]
            for col in (
                "kind",
                "device_model",
                "soc",
                "rtt_min_ms",
                "rtt_avg_ms",
                "link_description",
            ):
                self.assertTrue(meta.get(col), f"Missing meta.{col} for {key}")

        wan = data["wan_x86"]
        for lv in (44, 65, 87):
            sp = wan["sign_par"][lv]
            self.assertTrue(sp["all_verified"])
            self.assertEqual(sp["verified"], 300)
            self.assertGreater(sp["init_med_ms"], sp["resp_med_ms"])
            self.assertAlmostEqual(
                sp["mean_med_ms"],
                0.5 * (sp["init_med_ms"] + sp["resp_med_ms"]),
                places=9,
            )
            ep = wan["emu_sign_par"][lv]
            self.assertTrue(ep["all_verified"])
            self.assertEqual(ep["verified"], 300)
            # Symmetric emulated WAN-50 median should track the mean of real roles
            self.assertLess(
                abs(ep["med_ms"] - sp["mean_med_ms"]) / sp["mean_med_ms"],
                0.10,
            )
            wo = wan["offline"][lv]
            self.assertGreater(wo["wall_ms"], 1000.0)
            self.assertGreater(wo["bytes_per_att"], 9.0e6)

        for pkey in ("phone_pixel8a", "phone_pixel6pro"):
            pdata = data[pkey]
            for lv, expected_m in ((44, 100), (65, 40), (87, 40)):
                sp = pdata["sign_par"][lv]
                self.assertTrue(sp["all_verified"])
                self.assertEqual(sp["verified"], expected_m)
                self.assertGreater(sp["init_med_ms"], sp["resp_med_ms"])
            off44 = pdata["offline"][44]
            self.assertGreater(off44["wall_ms"], 10000.0)
            self.assertGreater(off44["cpu_ms"], 5000.0)
            self.assertGreater(off44["rss_mb"], 300.0)
            self.assertLess(off44["rss_mb"], 500.0)
            self.assertNotIn(65, pdata["offline"])
            self.assertNotIn(87, pdata["offline"])

    def test_cli_generates_tab5_and_macros(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_gen_real_") as tmp:
            rdir = Path(tmp) / "results"
            (rdir / "csv").mkdir(parents=True)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--mode",
                    "full",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            tab5_path = rdir / "tex" / "tab5_real.tex"
            numbers_path = rdir / "tex" / "numbers.tex"
            paper_path = rdir / "paper-results.tex"
            self.assertTrue(tab5_path.is_file())
            self.assertTrue(numbers_path.is_file())
            self.assertTrue(paper_path.is_file())

            tab5 = tab5_path.read_text(encoding="utf-8")
            self.assertIn("\\begin{table}[t]", tab5)
            self.assertNotIn("\\begin{table*}", tab5)
            self.assertIn("\\begin{talltblr}", tab5)
            self.assertIn(
                "caption = {Real deployments: signing latency (ms) and offline cost.}",
                tab5,
            )
            self.assertIn("Setting & 44 & 65 & 87 \\\\", tab5)

            expected_rows = [
                "VM WAN, initiator",
                "VM WAN, responder",
                "Emulated WAN-50",
                "Pixel 8a, initiator",
                "Pixel 6 Pro, initiator",
                "VM WAN offline (s/att)",
                "Emulated offline (s/att)",
                "Pixel 8a offline (s/att)",
                "Pixel 6 Pro offline (s/att)",
            ]
            last_pos = -1
            for label in expected_rows:
                pos = tab5.find(label)
                self.assertGreater(pos, last_pos, f"Row out of order or missing: {label}")
                last_pos = pos
            self.assertIn("Pixel 8a offline (s/att) & 13.15 & -- & -- \\\\", tab5)
            self.assertIn("Pixel 6 Pro offline (s/att) & 14.35 & -- & -- \\\\", tab5)
            self.assertIn("remark{Note}", tab5)
            self.assertIn("all verified", tab5)
            self.assertIn("380~MiB RSS", tab5)

            paper_tex = paper_path.read_text(encoding="utf-8")
            self.assertIn("\\input{tex/tab5_real.tex}", paper_tex)

            macros = _parse_macros(numbers_path.read_text(encoding="utf-8"))
            self.assertEqual(macros["tpcRealWanRttAvg"], "50.5")
            self.assertEqual(macros["tpcRealWanInitMedFF"], "103.7")
            self.assertEqual(macros["tpcRealWanRespMedFF"], "56.7")
            self.assertEqual(macros["tpcRealWanMeanMedFF"], "80.2")
            self.assertEqual(macros["tpcRealEmuMedFF"], "85.8")
            self.assertEqual(macros["tpcRealWanInitMedSF"], "114.8")
            self.assertEqual(macros["tpcRealWanInitMedES"], "122.9")
            self.assertEqual(macros["tpcRealWanOffSecFF"], "4.66")
            self.assertEqual(macros["tpcRealWanOffSecSF"], "6.82")
            self.assertEqual(macros["tpcRealWanOffSecES"], "7.07")
            self.assertEqual(macros["tpcRealEmuOffSecFF"], "4.48")
            self.assertEqual(macros["tpcRealPixelEightAInitMedFF"], "158.5")
            self.assertEqual(macros["tpcRealPixelEightAOffSecFF"], "13.15")
            self.assertEqual(macros["tpcRealPixelEightAOffCpuSecFF"], "6.99")
            self.assertEqual(macros["tpcRealPixelEightAOffRssMbFF"], "380")
            self.assertEqual(macros["tpcRealPixelEightAKgSecFF"], "35.2")
            self.assertEqual(macros["tpcRealPixelSixProInitMedFF"], "158.7")
            self.assertEqual(macros["tpcRealPixelSixProOffSecFF"], "14.35")
            self.assertEqual(macros["tpcRealPixelSixProOffCpuSecFF"], "6.50")
            self.assertEqual(macros["tpcRealPixelSixProOffRssMbFF"], "380")
            self.assertEqual(macros["tpcRealPixelSixProKgSecFF"], "36.4")
            self.assertEqual(macros["tpcRealTotalVerified"], "2,160")

    def test_cli_disable_real_dir_and_macro_suffix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_gen_opt_") as tmp:
            rdir = Path(tmp) / "results"
            (rdir / "csv").mkdir(parents=True)

            # Disabled via --real-dir ""
            proc_off = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    "",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_off.returncode, 0, proc_off.stderr)
            self.assertFalse((rdir / "tex" / "tab5_real.tex").exists())
            self.assertNotIn(
                "tab5_real.tex", (rdir / "paper-results.tex").read_text(encoding="utf-8")
            )
            macros_off = _parse_macros((rdir / "tex" / "numbers.tex").read_text(encoding="utf-8"))
            self.assertFalse(any(k.startswith("tpcRealWan") for k in macros_off))

            # Enabled with --macro-suffix and --out-dir
            out_dir = Path(tmp) / "out_sfx"
            proc_sfx = subprocess.run(
                [
                    sys.executable,
                    str(GEN_TABLES_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--quoted",
                    str(QUOTED_CSV),
                    "--real-dir",
                    str(REAL_DIR),
                    "--out-dir",
                    str(out_dir),
                    "--macro-suffix",
                    "Deploy",
                    "--numbers-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sfx.returncode, 0, proc_sfx.stderr)
            macros_sfx = _parse_macros((out_dir / "numbers.tex").read_text(encoding="utf-8"))
            self.assertIn("tpcRealWanInitMedFFDeploy", macros_sfx)
            self.assertIn("tpcRealPixelEightAInitMedFFDeploy", macros_sfx)
            self.assertIn("tpcRealPixelSixProOffSecFFDeploy", macros_sfx)


class StorageFallbackTest(unittest.TestCase):
    def test_storage_column_from_real_dir_fallback(self):
        """Result sets without the storage column take it from the real-deployment CSVs."""
        import csv as _csv
        import os
        import subprocess
        import sys
        import tempfile

        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        real = os.path.join(repo, "repro", "expected", "real")
        rows = []
        for lv in (44, 65, 87):
            src = os.path.join(real, "wan_x86", f"emu_off_L{lv}.csv")
            with open(src, newline="") as fp:
                rows.extend(_csv.DictReader(fp))
        cols = [c for c in rows[0] if c != "storage_bytes_per_att_party"]
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "res", "csv"))
            with open(os.path.join(td, "res", "csv", "offline.csv"), "w", newline="") as fp:
                w = _csv.DictWriter(fp, fieldnames=cols, extrasaction="ignore")
                w.writeheader()
                for r in rows:
                    w.writerow(dict(r, s="64"))
            subprocess.run(
                [sys.executable, os.path.join(repo, "repro", "gen_tables.py"),
                 "--results-dir", os.path.join(td, "res"), "--real-dir", real,
                 "--quoted", os.path.join(repo, "baselines", "quoted.csv"),
                 "--numbers-only", "--out-dir", os.path.join(td, "out")],
                check=True, capture_output=True)
            with open(os.path.join(td, "out", "numbers.tex")) as fp:
                txt = fp.read()
        self.assertIn("\\tpcStorageMbFF}{9.18}", txt)
        self.assertIn("\\tpcStorageMbSF}{24.09}", txt)
        self.assertIn("\\tpcStorageMbES}{17.11}", txt)


if __name__ == "__main__":
    unittest.main()
