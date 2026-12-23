#!/usr/bin/env python3
"""Unit tests for baselines/ablations.py.

Verifies:
  - Variant (a) matches both measured offline totals (from offline.csv) and
    model-priced totals (at 0.2 b/COT) within 1% across ML-DSA-44, 65, 87.
  - Variant (b) removes Boolean range flags and charges F_q MAC opening on w
    plus G = n_z + n_w edaBit conversions via cost_model.edabit_bytes.
  - Variant (c) removes comparison tables + one-hot/EQ triples and charges
    half-gates (2 x 128 bits/AND) for MLDSALevel.g2 release gates.
  - CLI outputs a valid CSV and a LaTeX-free plain-text table.
"""

from __future__ import annotations

import csv
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
ABLATIONS_SCRIPT = REPO_ROOT / "baselines" / "ablations.py"
TRIPTYCH_MODEL = REPO_ROOT / "baselines" / "triptych" / "cost_model.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ablations = _load_module("tpc_ablations", ABLATIONS_SCRIPT)
triptych = _load_module("tpc_triptych_for_ablation_test", TRIPTYCH_MODEL)


# Measured s=64 offline.csv reference rows from bench_offline on this codebase.
REFERENCE_OFFLINE_ROWS = [
    {
        "level": "44",
        "s": "64",
        "group_attempts": "3",
        "groups": "1",
        "bucket": "4",
        "triples_bytes": "7328094.0",
        "gmw_bytes": "227371.0",
        "flags_bytes": "789.0",
        "tables_bytes": "1823777.0",
        "commits_bytes": "252132.0",
        "coins_bytes": "128.0",
        "total_bytes": "9631502.0",
        "priced_bytes": "8587000.0",
        "spec_mb": "9.88",
        "cot_bits": "0.4030",
    },
    {
        "level": "65",
        "s": "64",
        "group_attempts": "2",
        "groups": "1",
        "bucket": "4",
        "triples_bytes": "10533837.0",
        "gmw_bytes": "308672.0",
        "flags_bytes": "1120.0",
        "tables_bytes": "3671474.0",
        "commits_bytes": "415232.0",
        "coins_bytes": "192.0",
        "total_bytes": "14929407.0",
        "priced_bytes": "13289000.0",
        "spec_mb": "14.29",
        "cot_bits": "0.4060",
    },
    {
        "level": "87",
        "s": "64",
        "group_attempts": "2",
        "groups": "1",
        "bucket": "4",
        "triples_bytes": "12864781.0",
        "gmw_bytes": "390784.0",
        "flags_bytes": "1504.0",
        "tables_bytes": "3412658.0",
        "commits_bytes": "464983.0",
        "coins_bytes": "192.0",
        "total_bytes": "17133398.0",
        "priced_bytes": "15322000.0",
        "spec_mb": "16.61",
        "cot_bits": "0.3990",
    },
]


def _write_fixture_offline_csv(results_dir: Path) -> Path:
    csv_dir = results_dir / "csv"
    csv_dir.mkdir(parents=True, exist_ok=True)
    path = csv_dir / "offline.csv"
    fieldnames = list(REFERENCE_OFFLINE_ROWS[0].keys())
    with path.open("w", newline="", encoding="utf-8") as fp:
        w = csv.DictWriter(fp, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(REFERENCE_OFFLINE_ROWS)
    return path


class TestAblations(unittest.TestCase):
    def test_variant_a_matches_measured_within_1_percent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_abl_meas_") as tmp:
            rdir = Path(tmp)
            _write_fixture_offline_csv(rdir)
            results = ablations.compute_all(results_dir=rdir, s=64)
            self.assertEqual([r["level"] for r in results], [44, 65, 87])
            for r in results:
                model_b = r["variants"][0]["bytes"]
                meas_b = r["measured_bytes"]
                self.assertIsNotNone(meas_b)
                rel_err = abs(model_b - meas_b) / meas_b
                self.assertLessEqual(
                    rel_err,
                    0.01,
                    f"ML-DSA-{r['level']} variant (a) {model_b:.0f} B differs "
                    f"from measured {meas_b:.0f} B by {rel_err * 100:.3f}% (> 1%)",
                )

    def test_variant_a_matches_model_priced_at_0_2_cot_within_1_percent(
        self,
    ) -> None:
        priced_ref = {
            int(r["level"]): float(r["priced_bytes"])
            for r in REFERENCE_OFFLINE_ROWS
        }
        results = ablations.compute_all(cot_bits=0.2, s=64)
        for r in results:
            lv = r["level"]
            model_b = r["variants"][0]["bytes"]
            ref_b = priced_ref[lv]
            rel_err = abs(model_b - ref_b) / ref_b
            self.assertLessEqual(
                rel_err,
                0.01,
                f"ML-DSA-{lv} variant (a) @0.2 b/COT {model_b:.0f} B differs "
                f"from model-priced {ref_b:.0f} B by {rel_err * 100:.3f}% (> 1%)",
            )

    def test_variants_b_and_c_semantics(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_abl_bc_") as tmp:
            rdir = Path(tmp)
            _write_fixture_offline_csv(rdir)
            results = ablations.compute_all(results_dir=rdir, s=64)
            for r in results:
                lv = r["level"]
                va, vb, vc = r["variants"]
                cot = r["cot_bits"]
                # (b) F_q MACs + edaBits costs more than exact Boolean range flags
                self.assertGreater(vb["bytes"], va["bytes"])
                expected_unit_eb = triptych.edabit_bytes(lv, 64, 4, cot)
                self.assertAlmostEqual(
                    r["details_b"]["edabit_unit_bytes"],
                    expected_unit_eb,
                    places=9,
                )
                expected_coeffs = (
                    triptych.LEVELS[lv].nz + triptych.LEVELS[lv].nw
                )
                self.assertEqual(
                    r["details_b"]["converted_coeffs"], expected_coeffs
                )

                # (c) Authenticated-garbling release (lower bound) stays within
                # about 15% of the implemented offline cost at every level.
                self.assertLess(abs(vc["bytes"] / va["bytes"] - 1.0), 0.15)
                self.assertEqual(
                    r["details_c"]["release_circuit_ands"],
                    triptych.LEVELS[lv].g2,
                )
                self.assertGreater(
                    r["details_c"]["gc_release_bytes"],
                    triptych.LEVELS[lv].g2 * 132.0,
                )

    def test_cli_outputs_csv_and_latex_free_table(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tpc_abl_cli_") as tmp:
            rdir = Path(tmp)
            _write_fixture_offline_csv(rdir)
            csv_out = rdir / "csv" / "ablations.csv"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ABLATIONS_SCRIPT),
                    "--results-dir",
                    str(rdir),
                    "--csv",
                    str(csv_out),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            out = proc.stdout
            self.assertIn("ML-DSA-44", out)
            self.assertIn("ML-DSA-65", out)
            self.assertIn("ML-DSA-87", out)
            # Verify LaTeX-free plain text output
            for forbidden in ("\\begin{", "\\textbf", "\\\\", "\\hline"):
                self.assertNotIn(forbidden, out)

            self.assertTrue(csv_out.is_file())
            with csv_out.open(newline="", encoding="utf-8") as fp:
                rows = list(csv.DictReader(fp))
            self.assertEqual(len(rows), 9)
            self.assertEqual(
                {r["variant"] for r in rows},
                {"as_implemented", "fq_mac_edabit", "gc_release_r4"},
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
