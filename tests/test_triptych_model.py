#!/usr/bin/env python3
"""Verification tests for the Triptych n = 2 communication cost model.

Checks the analytic recomputation against the values published in
"Triptych: Scalable Threshold ML-DSA with Low Online Communication"
(IACR ePrint 2026/3084, Appendix 8.1, Tables 2, 3, 5, 6) at s = 40,
and verifies scaling to s = 64, bucket-size derivation, optional edaBit
charging, and CLI JSON output.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = REPO_ROOT / "baselines" / "triptych"
MODEL_SCRIPT = MODEL_DIR / "cost_model.py"
sys.path.insert(0, str(MODEL_DIR))

import cost_model  # noqa: E402


class TestTriptychCostModel(unittest.TestCase):
    def test_circuit_gate_counts_match_paper_tables_2_and_5(self) -> None:
        expected_g1 = {44: 302_080, 65: 369_664, 87: 483_840}
        expected_g2 = {44: 18_431, 65: 28_159, 87: 34_559}
        for lv in (44, 65, 87):
            p = cost_model.LEVELS[lv]
            self.assertEqual(p.g1, expected_g1[lv], f"ML-DSA-{lv} G1 mismatch")
            self.assertEqual(p.g2, expected_g2[lv], f"ML-DSA-{lv} G2 mismatch")

    def test_bucket_size_rules(self) -> None:
        n20 = 1 << 20
        n22 = 1 << 22

        # s = 40, N = 2^20: both exact and simple yield B = 3 (74.8 bits/triple)
        b40_exact = cost_model.derive_bucket_size(40, n20, "exact")
        b40_simple = cost_model.derive_bucket_size(40, n20, "simple")
        self.assertEqual(b40_exact.bucket_size, 3)
        self.assertEqual(b40_simple.bucket_size, 3)
        self.assertLessEqual(b40_exact.log2_error, -40.0)
        u40, exp40, cots40 = cost_model.bits_per_triple(3, 0.2)
        self.assertEqual(exp40, 64)
        self.assertEqual(cots40, 54)
        self.assertAlmostEqual(u40, 74.8, places=9)

        # s = 64, N = 2^20: exact yields B = 4 (137.2 b/triple), simple yields B = 5
        b64_exact = cost_model.derive_bucket_size(64, n20, "exact")
        b64_simple = cost_model.derive_bucket_size(64, n20, "simple")
        self.assertEqual(b64_exact.bucket_size, 4)
        self.assertLessEqual(b64_exact.log2_error, -64.0)
        self.assertEqual(b64_simple.bucket_size, 5)
        u64, exp64, cots64 = cost_model.bits_per_triple(4, 0.2)
        self.assertEqual(exp64, 118)
        self.assertEqual(cots64, 96)
        self.assertAlmostEqual(u64, 137.2, places=9)

        # s = 64, N = 2^22: both exact and simple yield B = 4
        self.assertEqual(cost_model.derive_bucket_size(64, n22, "exact").bucket_size, 4)
        self.assertEqual(cost_model.derive_bucket_size(64, n22, "simple").bucket_size, 4)

    def test_s40_reproduces_paper_table6_offline_and_online(self) -> None:
        # Table 6 (ePrint 2026/3084) reported offline MB at n = 2, s = 40
        paper_offline_mb = {44: 5.93, 65: 8.15, 87: 10.3}
        # Appendix 8.1 exact larger-sender (P2 garbler) online bytes at s = 40, r = 1
        expected_p2_online = {44: 300_958, 65: 458_558, 87: 563_486}
        expected_p1_online = {44: 5_412, 65: 7_524, 87: 9_860}

        for lv in (44, 65, 87):
            res = cost_model.compute_cost(lv, s=40)
            self.assertEqual(res["bucketing"]["bucket_size"], 3)
            self.assertEqual(res["online"]["rounds"], 4)

            # Offline total within 1% of paper Table 6
            got_mb = res["offline"]["total_mb"]
            ref_mb = paper_offline_mb[lv]
            rel_err = abs(got_mb - ref_mb) / ref_mb
            self.assertLessEqual(
                rel_err,
                0.01,
                f"ML-DSA-{lv} s=40 offline {got_mb:.4f} MB differs from "
                f"{ref_mb} MB by {rel_err * 100:.2f}% (> 1%)",
            )

            # Online larger sender exact match (and trivially within 0.5%)
            self.assertEqual(
                res["online"]["p2_sent_bytes"],
                expected_p2_online[lv],
                f"ML-DSA-{lv} s=40 P2 online bytes mismatch",
            )
            self.assertEqual(
                res["online"]["larger_sender_bytes"],
                expected_p2_online[lv],
            )
            self.assertEqual(
                res["online"]["p1_sent_bytes"],
                expected_p1_online[lv],
            )
            self.assertEqual(
                res["online"]["total_bytes"],
                expected_p1_online[lv] + expected_p2_online[lv],
            )

            # Rejected attempt (r = 0) omits z in Round 4, sending only 16 B
            rej = cost_model.compute_cost(lv, s=40, accept=False)
            self.assertEqual(rej["online"]["per_round"][3]["p1_to_p2_bytes"], 16)
            self.assertEqual(rej["online"]["p2_sent_bytes"], expected_p2_online[lv])

    def test_s64_reported_scope_matches_reference_within_2_percent(self) -> None:
        # Reference s = 64 offline totals in paper's Table 6 scope (edaBits excluded, B = 4)
        ref_s64_mb = {44: 8.4, 65: 11.2, 87: 14.3}

        for lv in (44, 65, 87):
            res = cost_model.compute_cost(lv, s=64)
            self.assertEqual(res["bucketing"]["bucket_size"], 4)
            self.assertEqual(res["inputs"]["dmac_bits"], 128)
            self.assertEqual(res["offline"]["edabits_bytes"], 0.0)

            got_mb = res["offline"]["total_mb"]
            ref_mb = ref_s64_mb[lv]
            rel_err = abs(got_mb - ref_mb) / ref_mb
            self.assertLessEqual(
                rel_err,
                0.02,
                f"ML-DSA-{lv} s=64 offline {got_mb:.4f} MB differs from "
                f"{ref_mb} MB by {rel_err * 100:.2f}% (> 2%)",
            )

    def test_edabit_counts_and_optional_charging(self) -> None:
        # Verify expected edaBit counts from Figure 7 and Table 4 (ePrint 2026/3084)
        expected_counts = {
            44: 1024 + 1024 * 8 / 5 + 1024 + 2048,  # 5734.4 (Table 3: 5,734)
            65: 1280 + 1536 * 16 / 9 + 1536 + 2816,  # 8362.667
            87: 1792 + 2048 * 8 / 5 + 2048 + 3840,  # 10956.8
        }
        for lv, exp_cnt in expected_counts.items():
            base = cost_model.compute_cost(lv, s=64, charge_edabits=False)
            self.assertAlmostEqual(base["offline"]["edabit_count"], exp_cnt, places=6)
            self.assertEqual(base["offline"]["edabits_bytes"], 0.0)
            self.assertEqual(
                base["offline"]["total_bytes"],
                base["offline"]["core_total_bytes"],
            )

            per_edabit = 1234.5
            charged = cost_model.compute_cost(
                lv, s=64, charge_edabits=True, edabit_bytes=per_edabit
            )
            self.assertAlmostEqual(
                charged["offline"]["edabits_bytes"], exp_cnt * per_edabit, places=6
            )
            self.assertAlmostEqual(
                charged["offline"]["total_bytes"],
                base["offline"]["core_total_bytes"] + exp_cnt * per_edabit,
                places=6,
            )
            # Online traffic is unaffected by edaBit charging
            self.assertEqual(charged["online"], base["online"])

        # Table 3 reports 5,734 edaBits with average length 11.0 bits at level 44
        eb44 = cost_model.LEVELS[44].edabit_counts()
        self.assertEqual(round(eb44["total"]), 5734)
        self.assertAlmostEqual(eb44["avg_width_bits"], 11.0, places=1)

    def test_derived_edabit_bytes_scaling_and_break_even(self) -> None:
        # Reference point (44, 64, 4, 0.2) matches 1160 B/edaBit to within rounding
        eb_ref = cost_model.edabit_bytes(44, 64, 4, 0.2)
        self.assertEqual(round(eb_ref), 1160)
        self.assertLess(abs(eb_ref - 1160.0), 0.5)

        # ML-DSA-44 s=64 all-in offline MB at 0.2 b/COT matches 15.06 MB
        r44_s64 = cost_model.compute_cost(44, s=64, cot_bits=0.2, charge_edabits=True)
        self.assertEqual(r44_s64["inputs"]["edabit_pricing"], "derived")
        self.assertEqual(f"{r44_s64['offline']['total_mb']:.2f}", "15.06")

        # Monotonic scaling in s/B and cot_bits across all levels
        for lv in (44, 65, 87):
            eb_s40 = cost_model.edabit_bytes(lv, 40, 3, 0.2)
            eb_s64 = cost_model.edabit_bytes(lv, 64, 4, 0.2)
            eb_b5 = cost_model.edabit_bytes(lv, 64, 5, 0.2)
            eb_hi_cot = cost_model.edabit_bytes(lv, 64, 4, 0.4)
            self.assertGreater(eb_s40, 0.0)
            self.assertLess(eb_s40, eb_s64)
            self.assertLess(eb_s64, eb_b5)
            self.assertLess(eb_s64, eb_hi_cot)

            # Break-even edaBit price reproduces the target offline MB exactly
            target_mb = 12.0 if lv == 44 else (16.0 if lv == 65 else 19.0)
            be = cost_model.break_even_edabit_bytes(lv, 64, target_mb, cot_bits=0.2)
            self.assertGreater(be, 0.0)
            check = cost_model.compute_cost(
                lv, s=64, cot_bits=0.2, charge_edabits=True, edabit_bytes=be
            )
            self.assertAlmostEqual(check["offline"]["total_mb"], target_mb, places=9)

    def test_cli_json_and_table_modes(self) -> None:
        proc_help = subprocess.run(
            [sys.executable, str(MODEL_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("--edabit-bytes", proc_help.stdout)
        self.assertIn("--our-offline-mb", proc_help.stdout)

        proc_json = subprocess.run(
            [sys.executable, str(MODEL_SCRIPT), "-s", "40", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc_json.stdout)
        self.assertIn("results", data)
        self.assertEqual([r["inputs"]["level"] for r in data["results"]], [44, 65, 87])
        self.assertEqual(data["results"][0]["online"]["p2_sent_bytes"], 300_958)

        proc_single = subprocess.run(
            [
                sys.executable,
                str(MODEL_SCRIPT),
                "--level",
                "65",
                "-s",
                "64",
                "--charge-edabits",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        single = json.loads(proc_single.stdout)
        self.assertEqual(single["inputs"]["level"], 65)
        self.assertEqual(single["inputs"]["edabit_pricing"], "derived")
        self.assertGreater(single["offline"]["edabits_bytes"], 0.0)

        proc_override = subprocess.run(
            [
                sys.executable,
                str(MODEL_SCRIPT),
                "--level",
                "44",
                "-s",
                "40",
                "--charge-edabits",
                "--edabit-bytes",
                "1160",
                "--our-offline-mb",
                "7.17",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        ov = json.loads(proc_override.stdout)
        self.assertEqual(ov["inputs"]["edabit_pricing"], "override")
        self.assertAlmostEqual(ov["inputs"]["edabit_bytes"], 1160.0, places=6)
        self.assertAlmostEqual(ov["offline"]["our_offline_mb"], 7.17, places=6)
        self.assertGreater(ov["offline"]["break_even_edabit_bytes"], 0.0)

        proc_be_table = subprocess.run(
            [
                sys.executable,
                str(MODEL_SCRIPT),
                "-s",
                "64",
                "--charge-edabits",
                "--our-offline-mb",
                "44=11.07,65=16.01,87=18.59",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Break-even edaBit price", proc_be_table.stdout)
        self.assertIn("B/edaBit", proc_be_table.stdout)

        proc_table = subprocess.run(
            [sys.executable, str(MODEL_SCRIPT), "-s", "64"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Bucket rule (exact):", proc_table.stdout)
        self.assertIn("Offline communication per attempt", proc_table.stdout)
        self.assertIn("Online communication per attempt", proc_table.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
