#!/usr/bin/env python3
"""Unit tests for the certified lifetime reject-rate monitor bounds.

Verifies:
  - Outward-rounded integer log2 and negative power-of-2 primitives.
  - Exact agreement (within certified error) between the SWAR packed-integer
    DP and an independent exact-Fraction DP over [256, 460] for all three
    ML-DSA parameter sets.
  - Interval-checking helper in both mpmath.iv and pure-Fraction fallback
    modes.
  - Full infinite-horizon lifetime false-alarm enclosures for ML-DSA-44/65/87
    are strictly below 2^-128 (i.e. -log2 lower bound > 128.0) at both
    p_cert = exact_rate + 2^-14 and the measured 99.99% upper rate, with
    width below 1e-5 bits.
"""

from __future__ import annotations

import importlib.util
import math
import sys
import unittest
from fractions import Fraction
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
BOUNDS_SCRIPT = REPO_ROOT / "tools" / "bounds" / "interval_bounds.py"


def _load_bounds_module():
    name = "tpc_interval_bounds"
    spec = importlib.util.spec_from_file_location(name, str(BOUNDS_SCRIPT))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ib = _load_bounds_module()


def _exact_fraction_dp(
    thresholds: list[int],
    p_honest: Fraction,
    n_min: int,
    n_max: int,
) -> Fraction:
    """Reference exact-rational dynamic program over [n_min, n_max]."""
    q_honest = 1 - p_honest
    dp = [
        Fraction(math.comb(n_min, r)) * (p_honest**r) * (q_honest ** (n_min - r))
        for r in range(n_min + 1)
    ]
    t0 = thresholds[n_min]
    hit = sum(dp[t0:], Fraction(0))
    dp = dp[:t0]
    for n in range(n_min + 1, n_max + 1):
        tn = thresholds[n]
        ndp = [Fraction(0)] * (len(dp) + 1)
        for r, prob in enumerate(dp):
            if prob:
                ndp[r] += prob * q_honest
                ndp[r + 1] += prob * p_honest
        if tn < len(ndp):
            hit += sum(ndp[tn:], Fraction(0))
            ndp = ndp[:tn]
        dp = ndp
    return hit


class TestRejectMonitorBounds(unittest.TestCase):
    def test_log2_and_pow2_primitives(self) -> None:
        scale = ib._MON_SCALE
        samples = [
            (1, 1),
            (3, 2),
            (2, 3),
            (482, 625),
            (8073, 10000),
            (373, 500),
            (1, 1 << 40),
            ((1 << 40) + 12345, 777),
        ]
        for num, den in samples:
            lo_i, hi_i = ib._int_log2_enclosure(num, den)
            ref_lo, ref_hi = ib._frac_log2_enclosure(Fraction(num, den), terms=30)
            self.assertLessEqual(Fraction(lo_i, 1 << scale), ref_hi)
            self.assertGreaterEqual(Fraction(hi_i, 1 << scale), ref_lo)
            self.assertLess(Fraction(hi_i - lo_i, 1 << scale), Fraction(1, 10**11))

        # Verify _pow2_neg_upper strictly upper-bounds 2^(-x)
        for x_num, x_den in [(0, 1), (1, 2), (1, 3), (39, 1), (131, 1), (401, 10)]:
            x_scaled = (x_num << scale) // x_den
            ub = ib._pow2_neg_upper(x_scaled)
            x_real = x_scaled / (1 << scale)
            exact_f = 2.0 ** (-x_real)
            self.assertGreaterEqual(float(ub), exact_f * (1.0 - 1e-15))
            self.assertLessEqual(float(ub), exact_f * (1.0 + 1e-12))

    def test_swar_dp_matches_exact_fraction_dp(self) -> None:
        n_min, n_max = 256, 460
        for lv, par in ib.LEVELS.items():
            with self.subTest(level=lv):
                thr = ib.certify_reject_thresholds(par["q_rej"], n_min, n_max)
                n_first = par["N_first"]
                self.assertEqual(thr[n_first], n_first)
                self.assertEqual(thr[n_first - 1], n_first)
                exact = _exact_fraction_dp(thr, par["p_rej_ci"], n_min, n_max)
                self.assertGreater(exact, 0)
                lo, hi = ib.reject_rate_dp_finite(thr, par["p_rej_ci"], n_min, n_max)
                self.assertLessEqual(lo, exact)
                self.assertGreaterEqual(hi, exact)
                self.assertLess(hi - lo, Fraction(1, 10**45))

                # Also verify outward dyadic enclosure on exact theoretical p_cert
                p_cert = ib.exact_honest_reject_rate(par) + ib._MON_CERT_DELTA
                lo_c, hi_c = ib.reject_rate_dp_finite(thr, p_cert, n_min, n_max)
                self.assertGreater(lo_c, 0)
                self.assertLessEqual(lo_c, hi_c)
                self.assertLess(hi_c - lo_c, Fraction(1, 10**45))

    def test_check_fraction_interval_both_backends(self) -> None:
        f_lo = Fraction(1, 1 << 40)
        f_hi = Fraction(1, 1 << 40) + Fraction(1, 1 << 60)
        orig = ib.HAS_MPMATH
        try:
            for flag in ([True, False] if orig else [False]):
                ib.HAS_MPMATH = flag
                ok_chk = ib._check_fraction_interval("pass-case", f_lo, f_hi, 39.0)
                self.assertTrue(ok_chk.ok)
                self.assertGreater(ok_chk.lo, 39.99)
                self.assertLessEqual(ok_chk.lo, ok_chk.hi)
                self.assertLess(ok_chk.hi - ok_chk.lo, 1e-5)

                fail_chk = ib._check_fraction_interval("fail-case", f_lo, f_hi, 40.0)
                self.assertFalse(fail_chk.ok)
        finally:
            ib.HAS_MPMATH = orig

    def test_lifetime_false_alarm_below_2_neg128(self) -> None:
        results = ib.run_all_bounds(include_fourier=False)
        by_name = {r.name: r for r in results}
        for lv, par in ib.LEVELS.items():
            for suffix in ("", " (p_ci)"):
                name = f"{par['name']} reject-rate lifetime{suffix}"
                with self.subTest(level=lv, variant=suffix or "p_cert"):
                    self.assertIn(name, by_name)
                    r = by_name[name]
                    self.assertTrue(r.ok, f"{name} failed: [{r.lo}, {r.hi}]")
                    # -log2(P) >= r.lo > 128.0 <=> log2(P) <= -r.lo < -128.0
                    self.assertGreater(r.lo, 128.0)
                    self.assertLessEqual(r.lo, r.hi)
                    self.assertLess(r.hi - r.lo, 1e-5)


if __name__ == "__main__":
    unittest.main()
