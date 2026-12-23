#!/usr/bin/env python3
"""Exactness tests for the integer-only C reject-rate monitor.

Compares the compiled C implementation (via reject_monitor_cli ->
tpc_test_reject_rate_exceeded) against:
  - Exact Python big-integer exponentiation on small/medium N and near-boundary
    points.
  - Certified thresholds R_thr(N) from tools/bounds/interval_bounds.py for all
    N in [256, 20000] across ML-DSA-44/65/87 and R in [R_thr-2, R_thr+2].
  - An independent adaptive-precision exact-Fraction log2 oracle on 1,000
    random large N per level up to 2^32, plus extreme uint64_t N up to 2^64-1
    (exercising multi-precision escalation).
  - The legacy double-precision libm rule away from the boundary.
"""

from __future__ import annotations

import importlib.util
import math
import os
import random
import subprocess
import sys
import unittest
from fractions import Fraction
from pathlib import Path
from typing import List, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
BOUNDS_SCRIPT = REPO_ROOT / "tools" / "bounds" / "interval_bounds.py"

KL_TARGET = 131

LEVEL_Q = {
    44: Fraction(482, 625),
    65: Fraction(8073, 10000),
    87: Fraction(373, 500),
}

LEVEL_N_FIRST = {
    44: 350,
    65: 425,
    87: 310,
}


def _load_bounds_module():
    name = "tpc_interval_bounds_mon"
    spec = importlib.util.spec_from_file_location(name, str(BOUNDS_SCRIPT))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ib = _load_bounds_module()


def _find_cli_binary() -> Path:
    env_val = os.environ.get("TPC_REJECT_MONITOR_BIN")
    if env_val and Path(env_val).is_file():
        return Path(env_val)
    for cand in (
        REPO_ROOT / "build" / "reject_monitor_cli",
        Path.cwd() / "reject_monitor_cli",
        Path.cwd() / "build" / "reject_monitor_cli",
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "cannot locate reject_monitor_cli; build it or set TPC_REJECT_MONITOR_BIN"
    )


def _exact_bigint_exceeded(q: Fraction, n: int, r: int) -> int:
    """Exact big-integer decision via (r/(Nq))^r ((N-r)/(N(1-q)))^(N-r) > 2^131."""
    if n < 256:
        return 0
    qn, qd = q.numerator, q.denominator
    if r * qd <= n * qn:
        return 0
    if r >= n:
        return 1 if pow(qd, n) > (1 << KL_TARGET) * pow(qn, n) else 0
    lhs = pow(r, r) * pow(n - r, n - r) * pow(qd, n)
    rhs = (1 << KL_TARGET) * pow(n, n) * pow(qn, r) * pow(qd - qn, n - r)
    return 1 if lhs > rhs else 0


def _int_ln_unit_prec(m_lo: int, m_hi: int, scale_bits: int) -> Tuple[int, int]:
    """Certified [lo, hi] of ln(m) * 2^scale_bits for 1 <= m_lo/2^S <= m <= m_hi/2^S <= 2."""
    one = 1 << scale_bits
    one_m1 = one - 1
    k_terms = scale_bits // 3 + 4

    def ln_lo_of(v: int) -> int:
        if v == one:
            return 0
        y = ((v - one) << scale_bits) // (v + one)
        y2 = (y * y) >> scale_bits
        s = y
        ypow = y
        for k in range(1, k_terms):
            ypow = (ypow * y2) >> scale_bits
            if ypow == 0:
                break
            s += ypow // (2 * k + 1)
        return s << 1

    def ln_hi_of(v: int) -> int:
        if v == one:
            return 0
        num = (v - one) << scale_bits
        den = v + one
        y = (num + den - 1) // den
        y2 = (y * y + one_m1) >> scale_bits
        s = y
        ypow = y
        for k in range(1, k_terms):
            ypow = (ypow * y2 + one_m1) >> scale_bits
            s += (ypow + 2 * k) // (2 * k + 1)
        ypow = (ypow * y2 + one_m1) >> scale_bits
        denom = (2 * k_terms + 1) * (one - y2)
        rem = ((ypow << scale_bits) + denom - 1) // denom
        return (s + rem) << 1

    return ln_lo_of(m_lo), ln_hi_of(m_hi)


_LN2_CACHE: dict[int, Tuple[int, int]] = {}


def _int_log2_enclosure_prec(num: int, den: int, scale_bits: int) -> Tuple[int, int]:
    """Independent certified [lo, hi] of log2(num / den) * 2^scale_bits."""
    if num <= 0 or den <= 0:
        raise ValueError("log2 domain error")
    e = num.bit_length() - den.bit_length()
    if e >= 0:
        n = num
        d = den << e
    else:
        n = num << (-e)
        d = den
    while n >= (d << 1):
        d <<= 1
        e += 1
    while n < d:
        n <<= 1
        e -= 1
    q_fl, rem = divmod(n << scale_bits, d)
    m_lo = q_fl
    m_hi = q_fl + (1 if rem else 0)
    ln_lo, ln_hi = _int_ln_unit_prec(m_lo, m_hi, scale_bits)
    if scale_bits not in _LN2_CACHE:
        one = 1 << scale_bits
        _LN2_CACHE[scale_bits] = _int_ln_unit_prec(2 * one, 2 * one, scale_bits)
    ln2_lo, ln2_hi = _LN2_CACHE[scale_bits]
    frac_lo = (ln_lo << scale_bits) // ln2_hi
    frac_hi = ((ln_hi << scale_bits) + ln2_lo - 1) // ln2_lo
    return (e << scale_bits) + frac_lo, (e << scale_bits) + frac_hi


def _exact_adaptive_exceeded(q: Fraction, n: int, r: int) -> Tuple[int, float]:
    """Independent textbook log2 oracle for N * D_KL(R/N || q) > 131 ln 2.

    Directly encloses R * log2((R/N) / q) + (N - R) * log2(((N-R)/N) / (1 - q))
    against 131 using adaptive-precision outward-rounded integer log2 enclosures,
    independent of the C sign-separated ln reformulation.
    """
    if n < 256:
        return 0, 0.0
    qn, qd = q.numerator, q.denominator
    if r * qd <= n * qn:
        return 0, 0.0

    scale_bits = max(96, n.bit_length() + 48)
    if r >= n:
        while True:
            target = KL_TARGET << scale_bits
            l_lo, l_hi = _int_log2_enclosure_prec(qd, qn, scale_bits)
            kl_lo = n * l_lo
            kl_hi = n * l_hi
            if kl_lo > target:
                return 1, kl_lo / (1 << scale_bits)
            if kl_hi <= target:
                return 0, kl_hi / (1 << scale_bits)
            scale_bits *= 2

    n_minus_r = n - r
    while True:
        target = KL_TARGET << scale_bits
        l1_lo, l1_hi = _int_log2_enclosure_prec(r * qd, n * qn, scale_bits)
        l2_lo, l2_hi = _int_log2_enclosure_prec(n_minus_r * qd, n * (qd - qn), scale_bits)
        kl_lo = r * l1_lo + n_minus_r * l2_lo
        kl_hi = r * l1_hi + n_minus_r * l2_hi
        if kl_lo > target:
            return 1, kl_lo / (1 << scale_bits)
        if kl_hi <= target:
            return 0, kl_hi / (1 << scale_bits)
        scale_bits *= 2


def _exact_threshold_binary_search(q: Fraction, n: int) -> int:
    """Find exact R_thr(N) for any N >= 256 (returns N + 1 if N < N_first)."""
    if not _exact_adaptive_exceeded(q, n, n)[0]:
        return n + 1
    qn, qd = q.numerator, q.denominator
    lo_min = (n * qn) // qd + 1
    # Fast untrusted binary search in float to locate the neighbourhood of R_thr(N)
    lo_f, hi_f = lo_min, n
    qf = float(q)
    c_f = float(KL_TARGET) * math.log(2.0)
    while lo_f < hi_f:
        mid = (lo_f + hi_f) // 2
        if mid >= n:
            val = -n * math.log(qf)
        else:
            a = mid / n
            val = n * (a * math.log(a / qf) + (1.0 - a) * math.log((1.0 - a) / (1.0 - qf)))
        if val > c_f:
            hi_f = mid
        else:
            lo_f = mid + 1

    # Certify and adjust with the exact independent oracle (handles any float drift)
    if n <= (1 << 40):
        r = lo_f
        if _exact_adaptive_exceeded(q, n, r)[0]:
            while r > lo_min and _exact_adaptive_exceeded(q, n, r - 1)[0]:
                r -= 1
        else:
            while r < n and not _exact_adaptive_exceeded(q, n, r)[0]:
                r += 1
    else:
        # Bracket around float estimate with exponentially expanding step, then bisect
        lo_b = lo_f
        hi_b = lo_f
        step = 1
        if _exact_adaptive_exceeded(q, n, lo_f)[0]:
            while lo_b > lo_min and _exact_adaptive_exceeded(q, n, lo_b)[0]:
                hi_b = lo_b
                lo_b = max(lo_min, lo_b - step)
                step <<= 1
        else:
            while hi_b < n and not _exact_adaptive_exceeded(q, n, hi_b)[0]:
                lo_b = hi_b
                hi_b = min(n, hi_b + step)
                step <<= 1
        while lo_b < hi_b:
            mid = (lo_b + hi_b) // 2
            if _exact_adaptive_exceeded(q, n, mid)[0]:
                hi_b = mid
            else:
                lo_b = mid + 1
        r = lo_b
    assert _exact_adaptive_exceeded(q, n, r)[0] == 1
    if r > lo_min:
        assert _exact_adaptive_exceeded(q, n, r - 1)[0] == 0
    return r


def _old_double_rule(q: Fraction, n: int, r: int) -> Tuple[int, float]:
    """Legacy IEEE-754 double-precision libm rule and its KL value in bits."""
    if n < 256:
        return 0, 0.0
    qf = float(q)
    if float(r) <= float(n) * qf:
        return 0, 0.0
    ln2 = 0.693147180559945309417232121458
    if r >= n:
        dkl = -math.log(qf)
    else:
        a = float(r) / float(n)
        dkl = a * math.log(a / qf) + (1.0 - a) * math.log((1.0 - a) / (1.0 - qf))
    val = float(n) * dkl
    return (1 if val > float(KL_TARGET) * ln2 else 0), val / ln2


class TestRejectMonitorExact(unittest.TestCase):
    cli_bin: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.cli_bin = _find_cli_binary()

    def _eval_c_batch(self, queries: List[Tuple[int, int, int]]) -> List[int]:
        payload = "".join(f"{lv} {n} {r}\n" for lv, n, r in queries)
        proc = subprocess.run(
            [str(self.cli_bin)],
            input=payload,
            capture_output=True,
            text=True,
            check=True,
        )
        out = [int(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(out), len(queries))
        return out

    def test_all_n_256_to_20000_exact_and_double(self) -> None:
        n_min, n_max = 256, 20000
        rng = random.Random(20260409)
        tight_cases = {
            44: [6752],
            65: [7633],
            87: [11768],
        }

        for lv, q in LEVEL_Q.items():
            with self.subTest(level=lv):
                qn, qd = q.numerator, q.denominator
                n_first = LEVEL_N_FIRST[lv]
                thr = ib.certify_reject_thresholds(q, n_min, n_max)
                self.assertEqual(thr[n_first], n_first)
                self.assertEqual(thr[n_first - 1], n_first)

                # Direct exact big-integer cross-check on [256, 512] (covering
                # N_first and surrounding points), tight points, and 50 random N.
                bigint_ns = list(range(256, 513)) + tight_cases[lv] + [
                    rng.randint(513, n_max) for _ in range(50)
                ]
                for n in bigint_ns:
                    t_n = thr[n]
                    if t_n <= n:
                        self.assertEqual(_exact_bigint_exceeded(q, n, t_n - 1), 0)
                        self.assertEqual(_exact_bigint_exceeded(q, n, t_n), 1)
                    else:
                        self.assertEqual(_exact_bigint_exceeded(q, n, n), 0)
                    self.assertEqual(_exact_bigint_exceeded(q, n, (n * qn) // qd), 0)
                    self.assertEqual(
                        _exact_bigint_exceeded(q, n, (n * qn) // qd + 1),
                        1 if (n * qn) // qd + 1 >= t_n else 0,
                    )

                # Exhaustive C verification over N in [256, 20000] including
                # R = floor(Nq), floor(Nq)+1, R = N, and [R_thr-2, R_thr+2]
                queries: List[Tuple[int, int, int]] = []
                expected: List[int] = []
                for n in range(n_min, n_max + 1):
                    t_n = thr[n]
                    f_nq = (n * qn) // qd
                    if t_n <= n:
                        r_cands = {r for r in range(t_n - 2, min(n, t_n + 2) + 1) if r >= 0}
                    else:
                        r_cands = {n - 2, n - 1, n}
                    if n <= 1000:
                        r_cands.update((f_nq, f_nq + 1, n))
                    for r in sorted(r_cands):
                        queries.append((lv, n, r))
                        expected.append(1 if (t_n <= n and r >= t_n) else 0)

                got = self._eval_c_batch(queries)
                self.assertEqual(got, expected)

                # Verify agreement with legacy double rule away from boundary
                double_checked = 0
                for (q_lv, n, r), c_val in zip(queries, got):
                    self.assertEqual(q_lv, lv)
                    d_val, kl_bits = _old_double_rule(q, n, r)
                    if abs(kl_bits - float(KL_TARGET)) > 1e-6:
                        self.assertEqual(
                            c_val,
                            d_val,
                            f"ML-DSA-{lv} N={n} R={r}: C={c_val} != double={d_val} (kl={kl_bits})",
                        )
                        double_checked += 1
                self.assertGreater(double_checked, len(queries) - 10)

    def test_interval_bounds_crosscheck(self) -> None:
        counts = ib.verify_c_reject_thresholds(self.cli_bin, n_min=256, n_max=20000)
        for lv in LEVEL_Q:
            self.assertEqual(counts[lv], 2 * (20000 - 256 + 1))

    def test_random_large_n_up_to_2_32(self) -> None:
        rng = random.Random(20260410)
        fixed_ns = [
            20001,
            65536,
            100000,
            1 << 20,
            1 << 24,
            1 << 28,
            (1 << 31) - 1,
            1 << 31,
            (1 << 32) - 1,
            1 << 32,
        ]

        for lv, q in LEVEL_Q.items():
            with self.subTest(level=lv):
                # Mix log-uniform scales and uniform samples up to 2^32
                ns = list(fixed_ns)
                for _ in range(500):
                    bits = rng.randint(15, 32)
                    ns.append(rng.randint(max(20001, 1 << (bits - 1)), 1 << bits))
                for _ in range(500):
                    ns.append(rng.randint(20001, 1 << 32))

                queries: List[Tuple[int, int, int]] = []
                expected: List[int] = []
                approx_bits_list: List[float] = []
                qn, qd = q.numerator, q.denominator

                for n in ns:
                    t_n = _exact_threshold_binary_search(q, n)
                    r_vals = [
                        (n * qn) // qd,
                        (n * qn) // qd + 1,
                        t_n - 2,
                        t_n - 1,
                        t_n,
                        t_n + 1,
                        t_n + 2,
                        n - 1,
                        n,
                    ]
                    for r in r_vals:
                        if 0 <= r <= n:
                            ex_val, kl_b = _exact_adaptive_exceeded(q, n, r)
                            queries.append((lv, n, r))
                            expected.append(ex_val)
                            approx_bits_list.append(kl_b)

                got = self._eval_c_batch(queries)
                self.assertEqual(got, expected)

                # Confirm agreement with legacy double rule away from boundary
                double_checked = 0
                for (_, n, r), c_val, kl_b in zip(queries, got, approx_bits_list):
                    if abs(kl_b - float(KL_TARGET)) > 1e-4:
                        d_val, _ = _old_double_rule(q, n, r)
                        self.assertEqual(
                            c_val,
                            d_val,
                            f"ML-DSA-{lv} N={n} R={r}: C={c_val} != double={d_val} (kl={kl_b})",
                        )
                        double_checked += 1
                self.assertGreater(double_checked, len(queries) // 2)

    def test_edge_cases_and_u64_escalation(self) -> None:
        u64_max = (1 << 64) - 1
        queries: List[Tuple[int, int, int]] = []
        expected: List[int] = []

        for lv, q in LEVEL_Q.items():
            qn, qd = q.numerator, q.denominator
            n_first = LEVEL_N_FIRST[lv]
            # Below N_min = 256 must always return 0
            for n in (0, 1, 100, 255):
                for r in (0, n, n + 1, u64_max):
                    queries.append((lv, n, r))
                    expected.append(0)

            # At N = 256 and N = N_first - 1: even R >= N must return 0
            for n in (256, n_first - 1):
                for r in (0, 1, (n * qn) // qd, (n * qn) // qd + 1, n - 1, n, n + 1, u64_max):
                    queries.append((lv, n, r))
                    expected.append(0)

            # At N = N_first: R < N -> 0, R >= N -> 1 (including R > N)
            for r in (0, 1, (n_first * qn) // qd, (n_first * qn) // qd + 1, n_first - 1, n_first, n_first + 1, u64_max):
                queries.append((lv, n_first, r))
                expected.append(1 if r >= n_first else 0)

            # Exact power-of-2 ratio a2/b2 = 2^e (m2 == 1, u == v branch in ln)
            # For N = 1024 * qd and (N - R) = (qd - qn) * 2^k, a2/b2 = 1024 / 2^k.
            n_pow = 1024 * qd
            for k in (1, 4, 8, 9):
                n_minus_r = (qd - qn) * (1 << k)
                r_pow = n_pow - n_minus_r
                ex_val, _ = _exact_adaptive_exceeded(q, n_pow, r_pow)
                queries.append((lv, n_pow, r_pow))
                expected.append(ex_val)

            # Extreme uint64_t N up to 2^64 - 1 (forces precision escalation beyond 64 bits)
            huge_ns = [
                1 << 40,
                1 << 50,
                1 << 58,
                1 << 60,
                1 << 62,
                1 << 63,
                u64_max - 1,
                u64_max,
            ]
            for n in huge_ns:
                t_n = _exact_threshold_binary_search(q, n)
                for r in (
                    (n * qn) // qd,
                    (n * qn) // qd + 1,
                    t_n - 2,
                    t_n - 1,
                    t_n,
                    t_n + 1,
                    t_n + 2,
                    n - 1,
                    n,
                ):
                    ex_val, _ = _exact_adaptive_exceeded(q, n, r)
                    queries.append((lv, n, r))
                    expected.append(ex_val)

        got = self._eval_c_batch(queries)
        self.assertEqual(got, expected)


if __name__ == "__main__":
    unittest.main()
