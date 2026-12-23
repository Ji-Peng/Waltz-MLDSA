#!/usr/bin/env python3
"""Rigorous interval-arithmetic verification of all protocol statistical bounds.

Uses mpmath.iv (arbitrary-precision interval arithmetic) when available, with a
self-contained fallback built on Python's exact fractions.Fraction and
certified outward-rounded log2/sin/pow bounds.

Convention:
  Every upper bound E > 0 on a probability or statistical distance is enclosed
  as E in [E_lo, E_hi], yielding security bits x = -log2(E) in [x_lo, x_hi]
  with E <= 2^(-x_lo). A reported figure 2^(-x_rep) is certified safe if and
  only if x_rep <= x_lo (equivalently E_hi <= 2^(-x_rep)).
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
import time
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    import mpmath
    from mpmath import iv as _mp_iv

    HAS_MPMATH = True
except ImportError:
    HAS_MPMATH = False


# ---------------------------------------------------------------------------
# Certified interval arithmetic primitives (mpmath.iv or exact Fraction)
# ---------------------------------------------------------------------------

def _frac_log2_enclosure(f: Fraction, terms: int = 40) -> Tuple[Fraction, Fraction]:
    """Certified [lo, hi] enclosure of log2(f) for positive Fraction f.

    Reduces f = 2^e * m with m in [1, 2), then computes ln(m) via
    ln(m) = 2 * sum_{k>=0} y^(2k+1)/(2k+1) where y = (m-1)/(m+1) in [0, 1/3),
    with geometric remainder bound 0 <= R_K <= 2 * y^(2K+1) / ((2K+1)*(1 - y^2)).
    Similarly encloses ln(2) with y_2 = 1/3.
    """
    if f <= 0:
        raise ValueError("log2 domain error")
    num, den = f.numerator, f.denominator
    e = num.bit_length() - den.bit_length()
    # Adjust so m = f * 2^(-e) lies in [1, 2)
    if e >= 0:
        m = Fraction(num, den << e)
    else:
        m = Fraction(num << (-e), den)
    while m >= 2:
        m /= 2
        e += 1
    while m < 1:
        m *= 2
        e -= 1

    # Bracket m in [m_lo, m_hi] with 96-bit dyadic rationals so huge exact
    # Fractions stay fast while remaining strictly outward-rounded.
    scale_bits = 96
    m_scaled_num = m.numerator << scale_bits
    q_floor, rem = divmod(m_scaled_num, m.denominator)
    m_lo = Fraction(q_floor, 1 << scale_bits)
    m_hi = Fraction(q_floor + (1 if rem else 0), 1 << scale_bits)

    def ln_enclosure(val: Fraction, k_terms: int) -> Tuple[Fraction, Fraction]:
        if val == 1:
            return Fraction(0), Fraction(0)
        y = (val - 1) / (val + 1)
        y2 = y * y
        s = Fraction(0)
        ypow = y
        for k in range(k_terms):
            s += ypow / (2 * k + 1)
            ypow *= y2
        lo = 2 * s
        rem_b = 2 * ypow / ((2 * k_terms + 1) * (1 - y2))
        return lo, lo + rem_b

    ln_m_lo, _ = ln_enclosure(m_lo, terms)
    _, ln_m_hi = ln_enclosure(m_hi, terms)
    ln_2_lo, ln_2_hi = ln_enclosure(Fraction(2), terms)
    frac_lo = ln_m_lo / ln_2_hi
    frac_hi = ln_m_hi / ln_2_lo
    return Fraction(e) + frac_lo, Fraction(e) + frac_hi


def _frac_to_iv(f: Fraction):
    return _mp_iv.mpf(f.numerator) / _mp_iv.mpf(f.denominator)


@dataclass
class BoundCheck:
    name: str
    reported_x: float
    lo: float
    hi: float
    ok: bool
    note: str = ""


def _iv_neg_log2_from_mpiv(val) -> Tuple[float, float, object]:
    """Return outward-rounded float enclosure (x_lo, x_hi) and mpiv of -log2(val)."""
    lg = _mp_iv.log(val) / _mp_iv.log(2)
    neg_lg = -lg  # -log2(val) in [neg_lg.a, neg_lg.b]
    mpmath.mp.dps = max(mpmath.mp.dps, _mp_iv.dps + 5)
    lo_mp = mpmath.mp.mpf(neg_lg._mpi_[0])
    hi_mp = mpmath.mp.mpf(neg_lg._mpi_[1])
    lo_f = float(lo_mp)
    if mpmath.mp.mpf(lo_f) > lo_mp:
        lo_f = math.nextafter(lo_f, -math.inf)
    hi_f = float(hi_mp)
    if mpmath.mp.mpf(hi_f) < hi_mp:
        hi_f = math.nextafter(hi_f, math.inf)
    return lo_f, hi_f, neg_lg


def _check_fraction(name: str, frac: Fraction, reported_x: float, note: str = "") -> BoundCheck:
    if HAS_MPMATH:
        _mp_iv.dps = 40
        lo, hi, neg_lg = _iv_neg_log2_from_mpiv(_frac_to_iv(frac))
        rep_iv = _mp_iv.mpf(str(reported_x))
        ok = bool(rep_iv.b <= neg_lg.a)
        return BoundCheck(name=name, reported_x=reported_x, lo=lo, hi=hi, ok=ok, note=note)
    l_lo, l_hi = _frac_log2_enclosure(frac)
    x_lo_ex, x_hi_ex = -l_hi, -l_lo
    lo_f = float(x_lo_ex)
    if Fraction(lo_f) > x_lo_ex:
        lo_f = math.nextafter(lo_f, -math.inf)
    hi_f = float(x_hi_ex)
    if Fraction(hi_f) < x_hi_ex:
        hi_f = math.nextafter(hi_f, math.inf)
    ok = Fraction(str(reported_x)) <= x_lo_ex
    return BoundCheck(name=name, reported_x=reported_x, lo=lo_f, hi=hi_f, ok=ok, note=note)


def _check_fraction_interval(
    name: str,
    frac_lo: Fraction,
    frac_hi: Fraction,
    reported_x: float,
    note: str = "",
) -> BoundCheck:
    """Verify an interval probability enclosure [frac_lo, frac_hi] against 2^-reported_x."""
    if not (0 < frac_lo <= frac_hi):
        raise ValueError(f"invalid probability interval [{frac_lo}, {frac_hi}]")
    if HAS_MPMATH:
        _mp_iv.dps = 40
        iv_lo = _frac_to_iv(frac_lo)
        iv_hi = _frac_to_iv(frac_hi)
        p_iv = _mp_iv.mpf([iv_lo.a, iv_hi.b])
        return _check_mpiv(name, p_iv, reported_x, note=note)
    l_lo_of_lo, _ = _frac_log2_enclosure(frac_lo)
    _, l_hi_of_hi = _frac_log2_enclosure(frac_hi)
    x_lo_ex, x_hi_ex = -l_hi_of_hi, -l_lo_of_lo
    lo_f = float(x_lo_ex)
    if Fraction(lo_f) > x_lo_ex:
        lo_f = math.nextafter(lo_f, -math.inf)
    hi_f = float(x_hi_ex)
    if Fraction(hi_f) < x_hi_ex:
        hi_f = math.nextafter(hi_f, math.inf)
    ok = Fraction(str(reported_x)) <= x_lo_ex
    return BoundCheck(name=name, reported_x=reported_x, lo=lo_f, hi=hi_f, ok=ok, note=note)


def _check_mpiv(name: str, val, reported_x: float, note: str = "") -> BoundCheck:
    lo, hi, neg_lg = _iv_neg_log2_from_mpiv(val)
    rep_iv = _mp_iv.mpf(str(reported_x))
    ok = bool(rep_iv.b <= neg_lg.a)
    return BoundCheck(name=name, reported_x=reported_x, lo=lo, hi=hi, ok=ok, note=note)


# ---------------------------------------------------------------------------
# ML-DSA and protocol parameters
# ---------------------------------------------------------------------------

Q = 8380417  # 2^23 - 2^13 + 1
N_POLY = 256
HALF_Q = (Q - 1) // 2

LEVELS = {
    44: dict(
        name="ML-DSA-44",
        k=4,
        l=4,
        eta=2,
        tau=39,
        gamma1=1 << 17,
        gamma2=(Q - 1) // 88,
        A_grp=3,
        G=2048,
        M_grp=1130751,
        M_1=377087,
        D_max=7,
        q_rej=Fraction(482, 625),
        p_rej_ci=Fraction(7678, 10000),
        N_first=350,
        mon_n0=40000,
        mon_n1=200000,
        mon_block=2000,
    ),
    65: dict(
        name="ML-DSA-65",
        k=6,
        l=5,
        eta=4,
        tau=49,
        gamma1=1 << 19,
        gamma2=(Q - 1) // 32,
        A_grp=2,
        G=2816,
        M_grp=1083135,
        M_1=541695,
        D_max=11,
        q_rej=Fraction(8073, 10000),
        p_rej_ci=Fraction(8052, 10000),
        N_first=425,
        mon_n0=60000,
        mon_n1=300000,
        mon_block=2000,
    ),
    87: dict(
        name="ML-DSA-87",
        k=8,
        l=7,
        eta=2,
        tau=60,
        gamma1=1 << 19,
        gamma2=(Q - 1) // 32,
        A_grp=2,
        G=3840,
        M_grp=1325311,
        M_1=662783,
        D_max=14,
        q_rej=Fraction(373, 500),
        p_rej_ci=Fraction(7426, 10000),
        N_first=310,
        mon_n0=35000,
        mon_n1=200000,
        mon_block=2000,
    ),
}


# ---------------------------------------------------------------------------
# Exact rational formulas: BCH [27, 16, 6], table gate, TinyOT, GR binding
# ---------------------------------------------------------------------------

def _gf2_polymul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    return r


def bch_27_16_weight_dist() -> Dict[int, int]:
    """Exact weight enumerator of the shortened extended BCH [27, 16, 6] code."""
    g = _gf2_polymul(0b100101, 0b111101)
    rows = []
    for i in range(21):
        w = g << i
        rows.append(w | ((w.bit_count() & 1) << 31))
    for pos in range(31, 26, -1):
        piv = next(i for i, r in enumerate(rows) if (r >> pos) & 1)
        p = rows.pop(piv)
        rows = [r ^ p if (r >> pos) & 1 else r for r in rows]
    dist: Dict[int, int] = {}
    cw = 0
    prev = 0
    for idx in range(1, 1 << len(rows)):
        gray = idx ^ (idx >> 1)
        diff = gray ^ prev
        prev = gray
        cw ^= rows[diff.bit_length() - 1]
        wt = cw.bit_count()
        dist[wt] = dist.get(wt, 0) + 1
    assert len(rows) == 16 and min(dist) == 6 and dist[6] == 324
    assert sum(dist.values()) == (1 << 16) - 1
    return dist


def eps_leak_exact(weight_dist: Dict[int, int], code_len: int, n_gates: int) -> Fraction:
    """Certified global maximum of 2^-t * N * sum_{w<=t} A_w (t)_w / (N*n)_w.

    For every weight w <= code_len, the ratio of term (t+1) to term t is
    (t+1) / (2*(t+1-w)) <= 1 for all t >= 2*w - 1, so the sum is strictly
    decreasing for all t >= 2*code_len. Scanning t = d_min .. 2*code_len is
    therefore guaranteed to find the global maximum over all t >= 1.
    """
    d_min = min(weight_dist)
    best = Fraction(0)
    total_rows = n_gates * code_len
    for t in range(d_min, 2 * code_len + 1):
        s = Fraction(0)
        for w, count in weight_dist.items():
            if w > t:
                continue
            num = 1
            den = 1
            for i in range(w):
                num *= t - i
                den *= total_rows - i
            s += Fraction(count * num, den)
        val = Fraction(n_gates, 1 << t) * s
        if val > best:
            best = val
    return best


def eps_comb_exact(b_c: int, m_triples: int) -> Fraction:
    """Certified lifetime TinyOT combine bound.

    Since 2^-l * M * (l)_Bc / (Bc*M)_Bc is unimodal with global maximum at
    l = 2*Bc - 1 (tied with 2*Bc), scanning l = Bc .. 2*Bc is globally exact.
    """
    best = Fraction(0)
    n1 = b_c * m_triples
    for ell in range(b_c, 2 * b_c + 1):
        num = 1
        den = 1
        for i in range(b_c):
            num *= ell - i
            den *= n1 - i
        term = Fraction(1, 1 << ell) * min(Fraction(1), Fraction(m_triples * num, den))
        if term > best:
            best = term
    return best * Fraction(1 << b_c, (1 << b_c) - 1)


def eps_sac_exact(b_s: int, n1: int) -> Fraction:
    """Exact TinyOT sacrifice soundness bound n1 / C(B_s * n1 + B_s, B_s)."""
    return Fraction(n1, math.comb(b_s * n1 + b_s, b_s))


def eps_bind_exact(t_checks: int, r_reps: int) -> Fraction:
    """Exact Galois-ring / Z_q opening binding bound."""
    return (
        Fraction(1, 1 << t_checks)
        * ((1 + Fraction(1, 256)) ** r_reps - Fraction(1, 1 << (8 * r_reps)))
        + Fraction(1, 1 << (8 * r_reps))
    )


def rank1_kq_g_exact(k: int, gamma2: int) -> Fraction:
    """Exact rational k * (q - 1) * G_rk1."""
    delta = (Q - 1) // (2 * gamma2)
    g_prod = Fraction(1)
    for j in range(1, N_POLY + 1):
        g_prod *= min(Fraction(1), Fraction(3 * delta, 2 * j))
    return k * (Q - 1) * g_prod


# ---------------------------------------------------------------------------
# Rigorous interval enclosure for Fourier smoothing bound eps(L)
# ---------------------------------------------------------------------------

def _precompute_g_head_iv(gamma2: int, beta: int, u_head: int) -> List:
    """Precompute interval enclosures of g(u) for u = 1..u_head."""
    alpha = 2 * gamma2
    delta = (Q - 1) // alpha
    m_w = alpha - 2 * beta - 1
    pi_over_q = _mp_iv.pi / _mp_iv.mpf(Q)
    iv_q = _mp_iv.mpf(Q)
    iv_delta = _mp_iv.mpf(delta)
    iv_dm1 = _mp_iv.mpf(delta - 1)
    zero = mpmath.mpf(0)
    one = mpmath.mpf(1)

    g_head = []
    for u in range(1, u_head + 1):
        den = _mp_iv.sin(pi_over_q * u)

        def s_iv(mv: int):
            mu = (mv * u) % Q
            if mu > HALF_Q:
                mu = Q - mu
            return _mp_iv.sin(pi_over_q * mu) / den

        s_bp1 = s_iv(beta + 1)
        g_val = (iv_delta * s_iv(m_w) + iv_dm1 * (s_iv(beta) + s_bp1) + 2 * s_bp1) / iv_q
        g_head.append(_mp_iv.mpf([max(zero, g_val.a), min(one, g_val.b)]))
    return g_head


def eps_fourier_iv(
    par: dict,
    L: int,
    g_head: Optional[List] = None,
    u_head: int = 1000,
    u_tail_r: int = 200,
):
    """Rigorous mpmath.iv enclosure of eps(L) via exact head + analytic tail.

    Uses sin(pi*u/q) >= 2*u/q on u in [1, (q-1)/2] to obtain:
      f_L(u) <= C_f / u  with C_f = q / (2*L),
      g(u)   <= C_g / u  with C_g = 3*delta / 2.
    For each rank r in [2, N] with e = N/r >= 1, the head u = 1..U_r is summed
    in interval arithmetic and the omitted tail u = U_r+1..(q-1)/2 is bounded
    below by 0 and above by
      2 * C^e * min( U_r^(1-e) * ln(H/U_r), (U_r^(1-e) - H^(1-e)) / (e - 1) ).
    """
    if not HAS_MPMATH:
        raise RuntimeError("mpmath is required for eps(L) Fourier interval bounds")
    _mp_iv.dps = 35
    k, l = par["k"], par["l"]
    beta = par["eta"] * par["tau"]
    gamma2 = par["gamma2"]
    delta = (Q - 1) // (2 * gamma2)

    if g_head is None:
        g_head = _precompute_g_head_iv(gamma2, beta, u_head)

    rank1 = N_POLY * rank1_kq_g_exact(k, gamma2)
    pi_over_q = _mp_iv.pi / _mp_iv.mpf(Q)
    iv_L = _mp_iv.mpf(L)
    iv_q = _mp_iv.mpf(Q)
    zero = mpmath.mpf(0)
    one = mpmath.mpf(1)

    f_head = []
    for u in range(1, u_head + 1):
        den = _mp_iv.sin(pi_over_q * u)
        mu_L = (L * u) % Q
        if mu_L > HALF_Q:
            mu_L = Q - mu_L
        f_val = _mp_iv.sin(pi_over_q * mu_L) / (iv_L * den)
        f_head.append(_mp_iv.mpf([max(zero, f_val.a), min(one, f_val.b)]))

    c_f = _mp_iv.mpf(Q) / _mp_iv.mpf(2 * L)
    c_g = _mp_iv.mpf(3 * delta) / _mp_iv.mpf(2)
    iv_half = _mp_iv.mpf(HALF_Q)

    total = _frac_to_iv(rank1)
    for r in range(2, N_POLY + 1):
        e = _mp_iv.mpf(N_POLY) / _mp_iv.mpf(r)
        u_r = u_head if r <= 6 else min(u_head, u_tail_r)
        iv_ur = _mp_iv.mpf(u_r)
        sum_f = _mp_iv.mpf(1)
        sum_g = _mp_iv.mpf(1)
        for idx in range(u_r):
            sum_f += 2 * (f_head[idx] ** e)
            sum_g += 2 * (g_head[idx] ** e)

        log_bound = (iv_ur ** (1 - e)) * _mp_iv.log(iv_half / iv_ur)
        if r < N_POLY:
            int_bound = (iv_ur ** (1 - e) - iv_half ** (1 - e)) / (e - 1)
            tail_ub = min(log_bound.b, int_bound.b)
        else:
            tail_ub = log_bound.b
        tail_f_hi = (2 * (c_f ** e) * _mp_iv.mpf([0, tail_ub])).b
        tail_g_hi = (2 * (c_g ** e) * _mp_iv.mpf([0, tail_ub])).b
        sum_f += _mp_iv.mpf([0, tail_f_hi])
        sum_g += _mp_iv.mpf([0, tail_g_hi])

        a_r = sum_f / iv_q
        b_r = sum_g
        term = (
            _mp_iv.mpf(math.comb(N_POLY, r))
            / _mp_iv.mpf(2)
            * (a_r ** (r * l))
            * (b_r ** (r * k))
        )
        total += term
    return total


# ---------------------------------------------------------------------------
# Certified lifetime false-alarm enclosure for the reject-rate monitor
# ---------------------------------------------------------------------------
#
# The monitor tracks cumulative post-Round-2 attempts n and rejections R_n
# over a pairing's lifetime. For n >= N_min = 256, it fires whenever
# R_n / n > q and n * D_KL(R_n / n || q) > 131 * ln(2), i.e. R_n >= R_thr(n)
# (with R_thr(n) = n + 1 when n < N_first, i.e. -n * ln(q) <= 131 * ln(2)).
# Checking after every single attempt (K = 1) upper-bounds every batching
# schedule 1 <= K <= 64. For any honest post-Round-2 rejection probability
# p < q (monotone coupling implies higher p gives higher false-alarm mass),
# we enclose Pr_p[exists n >= 256 : R_n >= R_thr(n)] rigorously over the full
# infinite horizon in four certified steps using only exact integer and
# rational arithmetic:
#   1. Certify exact thresholds R_thr(n) for n in [256, N0] via integer-scaled
#      outward-rounded log2 enclosures and the exact monotonicity of
#      n * D_KL(r/n || q) along (n+1, r) (decreasing) and (n+1, r+1) (increasing).
#   2. Compute a floor-rounded SWAR (packed-integer) dynamic program over
#      [N_first, N0] (coalescing non-hitting +1 threshold runs into single exact
#      multistep binomial convolutions) together with an exact l1-deficit
#      upper bound covering initialization, kernel truncation, per-lane
#      flooring, pruned left-tail mass, and any outward enclosure of p.
#   3. Upper-bound (N0, N1] via Ottaviani's maximal inequality on blocks
#      [A, B], using concavity of the continuous KL boundary r*(n) (upper
#      boundary of a convex perspective sublevel set) to certify a global
#      lower bound alpha_lo on Pr_p[Bin(k, p) >= R_thr(B) - R_thr(B - k)],
#      and Robbins's Stirling bound plus geometric tail ratio for
#      Pr_p[Bin(B, p) >= R_thr(B)].
#   4. Upper-bound (N1, inf) via Ville's inequality on exact likelihood-ratio
#      martingales M_n(q') = (q'/p)^(R_n) * ((1-q')/(1-p))^(n - R_n) over
#      geometric blocks [A, B] up to N_inf and M_n(q) on [N_inf, inf).

_MON_SCALE = 64
_MON_ONE = 1 << _MON_SCALE
_MON_KL_TARGET_BITS = 131
_MON_KL_TARGET = _MON_KL_TARGET_BITS << _MON_SCALE
_MON_CERT_DELTA = Fraction(1, 1 << 14)
_TWO_PI_LO = Fraction(62831853, 10000000)


def exact_honest_reject_rate(p: dict) -> Fraction:
    """Exact theoretical post-Round-2 norm-check rejection rate 1 - p_z*(1 - pi_0)."""
    beta = p["eta"] * p["tau"]
    p_z = Fraction(2 * (p["gamma1"] - beta) - 1, 2 * p["gamma1"]) ** (p["l"] * N_POLY)
    m_buckets = (Q - 1) // (2 * p["gamma2"])
    one_minus_pi0 = Fraction(m_buckets * (2 * (p["gamma2"] - beta) - 1), Q) ** (p["k"] * N_POLY)
    return 1 - p_z * one_minus_pi0


def _enclose_prob_dyadic(p_honest: Fraction, shift_bits: int = 200) -> Tuple[Fraction, Fraction]:
    """Outward dyadic upper bound p_up >= p_honest for huge-denominator rationals.

    Returns (p_up, p_up - p_honest). If p_honest already has a small denominator
    (<= 64 bits), returns (p_honest, 0) unchanged.
    """
    if p_honest.denominator.bit_length() <= 64:
        return p_honest, Fraction(0)
    num_up = ((p_honest.numerator << shift_bits) + p_honest.denominator - 1) // p_honest.denominator
    p_up = Fraction(num_up, 1 << shift_bits)
    assert p_up >= p_honest
    return p_up, p_up - p_honest


def _int_ln_enclosure_unit(m_lo: int, m_hi: int, k_terms: int = 12) -> Tuple[int, int]:
    """Certified [lo, hi] of ln(m) * 2^_MON_SCALE for 1 <= m_lo/2^S <= m <= m_hi/2^S <= 2."""
    def ln_lo_of(v: int) -> int:
        if v == _MON_ONE:
            return 0
        y = ((v - _MON_ONE) << _MON_SCALE) // (v + _MON_ONE)
        y2 = (y * y) >> _MON_SCALE
        s = y
        ypow = y
        for k in range(1, k_terms):
            ypow = (ypow * y2) >> _MON_SCALE
            s += ypow // (2 * k + 1)
        return s << 1

    def ln_hi_of(v: int) -> int:
        if v == _MON_ONE:
            return 0
        num = (v - _MON_ONE) << _MON_SCALE
        den = v + _MON_ONE
        y = (num + den - 1) // den
        y2 = ((y * y) + _MON_ONE - 1) >> _MON_SCALE
        s = y
        ypow = y
        for k in range(1, k_terms):
            ypow = ((ypow * y2) + _MON_ONE - 1) >> _MON_SCALE
            s += (ypow + (2 * k)) // (2 * k + 1)
        ypow = ((ypow * y2) + _MON_ONE - 1) >> _MON_SCALE
        denom = (2 * k_terms + 1) * (_MON_ONE - y2)
        rem = ((ypow << _MON_SCALE) + denom - 1) // denom
        return (s + rem) << 1

    return ln_lo_of(m_lo), ln_hi_of(m_hi)


_MON_LN2_LO, _MON_LN2_HI = _int_ln_enclosure_unit(2 * _MON_ONE, 2 * _MON_ONE, k_terms=16)


def _int_log2_enclosure(num: int, den: int) -> Tuple[int, int]:
    """Certified [lo, hi] of log2(num / den) * 2^_MON_SCALE for positive ints num, den."""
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
    q_fl, rem = divmod(n << _MON_SCALE, d)
    m_lo = q_fl
    m_hi = q_fl + (1 if rem else 0)
    ln_lo, ln_hi = _int_ln_enclosure_unit(m_lo, m_hi, k_terms=12)
    frac_lo = (ln_lo << _MON_SCALE) // _MON_LN2_HI
    frac_hi = ((ln_hi << _MON_SCALE) + _MON_LN2_LO - 1) // _MON_LN2_LO
    return (e << _MON_SCALE) + frac_lo, (e << _MON_SCALE) + frac_hi


def _kl_log2_int(n: int, r: int, q_num: int, q_den: int) -> Tuple[int, int]:
    """Certified [lo, hi] of n * D_KL(r/n || q) / ln(2) * 2^_MON_SCALE."""
    if not (0 < q_num < q_den and 0 < r <= n):
        raise ValueError("invalid KL arguments")
    if r == n:
        l_lo, l_hi = _int_log2_enclosure(q_den, q_num)
        return n * l_lo, n * l_hi
    l1_lo, l1_hi = _int_log2_enclosure(r * q_den, n * q_num)
    l2_lo, l2_hi = _int_log2_enclosure((n - r) * q_den, n * (q_den - q_num))
    return r * l1_lo + (n - r) * l2_lo, r * l1_hi + (n - r) * l2_hi


def _kl_log2_frac(a: Fraction, q: Fraction) -> Tuple[int, int]:
    """Certified [lo, hi] of D_KL(a || q) / ln(2) * 2^_MON_SCALE for 0 < a, q < 1."""
    r1 = a / q
    r2 = (1 - a) / (1 - q)
    l1_lo, l1_hi = _int_log2_enclosure(r1.numerator, r1.denominator)
    l2_lo, l2_hi = _int_log2_enclosure(r2.numerator, r2.denominator)
    lo_f = a * l1_lo + (1 - a) * l2_lo
    hi_f = a * l1_hi + (1 - a) * l2_hi
    lo_i = lo_f.numerator // lo_f.denominator
    hi_i = (hi_f.numerator + hi_f.denominator - 1) // hi_f.denominator
    return lo_i, hi_i


def _pow2_neg_upper(x_scaled: int) -> Fraction:
    """Certified rational upper bound on 2^(-x_scaled / 2^_MON_SCALE) for x_scaled >= 0."""
    if x_scaled < 0:
        raise ValueError("negative exponent in _pow2_neg_upper")
    e = x_scaled >> _MON_SCALE
    f_bits = x_scaled - (e << _MON_SCALE)
    u_lo = Fraction(f_bits * _MON_LN2_LO, _MON_ONE * _MON_ONE)
    # Alternating Maclaurin series for exp(-u_lo) with 0 <= u_lo < ln(2) < 1:
    # any even-order partial sum is a strict upper bound.
    s = Fraction(1)
    term = Fraction(1)
    for k in range(1, 17):
        term = -term * u_lo / k
        s += term
    return s / (1 << e)


def _dkl_float(a: float, q: float) -> float:
    if a >= 1.0:
        return -math.log(q)
    return a * math.log(a / q) + (1.0 - a) * math.log((1.0 - a) / (1.0 - q))


def certify_reject_thresholds(q_rej: Fraction, n_min: int, n_max: int) -> List[int]:
    """Build and certify exact integer thresholds R_thr(n) for n in [n_min, n_max].

    Returns a list `t` of length n_max + 1 (valid for indices n_min..n_max).
    When n * D_KL(1 || q_rej) <= _MON_KL_TARGET_BITS * ln(2) (no R <= n can
    retire), t[n] = n + 1. Otherwise t[n] satisfies t[n] > n * q_rej,
    n * D_KL(t[n]/n || q_rej) > _MON_KL_TARGET_BITS * ln(2), and
    n * D_KL((t[n]-1)/n || q_rej) <= _MON_KL_TARGET_BITS * ln(2).
    """
    q_num, q_den = q_rej.numerator, q_rej.denominator
    qf = float(q_rej)
    c_f = float(_MON_KL_TARGET_BITS) * math.log(2.0)

    t = [0] * (n_max + 1)

    # Find and certify the first n >= n_min where R = n exceeds the KL target.
    l_lo, l_hi = _int_log2_enclosure(q_den, q_num)
    if n_min * l_lo > _MON_KL_TARGET:
        n_first = n_min
    else:
        n_first = (_MON_KL_TARGET // l_lo) + 1
        while n_first > n_min and (n_first - 1) * l_lo > _MON_KL_TARGET:
            n_first -= 1
        if n_first * l_lo <= _MON_KL_TARGET:
            raise AssertionError(f"failed to certify first firing N at n={n_first}")
        if (n_first - 1) * l_hi > _MON_KL_TARGET:
            raise AssertionError(f"failed to certify non-firing N at n={n_first - 1}")

    for n in range(n_min, min(n_first, n_max + 1)):
        t[n] = n + 1
    if n_first > n_max:
        return t

    r = (n_first * q_num) // q_den + 1
    while r < n_first and n_first * _dkl_float(r / n_first, qf) <= c_f:
        r += 1
    t[n_first] = r
    flat: List[int] = []
    for n in range(n_first + 1, n_max + 1):
        if n * _dkl_float(r / n, qf) <= c_f:
            r += 1
        else:
            flat.append(n)
        t[n] = r

    # Certify all n_first..n_max via monotonicity:
    #   (n, r) -> (n+1, r) strictly decreases n*D_KL,
    #   (n, r) -> (n+1, r+1) strictly increases n*D_KL.
    # Checking > target at n_first and every flat step certifies > target
    # everywhere by upward induction; checking <= target at n_first, n_max,
    # and (n-1, t[n-1]-1) before every flat step certifies <= target everywhere
    # by downward induction.
    assert t[n_first] * q_den > n_first * q_num
    if _kl_log2_int(n_first, t[n_first], q_num, q_den)[0] <= _MON_KL_TARGET:
        raise AssertionError(f"threshold lower certification failed at n={n_first}")
    if (t[n_first] - 1) * q_den > n_first * q_num:
        if _kl_log2_int(n_first, t[n_first] - 1, q_num, q_den)[1] > _MON_KL_TARGET:
            raise AssertionError(f"threshold upper certification failed at n={n_first}")
    assert (t[n_max] - 1) * q_den > n_max * q_num
    if _kl_log2_int(n_max, t[n_max] - 1, q_num, q_den)[1] > _MON_KL_TARGET:
        raise AssertionError(f"threshold upper certification failed at n={n_max}")
    for n in flat:
        if _kl_log2_int(n, t[n], q_num, q_den)[0] <= _MON_KL_TARGET:
            raise AssertionError(f"threshold lower certification failed at n={n}")
        if (t[n - 1] - 1) * q_den <= (n - 1) * q_num:
            raise AssertionError(f"threshold below mean at n={n - 1}")
        if _kl_log2_int(n - 1, t[n - 1] - 1, q_num, q_den)[1] > _MON_KL_TARGET:
            raise AssertionError(f"threshold upper certification failed at n={n - 1}")
    return t


def reject_rate_dp_finite(
    thresholds: List[int],
    p_honest: Fraction,
    n_min: int,
    n_max: int,
) -> Tuple[Fraction, Fraction]:
    """Certified [P_lo, P_hi] of Pr_p[exists n in [n_min, n_max] : R_n >= t[n]]."""
    n_start = n_min
    while n_start <= n_max and thresholds[n_start] > n_start:
        n_start += 1
    if n_start > n_max:
        return Fraction(0), Fraction(0)

    p_use, p_gap = _enclose_prob_dyadic(p_honest)
    # By monotone coupling over n_max Bernoulli trials:
    #   Pr_{p_use}[hit] - n_max * (p_use - p_honest) <= Pr_{p_honest}[hit] <= Pr_{p_use}[hit].
    coupling_err = n_max * p_gap
    p_num, p_den = p_use.numerator, p_use.denominator
    q_p_num = p_den - p_num

    jumps: List[Tuple[int, int, int]] = []
    n = n_start
    while n < n_max:
        start = n
        n += 1
        while n < n_max and thresholds[n] == thresholds[n - 1] + 1:
            n += 1
        jumps.append((n - start, n, thresholds[n]))
    max_jump = max((j[0] for j in jumps), default=0)

    # Packed-integer SWAR parameters:
    #   S = 200 fractional bits per lane, PBITS = 176 kernel bits, B = 380 lane width.
    # Since sum(lanes) <= 2^S and sum(kernel) <= 2^PBITS, every output lane is
    # <= 2^(S + PBITS) = 2^376 < 2^380 (zero carry), and after >> PBITS the
    # quotient occupies bits [0..200] while the next lane's remainder lands in
    # bits [B - PBITS..B - 1] = [204..379] (zero overlap).
    s_bits = 200
    p_bits = 176
    lane_bits = 380
    keep_bits = lane_bits - p_bits
    assert s_bits + p_bits < lane_bits and s_bits < keep_bits
    lane_mask_unit = (1 << keep_bits) - 1
    lane_full_mask = (1 << lane_bits) - 1

    kernels: Dict[int, int] = {}
    kernel_err: Dict[int, Fraction] = {}
    for m in range(1, max_jump + 1):
        k_int = 0
        sum_w = 0
        den_m = p_den**m
        p_pows = [1] * (m + 1)
        q_pows = [1] * (m + 1)
        for k in range(1, m + 1):
            p_pows[k] = p_pows[k - 1] * p_num
            q_pows[k] = q_pows[k - 1] * q_p_num
        comb_mk = 1
        for k in range(m + 1):
            num_w = comb_mk * p_pows[k] * q_pows[m - k]
            val = (num_w << p_bits) // den_m
            sum_w += val
            k_int |= val << (k * lane_bits)
            comb_mk = comb_mk * (m - k) // (k + 1)
        kernels[m] = k_int
        kernel_err[m] = Fraction((1 << p_bits) - sum_w, 1 << p_bits)

    # Exact floor-scaled initialization at n = n_start
    d_packed = 0
    hit_int = 0
    t_min = thresholds[n_start]
    den_start = p_den**n_start
    p_pows = [1] * (n_start + 1)
    q_pows = [1] * (n_start + 1)
    for k in range(1, n_start + 1):
        p_pows[k] = p_pows[k - 1] * p_num
        q_pows[k] = q_pows[k - 1] * q_p_num
    comb_nr = 1
    for r0 in range(n_start + 1):
        num_w = comb_nr * p_pows[r0] * q_pows[n_start - r0]
        val = (num_w << s_bits) // den_start
        if r0 >= t_min:
            hit_int += val
        else:
            d_packed |= val << (r0 * lane_bits)
        comb_nr = comb_nr * (n_start - r0) // (r0 + 1)
    base = 0
    width = t_min

    cur_mask_w = 0
    lane_mask = 0

    def ensure_mask(w_need: int) -> None:
        nonlocal cur_mask_w, lane_mask
        if w_need > cur_mask_w:
            new_w = ((w_need + 63) // 64) * 64 + 64
            rep = ((1 << (new_w * lane_bits)) - 1) // ((1 << lane_bits) - 1)
            lane_mask = rep * lane_mask_unit
            cur_mask_w = new_w

    thresh_drop = 1 << 20  # 2^-180
    dropped_int = 0
    total_lanes = n_start + 1
    total_kerr = Fraction(0)
    step_cnt = 0

    for m, _n_cur, tn in jumps:
        w_next = width + m
        ensure_mask(w_next)
        d_packed = ((d_packed * kernels[m]) >> p_bits) & lane_mask
        width = w_next
        total_lanes += w_next
        total_kerr += kernel_err[m]

        top_lane = tn - base
        if top_lane < width:
            shift = top_lane * lane_bits
            overflow = d_packed >> shift
            d_packed &= (1 << shift) - 1
            width = top_lane
            while overflow:
                hit_int += overflow & lane_full_mask
                overflow >>= lane_bits

        step_cnt += 1
        if (step_cnt & 7) == 0 and width > 64:
            drop_k = 0
            tmp = d_packed
            while width - drop_k > 64:
                val = tmp & lane_full_mask
                if val <= thresh_drop:
                    dropped_int += val
                    tmp >>= lane_bits
                    drop_k += 1
                else:
                    break
            if drop_k:
                d_packed = tmp
                base += drop_k
                width -= drop_k

    hit_raw = Fraction(hit_int, 1 << s_bits)
    hit_lo = max(Fraction(0), hit_raw - coupling_err)
    dp_err = Fraction(total_lanes + dropped_int, 1 << s_bits) + total_kerr
    return hit_lo, hit_raw + dp_err


def reject_rate_lifetime_bounds(
    q_rej: Fraction,
    p_honest: Fraction,
    n_min: int = 256,
    n0: int = 40000,
    n1: int = 200000,
    block_m: int = 2000,
    expected_n_first: Optional[int] = None,
) -> Tuple[Fraction, Fraction]:
    """Certified [P_lo, P_hi] of infinite-horizon false-alarm probability.

    Encloses Pr_{p_honest}[exists n >= n_min : R_n >= R_thr(n)] for all
    n in [n_min, inf) with 0 < p_honest < q_rej < 1.
    """
    if not (0 < p_honest < q_rej < 1):
        raise ValueError("require 0 < p_honest < q_rej < 1")
    p_use, _ = _enclose_prob_dyadic(p_honest)
    if not (p_use < q_rej):
        raise ValueError("outward dyadic enclosure of p_honest reached q_rej")
    q_num, q_den = q_rej.numerator, q_rej.denominator
    p_num, p_den = p_use.numerator, p_use.denominator
    qf = float(q_rej)
    c_f = float(_MON_KL_TARGET_BITS) * math.log(2.0)

    # 1. Certify thresholds on [n_min, n0]
    t = certify_reject_thresholds(q_rej, n_min, n0)
    if expected_n_first is not None:
        if t[expected_n_first] > expected_n_first:
            raise AssertionError(
                f"expected first firing at N={expected_n_first}, got R_thr={t[expected_n_first]}"
            )
        if expected_n_first > n_min and t[expected_n_first - 1] <= expected_n_first - 1:
            raise AssertionError(
                f"fired before expected N_first={expected_n_first}: "
                f"R_thr({expected_n_first - 1})={t[expected_n_first - 1]}"
            )

    # 2. Certified finite-horizon DP on [n_min, n0]
    hit_lo, dp_hi = reject_rate_dp_finite(t, p_honest, n_min, n0)

    # 3. Certified Ottaviani maximal-inequality middle tail on (n0, n1]
    chord_len = n0 // 2
    assert n0 - chord_len >= n_min and t[n0 - chord_len] <= n0 - chord_len
    assert _kl_log2_int(n0, t[n0], q_num, q_den)[0] > _MON_KL_TARGET
    assert _kl_log2_int(n0 - chord_len, t[n0 - chord_len] - 1, q_num, q_den)[1] <= _MON_KL_TARGET
    s0 = Fraction(t[n0] - (t[n0 - chord_len] - 1), chord_len)
    assert s0 < 1

    # Certified lower bound alpha_lo <= min_{1<=k<block_m} Pr[Bin(k, p_use) >= ceil(k * s0)]
    s_a, p_a, b_a = 64, 48, 120
    k_a = (((1 - p_use).numerator << p_a) // (1 - p_use).denominator) | (
        ((p_use.numerator << p_a) // p_use.denominator) << b_a
    )
    rep_a = ((1 << ((block_m + 4) * b_a)) - 1) // ((1 << b_a) - 1)
    mask_a = rep_a * ((1 << (b_a - p_a)) - 1)
    full_a = (1 << b_a) - 1
    d_a = 1 << s_a
    min_alpha_int = 1 << s_a
    for k in range(1, block_m):
        d_a = ((d_a * k_a) >> p_a) & mask_a
        ks = k * s0
        d_thr = (ks.numerator + ks.denominator - 1) // ks.denominator
        tail_a = d_a >> (d_thr * b_a)
        sum_a = 0
        while tail_a:
            sum_a += tail_a & full_a
            tail_a >>= b_a
        if sum_a < min_alpha_int:
            min_alpha_int = sum_a
    assert min_alpha_int > 0
    alpha_lo = Fraction(min_alpha_int, 1 << s_a)

    ott_tail = Fraction(0)
    a_blk = n0 + 1
    while a_blk <= n1:
        b_blk = min(n1, a_blk + block_m - 1)
        lo_r = (b_blk * q_num) // q_den + 1
        hi_r = b_blk
        while lo_r < hi_r:
            mid = (lo_r + hi_r) // 2
            if b_blk * _dkl_float(mid / b_blk, qf) > c_f:
                hi_r = mid
            else:
                lo_r = mid + 1
        r_b = lo_r
        # Certify r_b <= R_thr(b_blk) by verifying f(b_blk, r_b - 1) <= target
        while _kl_log2_int(b_blk, r_b - 1, q_num, q_den)[1] > _MON_KL_TARGET:
            r_b -= 1
        assert 1 <= r_b < b_blk
        rho = Fraction(b_blk - r_b, r_b + 1) * (p_use / (1 - p_use))
        assert rho < 1
        rad = _TWO_PI_LO * Fraction(r_b * (b_blk - r_b), b_blk)
        sqrt_lo = Fraction(math.isqrt((rad.numerator << 64) // rad.denominator), 1 << 32)
        pref_hi = Fraction(1) / ((1 - rho) * sqrt_lo)
        kl_p_lo, _ = _kl_log2_int(b_blk, r_b, p_num, p_den)
        assert kl_p_lo > 0
        ott_tail += pref_hi * _pow2_neg_upper(kl_p_lo) / alpha_lo
        a_blk = b_blk + 1

    # 4. Certified Ville martingale infinite tail on (n1, inf)
    d_qp_lo, _ = _kl_log2_frac(q_rej, p_use)
    assert d_qp_lo > 0
    n_inf = max(n1 + 1, ((200 << _MON_SCALE) + d_qp_lo - 1) // d_qp_lo)
    ville_tail = _pow2_neg_upper(n_inf * d_qp_lo)
    a_v = n1 + 1
    while a_v < n_inf:
        b_v = min(n_inf - 1, max(a_v, int(math.floor(a_v * 1.02))))
        lo_a, hi_a = qf, 1.0
        for _ in range(60):
            mid = 0.5 * (lo_a + hi_a)
            if b_v * _dkl_float(mid, qf) > c_f:
                hi_a = mid
            else:
                lo_a = mid
        qp_num = int(math.floor(lo_a * 10**9))
        qp = Fraction(qp_num, 10**9)
        while qp > q_rej and b_v * _kl_log2_frac(qp, q_rej)[1] > _MON_KL_TARGET:
            qp_num -= 1
            qp = Fraction(qp_num, 10**9)
        if qp <= q_rej:
            qp = q_rej
        d_qpp_lo, _ = _kl_log2_frac(qp, p_use)
        assert d_qpp_lo > 0
        ville_tail += _pow2_neg_upper(a_v * d_qpp_lo)
        a_v = b_v + 1

    return hit_lo, dp_hi + ott_tail + ville_tail


def verify_c_reject_thresholds(
    c_bin: str | Path,
    n_min: int = 256,
    n_max: int = 20000,
) -> Dict[int, int]:
    """Cross-check certified R_thr(N) against the compiled C monitor rule.

    For each ML-DSA level and every N in [n_min, n_max], verifies that the C
    implementation returns 0 for R_thr(N) - 1 and 1 for R_thr(N) when
    R_thr(N) <= N, and returns 0 for both N - 1 and N when R_thr(N) > N
    (N < N_first). Returns a dict mapping level -> number of checked queries.
    """
    counts: Dict[int, int] = {}
    for lv, par in LEVELS.items():
        thr = certify_reject_thresholds(par["q_rej"], n_min, n_max)
        lines: List[str] = []
        expected: List[int] = []
        queried_rs: List[Tuple[int, int]] = []
        for n in range(n_min, n_max + 1):
            t_n = thr[n]
            if t_n <= n:
                pair = ((t_n - 1, 0), (t_n, 1))
            else:
                pair = ((n - 1, 0), (n, 0))
            for r, exp in pair:
                lines.append(f"{lv} {n} {r}\n")
                expected.append(exp)
                queried_rs.append((n, r))
        proc = subprocess.run(
            [str(c_bin)],
            input="".join(lines),
            capture_output=True,
            text=True,
            check=True,
        )
        got = [int(tok) for tok in proc.stdout.splitlines()]
        if len(got) != len(expected):
            raise AssertionError(
                f"ML-DSA-{lv}: expected {len(expected)} outputs, got {len(got)}"
            )
        for (n_bad, r_bad), g, e in zip(queried_rs, got, expected):
            if g != e:
                raise AssertionError(
                    f"ML-DSA-{lv}: C monitor mismatch at N={n_bad}, R={r_bad}: "
                    f"C={g}, certified={e} (R_thr={thr[n_bad]})"
                )
        counts[lv] = len(expected)
    return counts


# ---------------------------------------------------------------------------
# Full verification suite
# ---------------------------------------------------------------------------


def run_all_bounds(include_fourier: bool = True) -> List[BoundCheck]:
    results: List[BoundCheck] = []
    a27 = bch_27_16_weight_dist()
    b_delta = 1
    r_gr = r_q = 9
    l_sup = 1 << 26
    q_grp_max = 1 << 16

    # 1. Galois-ring and Z_q opening binding
    ebind_68_9 = eps_bind_exact(68, 9)
    ebind_80_11 = eps_bind_exact(80, 11)
    results.append(_check_fraction("eps_bind(68, 9) [GR / Z_q]", ebind_68_9, 67.86))
    results.append(_check_fraction("eps_bind(80, 11) [Z_q opt]", ebind_80_11, 79.93))

    # 2. TinyOT bucketing at (4, 4) floor M_min = 2^20
    ec_44 = eps_comb_exact(4, 1 << 20)
    es_44 = eps_sac_exact(4, 4 * (1 << 20))
    results.append(_check_fraction("eps_comb(4, 2^20)", ec_44, 65.19))
    results.append(_check_fraction("eps_sac(4, 4*2^20)", es_44, 69.41))

    # 3. GGM internal node seeds
    ggm_seeds = Fraction(2040 * (r_gr**2 + r_q**2), 1 << 128)
    results.append(_check_fraction("GGM internal node seeds", ggm_seeds, 109.66))

    # Safe reported table values per level
    safe_leak = {44: 67.84, 65: 70.14, 87: 72.38}
    safe_ej = {44: 66.35, 65: 66.84, 87: 66.96}
    safe_ej_grp = {44: 66.99, 65: 66.99, 87: 66.99}
    safe_zk_chk = {44: 105.42, 65: 104.96, 87: 104.51}
    safe_aux_44_q1 = {44: 82.68, 65: 82.81, 87: 82.23}
    safe_tot_44 = {44: 64.33, 65: 64.43, 87: 64.46}
    safe_tot_44_grp = {44: 64.46, 65: 64.46, 87: 64.46}
    safe_bool_45 = {44: 65.95, 65: 67.52, 87: 68.39}
    safe_tot_45 = {44: 64.75, 65: 65.45, 87: 65.67}
    safe_kqg = {44: 202.5, 65: 515.6, 87: 515.2}
    safe_khb = {44: 345.0, 65: 1061.0, 87: 1514.0}
    safe_zk = {44: 134.24, 65: 202.68, 87: 290.37}

    n_raw_kg_44 = 16 * (1 << 20) + 4
    n_raw_kg_45 = 20 * (1 << 20) + 4

    for lv, p in LEVELS.items():
        tag = p["name"]
        G = p["G"]

        # Table-gate leakage and eps_J_stat
        el_1 = eps_leak_exact(a27, 27, G)
        ej_1 = Fraction(1, 1 << 67) + Fraction(64, 63) * el_1
        el_g = eps_leak_exact(a27, 27, p["A_grp"] * G)
        ej_g = Fraction(1, 1 << 67) + Fraction(64, 63) * el_g
        results.append(_check_fraction(f"{tag} eps_leak(G)", el_1, safe_leak[lv]))
        results.append(_check_fraction(f"{tag} eps_J_stat (1-att)", ej_1, safe_ej[lv]))
        results.append(_check_fraction(f"{tag} eps_J_stat (group)", ej_g, safe_ej_grp[lv]))

        # Backend ZK2 + linear check
        t_sup = 68 * (22 + 45 * G)
        zk_chk = (
            Fraction(t_sup, 1 << 128)
            + Fraction(2, 1 << (128 - b_delta))
            + Fraction(2, (1 << 128) - l_sup)
        )
        results.append(_check_fraction(f"{tag} Pi_ZK2 + linear check", zk_chk, safe_zk_chk[lv]))

        # (4, 4) Aux at Q_grp = 1 and Q_grp = 2^16
        n_raw_grp = 16 * p["M_grp"] + 4
        b_perm_44 = (n_raw_grp + 1) // 2
        prp_44 = Fraction(16, 15) * Fraction(math.comb(b_perm_44, 2), 1 << 128)
        n_bkt_1 = (n_raw_kg_44 + 7) // 8 + (n_raw_grp + 7) // 8
        hrot_1 = Fraction((84 * (1 << b_delta) + 92) * n_bkt_1, 1 << 128)
        q_chk_1 = 20
        q_ac_1 = 20
        coll0_1 = Fraction(
            3 + q_chk_1 + 4 * q_chk_1**2 + 4 * q_ac_1**2 + (65280**2) * (r_gr**2 + r_q**2) // 2,
            1 << 256,
        )
        aux_44_1 = prp_44 + hrot_1 + zk_chk + ggm_seeds + coll0_1

        n_bkt_max = (n_raw_kg_44 + 7) // 8 + q_grp_max * ((n_raw_grp + 7) // 8)
        hrot_max = Fraction((84 * (1 << b_delta) + 92) * n_bkt_max, 1 << 128)
        q_chk_max = 10 * (1 + q_grp_max)
        q_ac_max = 10 * (1 + q_grp_max)
        coll0_max = Fraction(
            3 + q_chk_max + 4 * q_chk_max**2 + 4 * q_ac_max**2 + (65280**2) * (r_gr**2 + r_q**2) // 2,
            1 << 256,
        )
        aux_44_max = prp_44 + hrot_max + zk_chk + ggm_seeds + coll0_max

        results.append(_check_fraction(f"{tag} Aux (4,4) Q_grp=1", aux_44_1, safe_aux_44_q1[lv]))
        results.append(_check_fraction(f"{tag} H_rot (4,4) Q_grp=2^16", hrot_max, 82.6))
        results.append(_check_fraction(f"{tag} Aux (4,4) Q_grp=2^16", aux_44_max, 81.4))

        hyb_44_max = ec_44 + es_44 + aux_44_max
        results.append(_check_fraction(f"{tag} eps_hyb,stat (4,4) Q_grp<=2^16", hyb_44_max, 65.11))

        tot_44_max = hyb_44_max + ej_1 + 2 * ebind_68_9
        tot_44_grp_max = hyb_44_max + ej_g + 2 * ebind_68_9
        results.append(_check_fraction(f"{tag} Total (4,4) M_min=2^20", tot_44_max, safe_tot_44[lv]))
        results.append(_check_fraction(f"{tag} Total (4,4) grp-batched", tot_44_grp_max, safe_tot_44_grp[lv]))

        # (4, 5) single-attempt (KG at 2^20 under (4, 5))
        ec_45 = eps_comb_exact(5, p["M_1"])
        es_45 = eps_sac_exact(4, 5 * p["M_1"])
        n_raw_1_45 = 20 * p["M_1"] + 4
        b_perm_45 = (max(n_raw_kg_45, n_raw_1_45) + 1) // 2
        prp_45 = Fraction(32, 31) * Fraction(math.comb(b_perm_45, 2), 1 << 128)
        n_bkt_45_1 = (n_raw_kg_45 + 7) // 8 + (n_raw_1_45 + 7) // 8
        hrot_45_1 = Fraction((84 * (1 << b_delta) + 92) * n_bkt_45_1, 1 << 128)
        aux_45_1 = prp_45 + hrot_45_1 + zk_chk + ggm_seeds + coll0_1
        hyb_45_1 = ec_45 + es_45 + aux_45_1
        tot_45_1 = hyb_45_1 + ej_1 + 2 * ebind_68_9
        results.append(_check_fraction(f"{tag} Aux (4,5) Q_grp=1", aux_45_1, 82.31))
        results.append(_check_fraction(f"{tag} eps_hyb,stat (4,5) 1-att", hyb_45_1, safe_bool_45[lv]))
        results.append(_check_fraction(f"{tag} Total (4,5) 1-att", tot_45_1, safe_tot_45[lv]))

        # Rank-1 bound k*(q-1)*G_rk1
        kq_g = rank1_kq_g_exact(p["k"], p["gamma2"])
        results.append(_check_fraction(f"{tag} k(q-1)G_rk1", kq_g, safe_kqg[lv]))

        # Min-entropy kappa_hb
        hb_prob = (
            Fraction(2 * p["gamma2"] + 1, 2 * p["gamma1"]) ** (p["l"] * N_POLY)
            * (Fraction(2 * p["gamma1"]) ** p["D_max"])
        )
        results.append(_check_fraction(f"{tag} kappa_hb min-entropy", hb_prob, safe_khb[lv]))

        # Reject-rate monitor single-check tail at first possible retirement N_first
        qr = p["q_rej"]
        n_first = p["N_first"]
        rej_tail = qr**n_first
        results.append(
            _check_fraction(
                f"{tag} reject-rate tail (N={n_first})",
                rej_tail,
                float(_MON_KL_TARGET_BITS),
            )
        )

        # Reject-rate monitor lifetime false-alarm probability (all N >= 256)
        # Primary certification at p_cert = exact theoretical rate + 2^-14
        p_cert = exact_honest_reject_rate(p) + _MON_CERT_DELTA
        rej_lt_lo, rej_lt_hi = reject_rate_lifetime_bounds(
            qr,
            p_cert,
            n_min=256,
            n0=p["mon_n0"],
            n1=p["mon_n1"],
            block_m=p["mon_block"],
            expected_n_first=n_first,
        )
        results.append(
            _check_fraction_interval(
                f"{tag} reject-rate lifetime",
                rej_lt_lo,
                rej_lt_hi,
                128.0,
            )
        )

        # Secondary check at the measured 99.99% upper rate (0.7678 / 0.8052 / 0.7426)
        rej_ci_lo, rej_ci_hi = reject_rate_lifetime_bounds(
            qr,
            p["p_rej_ci"],
            n_min=256,
            n0=p["mon_n0"],
            n1=p["mon_n1"],
            block_m=p["mon_block"],
            expected_n_first=n_first,
        )
        results.append(
            _check_fraction_interval(
                f"{tag} reject-rate lifetime (p_ci)",
                rej_ci_lo,
                rej_ci_hi,
                128.0,
            )
        )

        # Auxiliary UF / strong-UF / MSIS sampling caps
        delta = (Q - 1) // (2 * p["gamma2"])
        mw = 2 * p["gamma2"] - 2 * (p["eta"] * p["tau"]) - 1
        if HAS_MPMATH:
            _mp_iv.dps = 40
            p_acc = (_mp_iv.mpf(delta * mw) / _mp_iv.mpf(Q)) ** (p["k"] * N_POLY)
            pi0 = 1 - p_acc
            results.append(_check_mpiv(f"{tag} Sim^b cap (1-pi0)^1000", (1 - pi0) ** 1000, 1200.0))
            results.append(
                _check_mpiv(
                    f"{tag} strong-UF cap (pi0+0.1)^1000",
                    (pi0 + _mp_iv.mpf(1) / _mp_iv.mpf(10)) ** 1000,
                    340.0,
                )
            )
            rej_a = _mp_iv.mpf(p["k"] * p["l"] * N_POLY) * (
                (_mp_iv.mpf(8191) / _mp_iv.mpf(1 << 23)) ** 100
            )
            results.append(_check_mpiv(f"{tag} RejNTTPoly cap (100)", rej_a, 980.0))

        # Shifted sHVZK Fourier bound eps_ZK = eps(L_Y) + p_z * eps(L_Z)
        if include_fourier and HAS_MPMATH:
            beta = p["eta"] * p["tau"]
            g1 = p["gamma1"]
            ly = 2 * g1
            lz = 2 * (g1 - beta) - 1
            pz = _frac_to_iv(Fraction(lz, ly) ** (p["l"] * N_POLY))
            g_head = _precompute_g_head_iv(p["gamma2"], beta, u_head=1000)
            ey = eps_fourier_iv(p, ly, g_head=g_head, u_head=1000, u_tail_r=200)
            ez = eps_fourier_iv(p, lz, g_head=g_head, u_head=1000, u_tail_r=200)
            ezk = ey + pz * ez
            results.append(_check_mpiv(f"{tag} eps_ZK = eps(L_Y)+p_z*eps(L_Z)", ezk, safe_zk[lv]))

    return results


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Rigorous interval-arithmetic verification of protocol statistical bounds."
    )
    ap.add_argument(
        "--skip-fourier",
        action="store_true",
        help="Skip the Fourier eps(L) sum (check rational/combinatorial bounds only).",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of an ASCII table.",
    )
    ap.add_argument(
        "--check-c-bin",
        type=str,
        default=None,
        help="Optional path to reject_monitor_cli to cross-check R_thr(N) for N in [256, 20000].",
    )
    args = ap.parse_args()

    t0 = time.perf_counter()
    results = run_all_bounds(include_fourier=not args.skip_fourier)
    if args.check_c_bin is not None:
        verify_c_reject_thresholds(args.check_c_bin, n_min=256, n_max=20000)
    elapsed = time.perf_counter() - t0

    all_ok = all(r.ok for r in results)
    max_width = max((r.hi - r.lo) for r in results)

    if args.json:
        payload = {
            "backend": "mpmath.iv" if HAS_MPMATH else "fractions",
            "elapsed_sec": round(elapsed, 3),
            "all_ok": all_ok,
            "max_enclosure_width": max_width,
            "bounds": [
                {
                    "name": r.name,
                    "reported_x": r.reported_x,
                    "enclosure_lo": r.lo,
                    "enclosure_hi": r.hi,
                    "ok": r.ok,
                }
                for r in results
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        backend = "mpmath.iv" if HAS_MPMATH else "fractions (fallback)"
        print(f"Interval bounds verification ({backend}, {elapsed:.2f}s, {len(results)} checks)")
        print(f"{'Bound':38s} {'Reported':>10s} {'Enclosure -log2 [lo, hi]':>28s} {'Status':>8s}")
        print("-" * 88)
        for r in results:
            status = "OK" if r.ok else "NOT OK"
            enc = f"[{r.lo:.6f}, {r.hi:.6f}]"
            print(f"{r.name:38s} {'2^-' + str(r.reported_x):>10s} {enc:>28s} {status:>8s}")
        print("-" * 88)
        print(f"Summary: {'ALL OK' if all_ok else 'FAILED'} (max enclosure width {max_width:.2e} bits)")

    return 0 if (all_ok and max_width < 1e-5) else 1


if __name__ == "__main__":
    sys.exit(main())
