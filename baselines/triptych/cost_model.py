#!/usr/bin/env python3
"""Two-party (n = 2) offline and online communication cost model for Triptych.

Recomputes the per-attempt communication of the Triptych threshold ML-DSA
protocol for ML-DSA-44, ML-DSA-65, and ML-DSA-87 at n = 2 parties directly
from the analytic formulas published in:

  "Triptych: Scalable Threshold ML-DSA with Low Online Communication"
  (IACR ePrint 2026/3084), Appendix 8.1, Tables 2-7, and Figures 7, 8, 11, 12.

Extensions over the paper's baseline (s = 40, edaBits excluded):
  - Statistical security parameter s (e.g., s = 40 or s = 64): scales both
    the checked-opening digest length d_mac = 2*s bits and the TinyOT
    two-stage cut-and-choose bucket size B derived from s and batch size N
    (following the two-stage sacrifice-and-combine protocol of IACR ePrint
    2015/901 and IACR ePrint 2017/214).
  - Optional edaBit charging (off by default, matching Table 6 of 2026/3084):
    when enabled, charges the expected edaBit count per signing attempt from
    Figure 7 and Table 4 of 2026/3084 at a per-edaBit byte price derived by
    ``edabit_bytes(level, s, B, cot_bits)`` (or a flat override via
    ``--edabit-bytes``).

Derived per-edaBit cost model (``edabit_bytes``):
  Following Escudero et al. (CRYPTO 2020, IACR ePrint 2020/338, Figures 3-5
  and Section 6.1) with cut-and-choose daBits (INDOCRYPT 2019, IACR ePrint
  2019/207) at n = 2 parties, statistical security s, bucket size B, and
  correlated OT cost c_COT bits/COT, each signing attempt requires four
  edaBit classes:
    - R_y:  n_z edaBits of native width a over F_q (a_q = 23 bits);
    - R_ew: n_w / ((2*eta + 1)/2^{a_e}) expected edaBits of native width a_e
            over F_q;
    - R_w:  n_w full-modulus edaBits over F_q (native width a_q - 1 = 22 plus
            1 extra daBit and 12 TinyOT ANDs for the [R < q] check);
    - R_S:  (n_z + n_w) full-modulus edaBits over F_p (native width b - 1
            plus 1 extra daBit and (b - 1) TinyOT ANDs for [R < p]).
  For each edaBit of native width m_nat over a mod_bits-bit modulus, total
  two-direction communication splits into:
    1. Non-daBit cut-and-choose Boolean/input work:
         - 2*B*m_nat*(1 + c_COT) bits for binary inputs and 2*B*mod_bits
           bits for arithmetic inputs across both parties;
         - 2*(B - 1)*max(0, m_nat - 1)*(8 + 6*c_COT) bits for per-contributor
           ripple-carry FaultyMults (un-bucketed TinyOT triple + GMW open)
           plus 2*(B - 1)*(2*m_nat + 2*mod_bits) bits for bucket openings;
         - (m_nat + range_ands)*(u(B, c_COT) + 4) bits for the global
           2BitADD and full-modulus range checks in authenticated TinyOT+GMW,
           where u(B, c_COT) = (8 + 6*c_COT)*B^2 - 2*B - 2.
    2. Cut-and-choose daBits: 2*(B - 1) + 1 daBits per edaBit, plus 1 extra
       daBit for each full-modulus mask (R_w, R_S). With optimistic silent
       arithmetic-PCG daBits over F_{q^theta} (theta = ceil(s / a_q)), each
       daBit costs:
         - 2*B*(a_q + 1 + c_COT) bits for inputs;
         - (B - 1)*(2*a_q + 2) bits for bucket check openings;
         - (4*theta + 2)*a_q bits for one authenticated F_q multiplication
           (silent arithmetic-PCG triple over F_{q^theta} + Beaver opening);
         - u(B, c_COT) + 4 bits for one authenticated TinyOT+GMW AND.
  Averaging total bits over the expected edaBit count yields ~1,159.6 B/edaBit
  (1,160 B rounded) for ML-DSA-44 at (s = 64, B = 4, c_COT = 0.2), and scales
  down to ~624.3 B/edaBit at (s = 40, B = 3, c_COT = 0.2).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
import sys
from typing import Any


PARTIES = 2
GARBLERS = PARTIES - 1  # g = n - 1 = 1 (P1 evaluates, P2 garbles)
RING_DIM = 256
Q_BITS = 23  # a_q = ceil(log2(8380417))
LAMBDA_BITS = 128  # computational security parameter (bits)
DEFAULT_COT_BITS = 0.2  # Ferret correlated OT cost (bits/COT), App. 8.1
DEFAULT_BATCH_SIZE = 1 << 20  # N = 2^20 output triples per cut-and-choose batch
ONE_TIME_COT_SETUP_KB_PER_PAIR = 247.5  # App. 8.1: 247.5 KB per ordered pair
Q_RANGE_CHECK_ANDS = 12  # TinyOT AND gates for [R < q] with q = 2^23 - 2^13 + 1


@dataclass(frozen=True)
class MLDSALevel:
    """ML-DSA and Triptych circuit parameters (ePrint 2026/3084, Tables 2, 4, 5, 7)."""

    level: int
    nist_category: str
    k: int
    l: int
    eta: int
    a: int  # log2(2 * gamma1)
    aw: int  # ceil(log2((q - 1) / (2 * gamma2)))
    p: int  # odd prime modulus for masked comparison
    b: int  # bit width of residues mod p
    w0_bits: int  # W0, signed bit width of w0
    g_dec: int  # G_Dec, AND gates per coefficient for Decompose
    d1: int  # D1, AND depth of C_pre
    expected_attempts: float  # Table 7 expected signing attempts per signature

    @property
    def nz(self) -> int:
        return self.l * RING_DIM

    @property
    def nw(self) -> int:
        return self.k * RING_DIM

    @property
    def ae(self) -> int:
        """Bit width for bounded rejection sampling of e_w in [0, 2*eta]."""
        return math.ceil(math.log2(2 * self.eta + 1))

    @property
    def gz(self) -> int:
        """AND gates in C_pre per response coefficient (Table 5)."""
        return 2 * self.a + 4 * self.b - 2

    @property
    def gw(self) -> int:
        """AND gates in C_pre per low-bit coefficient (Table 5)."""
        step1 = 46
        step2 = self.g_dec
        step3 = self.w0_bits - 1
        step4 = 2 * self.w0_bits + 4 * self.b - 2
        return step1 + step2 + step3 + step4

    @property
    def g1(self) -> int:
        """Total AND gates in C_pre (Table 2 and Table 5)."""
        return self.nz * self.gz + self.nw * self.gw

    @property
    def g2(self) -> int:
        """Total AND gates in C_post (Appendix 7 / Table 2)."""
        return (self.nz + self.nw) * (self.b + 1) - 1

    @property
    def randbits(self) -> int:
        """Random authenticated bits per attempt (Fig. 7 Step 1 + WRK wire masks)."""
        # (nz + nw) pads B in Fig. 7 Step 1, plus wire masks for the
        # (nz + nw)*(b + 1) offline shared inputs, (nz + nw)*(b + 1) online
        # public inputs, and G2 AND gate outputs of C_post.
        return (self.nz + self.nw) + 2 * (self.nz + self.nw) * (self.b + 1) + self.g2

    def edabit_counts(self) -> dict[str, float]:
        """Expected edaBit counts per attempt from Fig. 7 Step 1 and Table 4.

        Fig. 7 consumes:
          - R_y:  nz edaBits of width a over F_q
          - R_ew: nw bounded edaBits in [0, 2*eta] via rejection sampling from
                  a_e-bit candidates with acceptance probability (2*eta + 1)/2^a_e
          - R_w:  nw edaBits of width a_q = 23 over F_q
          - R_S:  (nz + nw) edaBits of width b over F_p
        """
        accept_prob = (2 * self.eta + 1) / (1 << self.ae)
        ry = float(self.nz)
        rew_expected = self.nw / accept_prob
        rw = float(self.nw)
        rs = float(self.nz + self.nw)
        total = ry + rew_expected + rw + rs
        total_bits = (
            ry * self.a
            + rew_expected * self.ae
            + rw * Q_BITS
            + rs * self.b
        )
        return {
            "ry": ry,
            "rew_expected": rew_expected,
            "rw": rw,
            "rs": rs,
            "total": total,
            "total_bits": total_bits,
            "avg_width_bits": total_bits / total,
        }


LEVELS: dict[int, MLDSALevel] = {
    44: MLDSALevel(
        level=44,
        nist_category="L2",
        k=4,
        l=4,
        eta=2,
        a=18,
        aw=6,
        p=157,
        b=8,
        w0_bits=18,
        g_dec=100,
        d1=97,
        expected_attempts=4.25,
    ),
    65: MLDSALevel(
        level=65,
        nist_category="L3",
        k=6,
        l=5,
        eta=4,
        a=20,
        aw=4,
        p=397,
        b=9,
        w0_bits=19,
        g_dec=43,
        d1=94,
        expected_attempts=5.10,
    ),
    87: MLDSALevel(
        level=87,
        nist_category="L5",
        k=8,
        l=7,
        eta=2,
        a=20,
        aw=4,
        p=241,
        b=8,
        w0_bits=19,
        g_dec=43,
        d1=92,
        expected_attempts=3.85,
    ),
}


@dataclass(frozen=True)
class BucketResult:
    """Derived TinyOT cut-and-choose bucket size and statistical error bound."""

    bucket_size: int
    rule: str
    rule_description: str
    s: int
    batch_size: int
    log2_error: float
    log2_p_sac: float
    log2_p_comb: float


def _ceil_div8(bits: int) -> int:
    return (bits + 7) // 8


def _log2_comb(n: int, k: int) -> float:
    if k < 0 or k > n:
        return -math.inf
    return (
        math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
    ) / math.log(2.0)


def exact_tinyot_log2_error(
    bucket_size: int, batch_size: int, check_open: int | None = None
) -> tuple[float, float, float]:
    """Exact log2 soundness/privacy failure bound for two-stage TinyOT bucketing.

    Two-stage cut-and-choose (IACR ePrint 2015/901 and 2017/214) generates
    B^2 * N + C raw triples, opens C random triples to check correctness,
    sacrifices in B*N buckets of size B (Stage 1), and combines in N buckets
    of size B (Stage 2):
      - Stage 1 (sacrifice correctness):
          P_sac = max_{1 <= k <= B*N} [C(B^2*N + C - k*B, C) / C(B^2*N + C, C)]
                                    * [C(B*N, k) / C(B^2*N, k*B)]
      - Stage 2 (combine privacy against selective-failure leakage):
          P_comb = max_{l >= B} N * [C(l, B) / C(B*N, B)] * 2^(-l)
      - Total union bound: P_sac + P_comb.

    Returns (log2(P_sac + P_comb), log2(P_sac), log2(P_comb)).
    """
    b = bucket_size
    n = batch_size
    c = b if check_open is None else check_open
    bn = b * n
    b2n = b * bn
    tot = b2n + c

    log2_denom_c = _log2_comb(tot, c)

    # Evaluate Stage 1 at small k, large k, and a logarithmic grid across [1, B*N].
    cand_k: set[int] = set(range(1, min(32, bn) + 1))
    cand_k.update(range(max(1, bn - 4), bn + 1))
    k_step = 32
    while k_step < bn:
        cand_k.add(k_step)
        k_step *= 2

    log2_p_sac = -math.inf
    for k in cand_k:
        rem = tot - k * b
        if rem < c:
            continue
        term1 = _log2_comb(rem, c) - log2_denom_c
        term2 = _log2_comb(bn, k) - _log2_comb(b2n, k * b)
        val = term1 + term2
        if val > log2_p_sac:
            log2_p_sac = val

    # Evaluate Stage 2: C(l, B) * 2^(-l) is unimodal with peak around l = 2*B.
    log2_n = math.log2(n)
    log2_denom_comb = _log2_comb(bn, b)
    log2_p_comb = -math.inf
    l_max = min(bn, 8 * b + 32)
    for l_val in range(b, l_max + 1):
        val = log2_n + _log2_comb(l_val, b) - log2_denom_comb - l_val
        if val > log2_p_comb:
            log2_p_comb = val

    peak = max(log2_p_sac, log2_p_comb)
    if peak == -math.inf:
        return -math.inf, log2_p_sac, log2_p_comb
    log2_union = peak + math.log2(
        2.0 ** (log2_p_sac - peak) + 2.0 ** (log2_p_comb - peak)
    )
    return log2_union, log2_p_sac, log2_p_comb


def derive_bucket_size(
    s: int,
    batch_size: int = DEFAULT_BATCH_SIZE,
    rule: str = "exact",
) -> BucketResult:
    """Derive TinyOT bucket size B from statistical security s and batch size N.

    Supported rules:
      - "exact" (default): smallest B >= 2 whose exact two-stage TinyOT
        cut-and-choose union bound P_sac + P_comb <= 2^(-s) (with C = B
        check openings). Gives B = 3 at (s=40, N=2^20) and B = 4 at
        (s=64, N=2^20).
      - "simple": conservative asymptotic bound (B - 1) * log2(N) >= s, i.e.,
        B = 1 + ceil(s / log2(N)). Gives B = 3 at (s=40, N=2^20) and B = 5 at
        (s=64, N=2^20) (or B = 4 for N >= 2^22).
    """
    if s <= 0:
        raise ValueError(f"statistical security s must be positive, got {s}")
    if batch_size < 2:
        raise ValueError(f"batch_size N must be >= 2, got {batch_size}")
    if rule not in ("exact", "simple"):
        raise ValueError(f"bucket_rule must be 'exact' or 'simple', got {rule!r}")

    if rule == "simple":
        b = 1 + math.ceil(s / math.log2(batch_size))
        log2_err, log2_sac, log2_comb = exact_tinyot_log2_error(b, batch_size)
        desc = (
            f"conservative simplified bound B = 1 + ceil(s / log2(N)) = "
            f"1 + ceil({s} / {math.log2(batch_size):.2f}) = {b}"
        )
        return BucketResult(
            bucket_size=b,
            rule=rule,
            rule_description=desc,
            s=s,
            batch_size=batch_size,
            log2_error=log2_err,
            log2_p_sac=log2_sac,
            log2_p_comb=log2_comb,
        )

    for b in range(2, 64):
        log2_err, log2_sac, log2_comb = exact_tinyot_log2_error(b, batch_size)
        if log2_err <= -float(s):
            desc = (
                f"exact two-stage TinyOT cut-and-choose bound "
                f"P_sac + P_comb <= 2^(-{s}) at N={batch_size} (C=B): "
                f"B = {b} (log2_err = {log2_err:.2f})"
            )
            return BucketResult(
                bucket_size=b,
                rule=rule,
                rule_description=desc,
                s=s,
                batch_size=batch_size,
                log2_error=log2_err,
                log2_p_sac=log2_sac,
                log2_p_comb=log2_comb,
            )

    raise ValueError(
        f"no bucket size B < 64 satisfied s={s} for batch_size={batch_size}"
    )


def bits_per_triple(
    bucket_size: int, cot_bits: float = DEFAULT_COT_BITS
) -> tuple[float, int, int]:
    """Communication per authenticated Boolean triple at n = 2 (both directions).

    Generalized from Appendix 8.1 of ePrint 2026/3084 (which writes out B = 3):
      - B^2 candidate triples per output triple; each candidate uses 3
        correlated OTs and sends 2 explicit bits per ordered pair of parties.
        At n = 2 (2 ordered pairs): 4*B^2 explicit bits and 6*B^2 COTs.
      - Stage 1 sacrifice (B buckets of size B) opens 2*B*(B - 1) bits
        (and checks B*(B - 1) bits against zero without opening).
      - Stage 2 combine (B survivors into 1) opens (B - 1) bits.
      - Each opened bit costs 2*(n - 1) = 2 bits total, giving
        4*B^2 - 2*B - 2 explicit bits for sacrifice + combine.

    Total bits/triple = (8 + 6 * cot_bits) * B^2 - 2*B - 2.
    Returns (total_bits, explicit_bits, cot_count).
    """
    b = bucket_size
    explicit_bits = 8 * b * b - 2 * b - 2
    cot_count = 6 * b * b
    total_bits = explicit_bits + cot_count * cot_bits
    return total_bits, explicit_bits, cot_count


def _derive_edabit_bytes(
    level: int,
    s: int,
    B: int,
    cot_bits: float = DEFAULT_COT_BITS,
) -> float:
    """Derive average two-party communication per edaBit (bytes, both directions).

    Implements the cut-and-choose edaBit + optimistic silent arithmetic-PCG
    daBit cost model (ePrint 2020/338 Figures 3-5 and ePrint 2019/207) at
    n = 2 across the four edaBit classes of Triptych Figure 7.
    """
    if level not in LEVELS:
        raise ValueError(
            f"unsupported ML-DSA level {level}; expected one of {sorted(LEVELS)}"
        )
    if s <= 0:
        raise ValueError(f"statistical security s must be positive, got {s}")
    if B < 2:
        raise ValueError(f"bucket size B must be >= 2, got {B}")
    if cot_bits < 0:
        raise ValueError(f"cot_bits must be non-negative, got {cot_bits}")

    p = LEVELS[level]
    eb = p.edabit_counts()
    u_bits, _, _ = bits_per_triple(B, cot_bits)
    gmw_and_bits = u_bits + 4.0  # TinyOT triple + 4 GMW opening bits at n = 2
    faulty_mult_bits = 8.0 + 6.0 * cot_bits  # un-bucketed triple (4 + 6*c_COT) + 4 GMW
    bin_in_bits = 1.0 + cot_bits  # 1 COT from authenticating peer + 1 masked bit

    classes = (
        # (expected_count, native_width, mod_bits, range_check_ands, extra_dabit)
        (eb["ry"], p.a, Q_BITS, 0, 0),
        (eb["rew_expected"], p.ae, Q_BITS, 0, 0),
        (eb["rw"], Q_BITS - 1, Q_BITS, Q_RANGE_CHECK_ANDS, 1),
        (eb["rs"], p.b - 1, p.b, p.b - 1, 1),
    )

    non_dabit_bits = 0.0
    total_dabits = 0.0
    for cnt, m_nat, mod_bits, rng_ands, extra_db in classes:
        input_bits = 2 * B * (m_nat * bin_in_bits + mod_bits)
        cut_and_choose_bits = 2 * (B - 1) * (
            max(0, m_nat - 1) * faulty_mult_bits + 2 * m_nat + 2 * mod_bits
        )
        global_add_bits = (m_nat + rng_ands) * gmw_and_bits
        non_dabit_bits += cnt * (input_bits + cut_and_choose_bits + global_add_bits)
        total_dabits += cnt * (2 * (B - 1) + 1 + extra_db)

    # Optimistic silent arithmetic-PCG daBit over F_{q^theta}, theta = ceil(s / a_q)
    theta = math.ceil(s / Q_BITS)
    dabit_bits = (
        2 * B * (Q_BITS + bin_in_bits)
        + (B - 1) * (2 * Q_BITS + 2.0)
        + (4 * theta + 2) * Q_BITS
        + gmw_and_bits
    )
    return (non_dabit_bits + total_dabits * dabit_bits) / 8.0 / eb["total"]


def edabit_bytes(
    level: int,
    s: int,
    B: int,
    cot_bits: float = DEFAULT_COT_BITS,
) -> float:
    """Average per-edaBit communication (bytes, both directions) at n = 2.

    Scales with the ML-DSA parameter set's edaBit width mix, statistical
    security s, cut-and-choose bucket size B, and correlated OT cost cot_bits.
    Returns ~1159.6 B (1160 B rounded) for (44, 64, 4, 0.2).
    """
    return _derive_edabit_bytes(level, s, B, cot_bits)


def break_even_edabit_bytes(
    level: int,
    s: int,
    ours_mb: float,
    *,
    cot_bits: float = DEFAULT_COT_BITS,
    batch_size: int = DEFAULT_BATCH_SIZE,
    bucket_rule: str = "exact",
) -> float:
    """Per-edaBit byte price at which Triptych's all-in offline MB equals ours_mb.

    A value <= 0 means ours_mb is already at or below Triptych's core offline
    cost even when edaBits are priced at 0 bytes.
    """
    if ours_mb < 0:
        raise ValueError(f"ours_mb must be non-negative, got {ours_mb}")
    base = compute_cost(
        level,
        s=s,
        cot_bits=cot_bits,
        batch_size=batch_size,
        bucket_rule=bucket_rule,
        charge_edabits=False,
    )
    core_bytes = base["offline"]["core_total_bytes"]
    edabit_count = base["offline"]["edabit_count"]
    return (ours_mb * 1e6 - core_bytes) / edabit_count


def compute_cost(
    level: int,
    s: int = 40,
    *,
    cot_bits: float = DEFAULT_COT_BITS,
    batch_size: int = DEFAULT_BATCH_SIZE,
    bucket_rule: str = "exact",
    charge_edabits: bool = False,
    edabit_bytes: float | None = None,
    our_offline_mb: float | None = None,
    accept: bool = True,
) -> dict[str, Any]:
    """Compute n = 2 offline and online communication for one Triptych attempt."""
    if level not in LEVELS:
        raise ValueError(f"unsupported ML-DSA level {level}; expected one of {sorted(LEVELS)}")
    if cot_bits < 0:
        raise ValueError(f"cot_bits must be non-negative, got {cot_bits}")
    if edabit_bytes is not None and edabit_bytes < 0:
        raise ValueError(f"edabit_bytes must be non-negative, got {edabit_bytes}")
    if our_offline_mb is not None and our_offline_mb < 0:
        raise ValueError(f"our_offline_mb must be non-negative, got {our_offline_mb}")

    p = LEVELS[level]
    n = PARTIES
    g = GARBLERS
    dmac_bits = 2 * s
    dmac_bytes = _ceil_div8(dmac_bits)
    label_bytes = _ceil_div8(LAMBDA_BITS)

    bucket = derive_bucket_size(s=s, batch_size=batch_size, rule=bucket_rule)
    u_bits, u_explicit_bits, u_cots = bits_per_triple(bucket.bucket_size, cot_bits)

    # --- Offline communication (ePrint 2026/3084, App. 8.1 & Fig. 11) ---
    n_triples = p.g1 + p.g2
    n_randbits = p.randbits

    # Prep: Boolean triples and random authenticated bits (1 COT per ordered pair)
    prep_triples_bytes = (n_triples * u_bits) / 8.0
    prep_randbits_bytes = (n_randbits * (n * g) * cot_bits) / 8.0
    prep_bytes = prep_triples_bytes + prep_randbits_bytes

    # Phase 1 = Open (Step 2: delta_w) + GMW (Step 3: C_pre)
    open_bytes = n * g * (_ceil_div8(p.nw * Q_BITS) + dmac_bytes)
    gmw_bytes = n * g * (_ceil_div8(2 * p.g1) + p.d1 * dmac_bytes)
    phase1_bytes = open_bytes + gmw_bytes

    # Phase 2 = Garble (Step 4: WRK garbling of C_post + offline shared inputs)
    cpost_inputs_bits = (p.nz + p.nw) * (p.b + 1)
    garble_open_bytes = n * g * (
        _ceil_div8(2 * p.g2)
        + 2 * dmac_bytes
        + _ceil_div8(2 * cpost_inputs_bits + 1)
    )
    garble_tables_and_labels_bytes = g * (
        4 * p.g2 * (1 + n * label_bytes) + cpost_inputs_bits * label_bytes
    )
    phase2_bytes = garble_open_bytes + garble_tables_and_labels_bytes

    core_offline_bytes = prep_bytes + phase1_bytes + phase2_bytes

    # Optional edaBit charging (excluded from paper's Table 6 by default)
    edabits = p.edabit_counts()
    derived_edabit_b = _derive_edabit_bytes(level, s, bucket.bucket_size, cot_bits)
    if edabit_bytes is None:
        unit_edabit_b = derived_edabit_b
        edabit_pricing = "derived"
    else:
        unit_edabit_b = float(edabit_bytes)
        edabit_pricing = "override"
    edabits_charged_bytes = edabits["total"] * unit_edabit_b if charge_edabits else 0.0
    total_offline_bytes = core_offline_bytes + edabits_charged_bytes

    # --- Online communication (ePrint 2026/3084, App. 8.1 & Fig. 8) ---
    # Round 1: both parties open w1 to each other
    r1_dir = _ceil_div8(p.nw * p.aw) + dmac_bytes
    # Round 2: both parties open (delta_H, epsilon) to each other
    r2_dir = _ceil_div8(cpost_inputs_bits) + dmac_bytes
    # Round 3: garbler P2 sends active public-input labels + encrypted z^2 || dig_2 to P1
    r3_p2_to_p1 = (
        cpost_inputs_bits * label_bytes
        + _ceil_div8(Q_BITS * p.nz)
        + dmac_bytes
    )
    # Round 4: evaluator P1 sends result string R_{2,o}^{r xor pi_o} and (if r=1) z to P2
    r4_p1_to_p2 = label_bytes + (_ceil_div8(p.a * p.nz) if accept else 0)

    per_round = [
        {
            "round": 1,
            "description": "Open w1",
            "p1_to_p2_bytes": r1_dir,
            "p2_to_p1_bytes": r1_dir,
            "total_bytes": 2 * r1_dir,
        },
        {
            "round": 2,
            "description": "Open (delta_H, epsilon)",
            "p1_to_p2_bytes": r2_dir,
            "p2_to_p1_bytes": r2_dir,
            "total_bytes": 2 * r2_dir,
        },
        {
            "round": 3,
            "description": "Public input labels + encrypted z share",
            "p1_to_p2_bytes": 0,
            "p2_to_p1_bytes": r3_p2_to_p1,
            "total_bytes": r3_p2_to_p1,
        },
        {
            "round": 4,
            "description": "Result string + z (r=1)" if accept else "Result string only (r=0)",
            "p1_to_p2_bytes": r4_p1_to_p2,
            "p2_to_p1_bytes": 0,
            "total_bytes": r4_p1_to_p2,
        },
    ]

    p1_sent = sum(r["p1_to_p2_bytes"] for r in per_round)
    p2_sent = sum(r["p2_to_p1_bytes"] for r in per_round)
    online_total = p1_sent + p2_sent

    return {
        "inputs": {
            "level": level,
            "nist_category": p.nist_category,
            "n_parties": n,
            "s": s,
            "lambda_bits": LAMBDA_BITS,
            "dmac_bits": dmac_bits,
            "cot_bits": cot_bits,
            "batch_size": batch_size,
            "bucket_rule": bucket_rule,
            "charge_edabits": charge_edabits,
            "edabit_bytes": unit_edabit_b if charge_edabits else 0.0,
            "edabit_pricing": edabit_pricing if charge_edabits else "excluded",
            "accept_r": 1 if accept else 0,
        },
        "circuit": {
            "nz": p.nz,
            "nw": p.nw,
            "a": p.a,
            "aw": p.aw,
            "aq": Q_BITS,
            "p": p.p,
            "b": p.b,
            "g1": p.g1,
            "d1": p.d1,
            "g2": p.g2,
            "triples": n_triples,
            "randbits": n_randbits,
            "expected_attempts": p.expected_attempts,
        },
        "bucketing": {
            "bucket_size": bucket.bucket_size,
            "rule": bucket.rule,
            "rule_description": bucket.rule_description,
            "log2_error": bucket.log2_error,
            "log2_p_sac": bucket.log2_p_sac,
            "log2_p_comb": bucket.log2_p_comb,
            "bits_per_triple": u_bits,
            "explicit_bits_per_triple": u_explicit_bits,
            "cots_per_triple": u_cots,
        },
        "offline": {
            "prep_triples_bytes": prep_triples_bytes,
            "prep_randbits_bytes": prep_randbits_bytes,
            "prep_bytes": prep_bytes,
            "open_bytes": open_bytes,
            "gmw_bytes": gmw_bytes,
            "phase1_bytes": phase1_bytes,
            "garble_bytes": phase2_bytes,
            "phase2_bytes": phase2_bytes,
            "core_total_bytes": core_offline_bytes,
            "core_total_mb": core_offline_bytes / 1e6,
            "edabit_count": edabits["total"],
            "edabit_breakdown": edabits,
            "edabit_unit_bytes": unit_edabit_b,
            "edabit_derived_bytes": derived_edabit_b,
            "edabits_bytes": edabits_charged_bytes,
            "total_bytes": total_offline_bytes,
            "total_mb": total_offline_bytes / 1e6,
            "expected_per_signature_mb": (total_offline_bytes / 1e6) * p.expected_attempts,
            "one_time_cot_setup_kb_excluded": ONE_TIME_COT_SETUP_KB_PER_PAIR * n * g,
            **(
                {
                    "our_offline_mb": float(our_offline_mb),
                    "break_even_edabit_bytes": (
                        float(our_offline_mb) * 1e6 - core_offline_bytes
                    )
                    / edabits["total"],
                }
                if our_offline_mb is not None
                else {}
            ),
        },
        "online": {
            "rounds": 4,
            "accept_r": 1 if accept else 0,
            "per_round": per_round,
            "p1_sent_bytes": p1_sent,
            "p2_sent_bytes": p2_sent,
            "larger_sender": "P2 (garbler)",
            "larger_sender_bytes": max(p1_sent, p2_sent),
            "total_bytes": online_total,
            "total_mb": online_total / 1e6,
            "expected_p1_per_signature_bytes": p1_sent * p.expected_attempts,
            "expected_p2_per_signature_bytes": p2_sent * p.expected_attempts,
        },
    }


def _fmt_bytes(val: float) -> str:
    return f"{round(val):,}"


def format_report(results: list[dict[str, Any]]) -> str:
    """Format a human-readable ASCII table report for one or more levels."""
    first = results[0]
    inp = first["inputs"]
    bkt = first["bucketing"]

    lines: list[str] = []
    lines.append(
        "Triptych (ePrint 2026/3084) Two-Party (n = 2) Communication Cost Model"
    )
    lines.append(
        f"Parameters: s = {inp['s']}, lambda = {inp['lambda_bits']}, "
        f"d_mac = {inp['dmac_bits']} b, c_COT = {inp['cot_bits']} b/COT, "
        f"N = {inp['batch_size']:,}, r = {inp['accept_r']}"
    )
    lines.append(
        f"Bucket rule ({bkt['rule']}): {bkt['rule_description']} "
        f"[bits/triple = {bkt['bits_per_triple']:.1f} "
        f"({bkt['explicit_bits_per_triple']} explicit + {bkt['cots_per_triple']} COTs)]"
    )
    if inp["charge_edabits"]:
        if inp.get("edabit_pricing") == "override":
            lines.append(
                f"edaBits: CHARGED at flat override {inp['edabit_bytes']:.1f} B/edaBit "
                f"(--edabit-bytes)"
            )
        else:
            lines.append(
                "edaBits: CHARGED at derived per-level rate "
                "(ePrint 2020/338 + 2019/207 silent-PCG; see B/edaBit column)"
            )
    else:
        lines.append(
            "edaBits: EXCLUDED (matching Table 6 scope of ePrint 2026/3084; "
            "use --charge-edabits to include)"
        )
    lines.append(
        f"One-time COT setup (excluded from per-attempt total): "
        f"{first['offline']['one_time_cot_setup_kb_excluded']:.1f} KB "
        f"({ONE_TIME_COT_SETUP_KB_PER_PAIR:.1f} KB per ordered pair)"
    )

    # Offline table
    lines.append("")
    lines.append("Offline communication per attempt (bytes, sum of both directions; MB = 10^6 B):")
    if inp["charge_edabits"]:
        hdr = (
            f"{'Level':<10} {'Prep':>11} {'Open':>9} {'GMW':>9} "
            f"{'Garble':>11} {'edaBits':>11} {'Total (B)':>12} {'Total (MB)':>10}"
        )
    else:
        hdr = (
            f"{'Level':<10} {'Prep':>11} {'Open':>9} {'GMW':>9} "
            f"{'Garble':>11} {'Total (B)':>12} {'Total (MB)':>10}"
        )
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for r in results:
        lv = f"ML-DSA-{r['inputs']['level']}"
        off = r["offline"]
        if inp["charge_edabits"]:
            lines.append(
                f"{lv:<10} {_fmt_bytes(off['prep_bytes']):>11} "
                f"{_fmt_bytes(off['open_bytes']):>9} "
                f"{_fmt_bytes(off['gmw_bytes']):>9} "
                f"{_fmt_bytes(off['garble_bytes']):>11} "
                f"{_fmt_bytes(off['edabits_bytes']):>11} "
                f"{_fmt_bytes(off['total_bytes']):>12} "
                f"{off['total_mb']:>10.3f}"
            )
        else:
            lines.append(
                f"{lv:<10} {_fmt_bytes(off['prep_bytes']):>11} "
                f"{_fmt_bytes(off['open_bytes']):>9} "
                f"{_fmt_bytes(off['gmw_bytes']):>9} "
                f"{_fmt_bytes(off['garble_bytes']):>11} "
                f"{_fmt_bytes(off['total_bytes']):>12} "
                f"{off['total_mb']:>10.3f}"
            )

    if inp["charge_edabits"]:
        lines.append("")
        lines.append("Expected edaBits per attempt (Fig. 7 & Table 4 of ePrint 2026/3084):")
        ehdr = (
            f"{'Level':<10} {'R_y':>8} {'R_ew (exp)':>12} {'R_w':>8} "
            f"{'R_S':>8} {'Total':>10} {'Avg width':>10} {'B/edaBit':>10}"
        )
        lines.append(ehdr)
        lines.append("-" * len(ehdr))
        for r in results:
            lv = f"ML-DSA-{r['inputs']['level']}"
            eb = r["offline"]["edabit_breakdown"]
            unit_b = r["offline"]["edabit_unit_bytes"]
            lines.append(
                f"{lv:<10} {eb['ry']:>8.0f} {eb['rew_expected']:>12.1f} "
                f"{eb['rw']:>8.0f} {eb['rs']:>8.0f} {eb['total']:>10.1f} "
                f"{eb['avg_width_bits']:>8.2f} b {unit_b:>10.1f}"
            )

    be_rows = [r for r in results if "break_even_edabit_bytes" in r["offline"]]
    if be_rows:
        lines.append("")
        lines.append(
            "Break-even edaBit price (bytes/edaBit where Triptych all-in equals target MB):"
        )
        bhdr = (
            f"{'Level':<10} {'Core (MB)':>10} {'Target (MB)':>12} "
            f"{'edaBits':>10} {'Derived (B)':>12} {'Break-even (B)':>15}"
        )
        lines.append(bhdr)
        lines.append("-" * len(bhdr))
        for r in be_rows:
            lv = f"ML-DSA-{r['inputs']['level']}"
            off = r["offline"]
            lines.append(
                f"{lv:<10} {off['core_total_mb']:>10.3f} {off['our_offline_mb']:>12.3f} "
                f"{off['edabit_count']:>10.1f} {off['edabit_derived_bytes']:>12.1f} "
                f"{off['break_even_edabit_bytes']:>15.1f}"
            )

    # Online table
    lines.append("")
    lines.append(
        f"Online communication per attempt (bytes, {first['online']['rounds']} rounds, "
        f"r = {inp['accept_r']}):"
    )
    ohdr = (
        f"{'Level':<10} {'R1 each':>9} {'R2 each':>9} {'R3 P2->P1':>11} "
        f"{'R4 P1->P2':>10} {'P1 sent':>9} {'P2 sent':>10} {'Total':>10} {'Rounds':>6}"
    )
    lines.append(ohdr)
    lines.append("-" * len(ohdr))
    for r in results:
        lv = f"ML-DSA-{r['inputs']['level']}"
        on = r["online"]
        pr = on["per_round"]
        lines.append(
            f"{lv:<10} {pr[0]['p1_to_p2_bytes']:>9,} {pr[1]['p1_to_p2_bytes']:>9,} "
            f"{pr[2]['p2_to_p1_bytes']:>11,} {pr[3]['p1_to_p2_bytes']:>10,} "
            f"{on['p1_sent_bytes']:>9,} {on['p2_sent_bytes']:>10,} "
            f"{on['total_bytes']:>10,} {on['rounds']:>6}"
        )

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Recompute two-party (n = 2) offline and online communication of "
            "Triptych threshold ML-DSA (IACR ePrint 2026/3084)."
        )
    )
    parser.add_argument(
        "--level",
        choices=["44", "65", "87", "all"],
        default="all",
        help="ML-DSA parameter set (default: all).",
    )
    parser.add_argument(
        "-s",
        "--stat-sec",
        type=int,
        default=40,
        help="Statistical security parameter s in bits, e.g. 40 or 64 (default: 40).",
    )
    parser.add_argument(
        "--cot-bits",
        type=float,
        default=DEFAULT_COT_BITS,
        help=f"Communication per correlated OT in bits (default: {DEFAULT_COT_BITS}).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=(
            "TinyOT cut-and-choose output batch size N "
            f"(default: {DEFAULT_BATCH_SIZE} = 2^20)."
        ),
    )
    parser.add_argument(
        "--bucket-rule",
        choices=["exact", "simple"],
        default="exact",
        help=(
            "Rule to derive TinyOT bucket size B from s and N: "
            "'exact' (two-stage combinatorial bound, default) or "
            "'simple' (1 + ceil(s / log2(N)))."
        ),
    )
    parser.add_argument(
        "--charge-edabits",
        action="store_true",
        help=(
            "Include per-attempt edaBit generation cost in offline total "
            "(off by default, matching Table 6 of ePrint 2026/3084)."
        ),
    )
    parser.add_argument(
        "--edabit-bytes",
        type=float,
        default=None,
        help=(
            "Override per-edaBit communication in bytes (both directions) with "
            "a flat price when --charge-edabits is set (default: derived from "
            "edabit_bytes(level, s, B, cot_bits))."
        ),
    )
    parser.add_argument(
        "--our-offline-mb",
        type=str,
        default=None,
        help=(
            "Target offline MB per attempt for computing the break-even "
            "per-edaBit price. Accepts a single float (e.g. 11.07), "
            "level=MB pairs (e.g. 44=11.07,65=16.01,87=18.59), or "
            "comma-separated values matching the selected levels."
        ),
    )
    parser.add_argument(
        "--reject",
        action="store_true",
        help="Model a rejected attempt (r = 0), where Round 4 omits z.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON instead of an ASCII table.",
    )
    return parser


def _parse_our_offline_mb(spec: str | None, levels: list[int]) -> dict[int, float]:
    if spec is None:
        return {}
    tokens = [tok.strip() for tok in spec.split(",") if tok.strip()]
    if not tokens:
        raise ValueError("--our-offline-mb must not be empty")
    out: dict[int, float] = {}
    if any("=" in tok for tok in tokens):
        for tok in tokens:
            if "=" not in tok:
                raise ValueError(
                    f"expected LEVEL=MB in --our-offline-mb, got {tok!r}"
                )
            lv_s, val_s = tok.split("=", 1)
            lv = int(lv_s.strip())
            if lv not in LEVELS:
                raise ValueError(
                    f"unsupported ML-DSA level {lv} in --our-offline-mb"
                )
            val = float(val_s.strip())
            if val < 0:
                raise ValueError(
                    f"offline MB must be non-negative in --our-offline-mb, got {val}"
                )
            out[lv] = val
        return out
    vals = [float(tok) for tok in tokens]
    for val in vals:
        if val < 0:
            raise ValueError(
                f"offline MB must be non-negative in --our-offline-mb, got {val}"
            )
    if len(vals) == 1:
        return {lv: vals[0] for lv in levels}
    if len(vals) == len(levels):
        return dict(zip(levels, vals))
    raise ValueError(
        f"--our-offline-mb expected 1 value, {len(levels)} values, or LEVEL=MB pairs; "
        f"got {len(vals)}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    levels = [44, 65, 87] if args.level == "all" else [int(args.level)]
    try:
        our_mb_map = _parse_our_offline_mb(args.our_offline_mb, levels)
    except ValueError as exc:
        parser.error(str(exc))

    results = [
        compute_cost(
            lv,
            s=args.stat_sec,
            cot_bits=args.cot_bits,
            batch_size=args.batch_size,
            bucket_rule=args.bucket_rule,
            charge_edabits=args.charge_edabits,
            edabit_bytes=args.edabit_bytes,
            our_offline_mb=our_mb_map.get(lv),
            accept=not args.reject,
        )
        for lv in levels
    ]

    if args.json:
        payload: Any = results[0] if len(results) == 1 else {"results": results}
        print(json.dumps(payload, indent=2))
    else:
        print(format_report(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
