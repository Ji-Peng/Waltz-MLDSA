"""Gate-level Boolean circuit generators for two-party ML-DSA preprocessing and keygen.

All circuits use only XOR, AND, and INV gates. Input bundles carry owner tags
("P0", "P1", "joint-random") and output bundles carry receiver tags
("P0", "P1", "both", "secret").
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

from builder import CONST_0, CONST_1, Circuit
from params import PARAMS, Q_BITS


# ----------------------------------------------------------------------
# Primitive arithmetic & comparison gadgets
# ----------------------------------------------------------------------


def build_add(
    c: Circuit,
    a: Sequence[int],
    b: Sequence[int],
    carry_in: int = CONST_0,
    need_carry_out: bool = False,
) -> Tuple[List[int], int]:
    """Unsigned ripple-carry adder: a + b + carry_in (little-endian).

    Uses constant-aware half/full adders so adding constant 0/1 bits uses the
    minimum number of AND gates.
    """
    width = len(a)
    assert len(b) == width
    out: List[int] = []
    carry = carry_in
    for i in range(width):
        ai, bi = a[i], b[i]
        p = c.xor(ai, bi)
        out.append(c.xor(p, carry))
        if i < width - 1 or need_carry_out:
            if carry == CONST_0:
                carry = c.and_(ai, bi)
            elif carry == CONST_1:
                carry = c.or_(ai, bi)
            elif bi == CONST_0:
                carry = c.and_(ai, carry)
            elif bi == CONST_1:
                carry = c.or_(ai, carry)
            elif ai == CONST_0:
                carry = c.and_(bi, carry)
            elif ai == CONST_1:
                carry = c.or_(bi, carry)
            else:
                # 1-AND full-adder carry: maj(ai, bi, carry) = ai ^ (p & (ai ^ carry))
                carry = c.xor(ai, c.and_(p, c.xor(ai, carry)))
    return out, carry


def build_sub(
    c: Circuit,
    a: Sequence[int],
    b: Sequence[int],
    borrow_in: int = CONST_0,
    need_borrow_out: bool = False,
) -> Tuple[List[int], int]:
    """Unsigned ripple-borrow subtractor: a - b - borrow_in (little-endian).

    Returns (diff_bits, borrow_out) where borrow_out = [a < b + borrow_in].
    """
    width = len(a)
    assert len(b) == width
    out: List[int] = []
    bo = borrow_in
    for i in range(width):
        ai, bi = a[i], b[i]
        p = c.xor(ai, bi)
        out.append(c.xor(p, bo))
        if i < width - 1 or need_borrow_out:
            if bo == CONST_0:
                bo = c.and_(c.inv(ai), bi)
            elif bo == CONST_1:
                bo = c.or_(c.inv(ai), bi)
            elif ai == CONST_0:
                bo = c.or_(bi, bo)
            elif ai == CONST_1:
                bo = c.and_(bi, bo)
            elif bi == CONST_0:
                bo = c.and_(c.inv(ai), bo)
            elif bi == CONST_1:
                bo = c.or_(c.inv(ai), bo)
            else:
                # 1-AND full-subtractor borrow: maj(~ai, bi, bo) = bi ^ ((~p) & (bi ^ bo))
                bo = c.xor(bi, c.and_(c.inv(p), c.xor(bi, bo)))
    return out, bo


def build_flag(c: Circuit, x: Sequence[int]) -> int:
    """Exact range flag [x >= q] for 23-bit unsigned x, q = 2^23 - 2^13 + 1.

    x >= q iff (x_13 & ... & x_22) & (x_0 | ... | x_12). Exactly 22 AND gates.
    """
    assert len(x) == Q_BITS
    hi_all_one = c.and_tree(x[13:23])  # 9 ANDs
    lo_any_one = c.or_tree(x[0:13])    # 12 ANDs
    return c.and_(hi_all_one, lo_any_one)  # 1 AND -> 22 ANDs total


def build_subq(c: Circuit, x: Sequence[int], xp: Sequence[int]) -> List[int]:
    """Modular subtraction (x - xp) mod q for canonical 23-bit x, xp in [0, q).

    Computes d = x - xp mod 2^23, bo = [x < xp], and outputs d + bo * q mod 2^23.
    Uses 23 + 22 = 45 AND gates.
    """
    assert len(x) == Q_BITS and len(xp) == Q_BITS
    d, bo = build_sub(c, x, xp, need_borrow_out=True)  # 23 ANDs
    # q = 2^23 - 2^13 + 1 has bits 0 and 13..22 set to 1, bits 1..12 set to 0.
    q_masked = [bo] + [CONST_0] * 12 + [bo] * 10
    res, _ = build_add(c, d, q_masked, need_carry_out=False)  # 22 ANDs
    return res


def build_addq(c: Circuit, x: Sequence[int], xp: Sequence[int]) -> List[int]:
    """Modular addition (x + xp) mod q for canonical 23-bit x, xp in [0, q).

    Computes 24-bit sum s = x + xp, overflow ov = [s >= q] via s + (2^13 - 1) >= 2^23,
    and outputs s + ov * (2^13 - 1) mod 2^23. Uses 23 + 22 + 22 = 67 AND gates.
    """
    assert len(x) == Q_BITS and len(xp) == Q_BITS
    s, s23 = build_add(c, x, xp, need_carry_out=True)  # 23 ANDs
    # Carry-out of s[0..22] + (2^13 - 1): bit 0 adds 1 -> carry_1 = s[0] (0 ANDs).
    carry = s[0]
    for i in range(1, 13):
        carry = c.or_(s[i], carry)  # 12 ANDs
    for i in range(13, Q_BITS):
        carry = c.and_(s[i], carry)  # 10 ANDs
    # Since x + xp <= 2q - 2 < 2^24 - 2^13, s23 and carry are never both 1.
    ov = c.xor(s23, carry)
    delta_masked = [ov] * 13 + [CONST_0] * 10
    res, _ = build_add(c, s, delta_masked, need_carry_out=False)  # 22 ANDs
    return res


def build_ge_const(c: Circuit, u: Sequence[int], k: int) -> int:
    """Exact comparison [u >= k] for unsigned wire vector u and integer constant k."""
    width = len(u)
    if k <= 0:
        return CONST_1
    if k >= (1 << width):
        return CONST_0
    # Strip trailing zero bits of k: they do not affect [u >= k].
    z = (k & -k).bit_length() - 1
    acc = u[z]
    for i in range(z + 1, width):
        if (k >> i) & 1:
            acc = c.and_(u[i], acc)
        else:
            acc = c.or_(u[i], acc)
    return acc


def build_le_const(c: Circuit, u: Sequence[int], k: int) -> int:
    """Exact comparison [u <= k] = NOT [u >= k + 1]."""
    return c.inv(build_ge_const(c, u, k + 1))


# ----------------------------------------------------------------------
# FIPS 204 Decompose and u = gamma2 - w0
# ----------------------------------------------------------------------


def build_decompose_u(
    c: Circuit, w: Sequence[int], gamma2: int, track_phases: bool = False
) -> Tuple[List[int], List[int]]:
    """FIPS 204 Decompose(w) with corner case, outputting (w1, u = gamma2 - w0).

    For w in [0, q):
      - gamma2 = 261888 (ML-DSA-65/87): 2*gamma2 = 2^9 * 1023 = 2^19 - 2^9.
        Outputs 4-bit w1 in [0, 15] and 19-bit u in [0, 2*gamma2].
        Uses 22 ANDs (Decompose core) + 18 ANDs (u) = 40 ANDs.
      - gamma2 = 95232 (ML-DSA-44): 2*gamma2 = 2^11 * 93.
        Outputs 6-bit w1 in [0, 43] and 18-bit u in [0, 2*gamma2].
        Uses 53 ANDs (Decompose core) + 17 ANDs (u) = 70 ANDs.
    """
    assert len(w) == Q_BITS
    if gamma2 == 261888:
        return _build_decompose_u_261888(c, w, track_phases=track_phases)
    if gamma2 == 95232:
        return _build_decompose_u_95232(c, w, track_phases=track_phases)
    raise ValueError(f"Unsupported gamma2={gamma2}")


def _build_decompose_u_261888(
    c: Circuit, w: Sequence[int], track_phases: bool = False
) -> Tuple[List[int], List[int]]:
    # w = 2^19 * h + 2^9 * m + w_lo = (2^19 - 2^9) * h + (2^9 * (m + h) + w_lo)
    # where h = w[19..22] (4 bits), m = w[9..18] (10 bits), w_lo = w[0..8] (9 bits).
    # Let c9 = [w_lo >= 257] and s' = m + h + c9 in [0, 1039].
    # Then R = 2^9 * (m + h) + w_lo > 261888 iff s' >= 512, so c = s'[9] ^ s'[10]
    # costs 0 ANDs. Corner case q1 == 16 is the 4-bit carry-out ov of h + c.
    if track_phases:
        c.start_phase("decompose")
    w_lo = list(w[0:9])
    m = list(w[9:19])
    h = list(w[19:23])

    c9 = c.and_(w_lo[8], c.or_tree(w_lo[0:8]))  # 1 + 7 = 8 ANDs ([w_lo >= 257])
    s_p, s_p10 = build_add(
        c, m, h + [CONST_0] * 6, carry_in=c9, need_carry_out=True
    )  # 10 ANDs
    # s' <= 1039 < 1536, so s_p[9] and s_p10 are never both 1.
    c_bit = c.xor(s_p[9], s_p10)  # 0 ANDs
    w1, ov = build_add(
        c, h, [c_bit, CONST_0, CONST_0, CONST_0], need_carry_out=True
    )  # 4 ANDs -> 22 ANDs total
    if track_phases:
        c.end_phase()
        c.start_phase("u_from_w0")

    # Lower 9 bits: (~w_lo) + 257 + ov (9 ANDs, carry k9 = [w_lo <= 256 + ov]).
    inv_wlo = [c.inv(b) for b in w_lo]
    const_257 = [CONST_1] + [CONST_0] * 7 + [CONST_1]
    u_lo, k9 = build_add(c, inv_wlo, const_257, carry_in=ov, need_carry_out=True)  # 9 ANDs
    # Since k9 = [w_lo <= 256 + ov] and c9 = [w_lo >= 257], k9 + c9 is never 0,
    # so k9 + c9 = 1 + (k9 & c9) = 1 + ~(k9 ^ c9).
    # Upper 10 bits: 510 - (s' - c9) - c_bit + k9 = (~s') + (512 - c_bit) + ~(k9 ^ c9) (mod 2^10).
    k9_adj = c.inv(c.xor(k9, c9))
    inv_sp = [c.inv(b) for b in s_p]
    const_512_minus_c = [c_bit] * 9 + [c.inv(c_bit)]
    u_hi, _ = build_add(c, inv_sp, const_512_minus_c, carry_in=k9_adj, need_carry_out=False)  # 9 ANDs
    if track_phases:
        c.end_phase()
    return w1, u_lo + u_hi


def _half_adder(c: Circuit, x: int, y: int) -> Tuple[int, int]:
    """1-AND half adder returning (sum, carry)."""
    return c.xor(x, y), c.and_(x, y)


def _full_adder(c: Circuit, x: int, y: int, z: int) -> Tuple[int, int]:
    """1-AND full adder returning (sum, carry)."""
    p = c.xor(x, y)
    s = c.xor(p, z)
    if z == CONST_0:
        co = c.and_(x, y)
    elif z == CONST_1:
        co = c.or_(x, y)
    else:
        co = c.xor(x, c.and_(p, c.xor(x, z)))
    return s, co


def _build_decompose_u_95232(
    c: Circuit, w: Sequence[int], track_phases: bool = False
) -> Tuple[List[int], List[int]]:
    # 2*gamma2 = 2^11 * 93, gamma2 = 2^11 * 46 + 1024, 93 = 3 * 31.
    # Shift w' = w + gamma2 - 1 = 2^11 * A + w'_lo, where
    #   w'_lo = (w_lo + 1023) mod 2^11, c_lo = [w_lo >= 1025],
    #   A = w_hi + 46 + c_lo in [46, 4139].
    # Splitting w_hi = 1024*w_2 + 32*w_1 + w_0 (2, 5, 5 bits) and using
    # 1024 = 11*93 + 1 and 32 = 31 + 1, 46 = 31 + 15:
    #   A = 93 * (11*w_2) + 31 * (w_1 + 1) + T, where T = w_0 + w_1 + w_2 + c_lo + 15 in [15, 81].
    # Using T' = T + 1 in [16, 82] makes c1 = [T >= 31] = [T' >= 32] = T'[6] ^ T'[5] (0 ANDs)
    # and c2 = [T >= 62] = [T' >= 63] = T'[6] ^ AND(T'[0:6]) (5 ANDs).
    # Then (w_1 + 1 + c1 + c2) / 3 is reduced in base 4 (4 = 3 + 1), giving
    # q1 = 11*w_2 + q_S in [0, 44], ov = [q1 == 44], and r_hi = (T - 31*(c31 - r3)) mod 128.
    # Total: 53 ANDs (decompose) + 17 ANDs (u_from_w0) = 70 ANDs.
    if track_phases:
        c.start_phase("decompose")
    w_lo = list(w[0:11])
    w_0 = list(w[11:16])
    w_1 = list(w[16:21])
    w_2 = list(w[21:23])

    # 1. w'_lo, c_lo = w_lo + 1023 (10 ANDs)
    w_lo_p, c_lo = build_add(
        c, w_lo, [CONST_1] * 10 + [CONST_0], need_carry_out=True
    )

    # 2. Column-optimal 7-bit T' = w_0 + w_1 + w_2 + c_lo + 16 in [16, 82] (11 ANDs)
    p0, k1a = _full_adder(c, w_0[0], w_1[0], w_2[0])
    tp0, k1b = _half_adder(c, p0, c_lo)
    p1, k2a = _full_adder(c, w_0[1], w_1[1], w_2[1])
    tp1, k2b = _full_adder(c, p1, k1a, k1b)
    p2, k3a = _full_adder(c, w_0[2], w_1[2], k2a)
    tp2, k3b = _half_adder(c, p2, k2b)
    p3, k4a = _full_adder(c, w_0[3], w_1[3], k3a)
    tp3, k4b = _half_adder(c, p3, k3b)
    p4, k5a = _full_adder(c, w_0[4], w_1[4], CONST_1)
    tp4, k5b = _full_adder(c, p4, k4a, k4b)
    tp5, tp6 = _half_adder(c, k5a, k5b)
    tp = [tp0, tp1, tp2, tp3, tp4, tp5, tp6]

    # 3. Quotient c31 = floor(T / 31) in {0, 1, 2} from T' = T + 1 (5 ANDs)
    # Since T' <= 82 < 96, tp6 and tp5 are never both 1.
    c1 = c.xor(tp6, tp5)  # [T' >= 32] = [T >= 31], 0 ANDs
    c2 = c.xor(tp6, c.and_tree(tp[0:6]))  # [T' >= 63] = [T >= 62], 5 ANDs
    c31_0 = c.xor(c1, c2)
    c31_1 = c2

    # 4. Base-4 digit sum s0_raw = y4 + (2*y3 + y2) + (2*y1 + y0) + c31 in [0, 9] (5 ANDs)
    y0, y1, y2, y3, y4 = w_1
    sp0, m1a = _full_adder(c, y0, y2, y4)
    sr0, m1b = _half_adder(c, sp0, c31_0)
    sp1, m2a = _full_adder(c, y1, y3, c31_1)
    sr1, m2b = _full_adder(c, sp1, m1a, m1b)
    sr2, sr3 = _half_adder(c, m2a, m2b)

    # 5. Optimal 3-AND divmod(s0_raw + 1, 3) on s0_raw in [0, 9] -> (c3 in [0, 3], r3 in [0, 2])
    nx13 = c.inv(c.xor(sr1, sr3))
    g1 = c.and_(c.inv(c.xor(sr2, sr3)), nx13)  # [s0_raw in {0, 1}]
    g2 = c.and_(c.xor(nx13, g1), c.inv(sr0))   # [s0_raw == 4]
    sr012 = c.xor(c.xor(sr0, sr1), sr2)
    g3 = c.and_(c.xor(c.inv(c.xor(sr0, sr3)), g2), c.xor(sr012, g2))
    c3_0 = c.inv(c.xor(c.xor(sr2, g1), g2))
    c3_1 = c.xor(c.xor(sr2, sr3), g2)
    r3_0 = c.xor(c.xor(c.xor(sr0, sr2), g1), g2)
    r3_1 = c.xor(sr012, g3)

    # 6. Remainder r_hi = A mod 93 = (T' - (-31 * (r3 - c31)) - 1) mod 128 (9 ANDs)
    # Signed difference ep = r3 - c31 in {-2, -1, 0, 1, 2} (2 ANDs)
    ep0 = c.xor(r3_0, c31_0)
    eb1 = c.and_(c.inv(r3_0), c31_0)
    ep1_p = c.xor(r3_1, c31_1)
    ep1 = c.xor(ep1_p, eb1)
    ep2 = c.xor(c31_1, c.and_(c.inv(ep1_p), c.xor(c31_1, eb1)))
    # neg_m = (-31 * ep) mod 128 (1 AND for bit 6 = [ep > 0])
    nm6 = c.xor(ep2, c.or_(ep0, ep1))
    neg_m = [ep0, ep1, ep2, ep2, ep2, c.xor(ep0, ep2), nm6]
    r_hi, _ = build_sub(c, tp, neg_m, borrow_in=CONST_1, need_borrow_out=False)  # 6 ANDs

    # 7. Quotient q1 = 11*w_2 + 5*y4 + (2*y3 + y2) + c3 in [0, 44] and ov = [q1 == 44] (10 ANDs)
    # First q_S = 5*y4 + (2*y3 + y2) + c3 in [0, 11] (3 ANDs)
    qs0, qm1 = _full_adder(c, y4, y2, c3_0)
    qs1, qm2 = _full_adder(c, y3, c3_1, qm1)
    qs2, qs3 = _half_adder(c, y4, qm2)
    # Add 11*w_2 = w_2 + 2*w_2 + 8*w_2 to q_S (6 ANDs), exploiting w2_0 + (w2_0 & qs0)
    # and qs3 & qs2 == 0 (since q_S <= 11).
    w2_0, w2_1 = w_2
    q0, qc1 = _half_adder(c, w2_0, qs0)
    q1_b, qc2 = _full_adder(c, c.xor(w2_0, qc1), w2_1, qs1)
    qp2, qk3a = _full_adder(c, w2_1, qc1, qc2)
    q2, qk3b = _half_adder(c, qp2, qs2)
    q3, qc4 = _full_adder(c, w2_0, c.xor(qs3, qk3b), qk3a)
    q4, q5 = _half_adder(c, w2_1, qc4)
    # 1-AND corner flag ov = [w_2 == 3 and q_S == 11]: when w2_1 = 1, qc4^q5 = 0 and
    # qc1^qc2^qk3a = qc1&qc2; when w2_1 = 0, the product vanishes identically.
    t_45 = c.xor(qc4, q5)
    ov = c.and_(c.xor(c.xor(c.xor(qc1, qc2), qk3a), t_45), c.xor(qs3, t_45))
    # Zeroing 44 (0b101100) when ov = 1 only flips bits 5, 3, 2 (0 ANDs).
    w1 = [q0, q1_b, c.xor(q2, ov), c.xor(q3, ov), q4, c.xor(q5, ov)]
    if track_phases:
        c.end_phase()
        c.start_phase("u_from_w0")

    # u = 2^11 * (92 - r_hi) + (~w'_lo) + ov
    # Lower 11 bits: (~w'_lo) + ov with carry c11 (11 ANDs).
    inv_wlo_p = [c.inv(b) for b in w_lo_p]
    u_lo, c11 = build_add(
        c, inv_wlo_p, [ov] + [CONST_0] * 10, need_carry_out=True
    )  # 11 ANDs
    # Upper 7 bits: 92 - r_hi + c11 = 93 + (~r_hi) + c11 mod 128 (6 ANDs).
    inv_rhi = [c.inv(b) for b in r_hi]
    const_93 = [c.const((93 >> i) & 1) for i in range(7)]
    u_hi, _ = build_add(c, inv_rhi, const_93, carry_in=c11, need_carry_out=False)  # 6 ANDs
    if track_phases:
        c.end_phase()
    return w1, u_lo + u_hi


# ----------------------------------------------------------------------
# Threshold, direction, mask addition, and gate-input decomposition
# ----------------------------------------------------------------------


def _build_ge_var_lsb(c: Circuit, v: Sequence[int], k_odd: int, lsb_sub: int) -> int:
    """Exact comparison [v >= k_odd - lsb_sub] for odd constant k_odd and 1-bit lsb_sub.

    Since k_odd is odd, k_odd - lsb_sub differs from k_odd only at bit 0 (which is
    ~lsb_sub). Groups consecutive equal bits of k_odd into balanced AND/OR trees
    to keep multiplicative depth small while using exactly len(v) AND gates.
    """
    m = len(v)
    assert k_odd & 1 == 1 and 1 <= k_odd < (1 << m)
    # Bit 0: [v[0] >= ~lsb_sub] = v[0] | lsb_sub
    acc = c.or_(v[0], lsb_sub)
    i = 1
    while i < m:
        bit = (k_odd >> i) & 1
        j = i + 1
        while j < m and ((k_odd >> j) & 1) == bit:
            j += 1
        run = [acc] + list(v[i:j])
        acc = c.and_tree(run) if bit else c.or_tree(run)
        i = j
    return acc


def build_cases(c: Circuit, u: Sequence[int], gamma: int, beta: int) -> Tuple[int, int]:
    """Compute hi = [u >= 2*gamma - 2*beta] and lo = [u <= 2*beta] for u in [0, 2*gamma].

    Exploits the fact that 2*gamma is a multiple of 2^m where m = (2*beta).bit_length():
      - Both bounds share the same low-m-bit comparison after polarity folding
        v[j] = u[j] ^ msb (^ pivot_bit for 2*gamma < 2^width).
      - Upper prefix bits matching 0 (for lo) and H - 1 / H (for hi) are tested
        jointly via adjacent-bit equalities rather than two separate comparators.
    """
    width = len(u)
    two_g = 2 * gamma
    two_b = 2 * beta
    m = two_b.bit_length()
    k_odd = two_b + 1
    if two_b <= 0 or m >= width or (two_g & ((1 << m) - 1)) != 0:
        hi = build_ge_const(c, u, two_g - two_b)
        lo = build_le_const(c, u, two_b)
        return hi, lo

    msb = u[width - 1]
    if two_g == (1 << width):
        # z-gate: H = 2^(width - m), so upper bits are all-0 (lo) or all-1 (hi).
        eq_pairs = [c.inv(c.xor(u[i], u[i + 1])) for i in range(m, width - 1)]
        eq_hi = c.and_tree(eq_pairs)
        v = [c.xor(u[j], msb) for j in range(m)]
        ge_low = _build_ge_var_lsb(c, v, k_odd, msb)
        active = c.and_(eq_hi, c.inv(ge_low))
        hi = c.and_(active, msb)
        lo = c.xor(active, hi)
        return hi, lo

    h_val = two_g >> m
    if two_g < (1 << width) and ((h_val >> (width - 1 - m)) & 1) == 1:
        # w-gate: u <= H * 2^m. Let p = m + ctz(H) be the lowest set bit of H.
        # On [0, 2*gamma], upper patterns for lo (0), hi below 2*gamma (H - 1),
        # and hi at u = 2*gamma (H, with u[0:p] == 0) all satisfy:
        #   - u[i] == 0 for i > p with bit i of 2*gamma equal to 0,
        #   - all remaining bits in u[p+1:width] and (u[m:p] ^ u[p]) equal to msb.
        t = (h_val & -h_val).bit_length() - 1
        p = m + t
        piv = u[p]
        eq_wires: List[int] = [c.xor(u[j], piv) for j in range(m, p)]
        zero_wires: List[int] = []
        for i in range(p + 1, width):
            if (h_val >> (i - m)) & 1:
                eq_wires.append(u[i])
            else:
                zero_wires.append(c.inv(u[i]))
        eq_pairs = [c.inv(c.xor(eq_wires[i], eq_wires[i + 1])) for i in range(len(eq_wires) - 1)]
        pref = c.and_tree(eq_pairs + zero_wires)
        fold = c.xor(msb, piv)
        v = [c.xor(u[j], fold) for j in range(m)]
        ge_low = _build_ge_var_lsb(c, v, k_odd, msb)
        matched = c.and_(pref, c.inv(ge_low))
        hi = c.and_(matched, msb)
        lo = c.and_(c.xor(matched, hi), c.inv(piv))
        return hi, lo

    hi = build_ge_const(c, u, two_g - two_b)
    lo = build_le_const(c, u, two_b)
    return hi, lo


def build_thr_dir(
    c: Circuit,
    u: Sequence[int],
    hi: int,
    lo: int,
    gamma: int,
    beta: int,
    n: int,
) -> Tuple[List[int], int]:
    """Compute (n-1)-bit thr and 1-bit dir from u and exclusive flags (hi, lo).

    Uses exactly 2*(n - 1) - 1 AND gates.
    """
    m = n - 1
    d_table = 1 << m
    c_hi = (2 * gamma) % d_table
    c_lo = (2 * beta + 1) % d_table
    c_wires: List[int] = []
    for j in range(m):
        bh = (c_hi >> j) & 1
        bl = (c_lo >> j) & 1
        if bh and bl:
            c_wires.append(c.xor(hi, lo))
        elif bh:
            c_wires.append(hi)
        elif bl:
            c_wires.append(lo)
        else:
            c_wires.append(CONST_0)

    diff, _ = build_sub(c, c_wires, u[0:m], need_borrow_out=False)  # n - 2 ANDs
    active = c.xor(hi, lo)
    thr = [c.and_(active, diff[j]) for j in range(m)]  # n - 1 ANDs
    dir_bit = c.inv(hi)
    return thr, dir_bit


def build_alpha_k(
    c: Circuit,
    r0: Sequence[int],
    r1: Sequence[int],
    thr: Sequence[int],
    dir_bit: int,
    n: int,
) -> Tuple[List[int], int]:
    """Compute alpha = (r0 + r1 + thr) mod 2^n and K = alpha[n-1] ^ dir.

    Uses exactly 2*(n - 1) AND gates.
    """
    assert len(r0) == n and len(r1) == n and len(thr) == n - 1
    r_sum, _ = build_add(c, r0, r1, need_carry_out=False)  # n - 1 ANDs
    alpha, _ = build_add(c, r_sum, list(thr) + [CONST_0], need_carry_out=False)  # n - 1 ANDs
    k_bit = c.xor(alpha[n - 1], dir_bit)
    return alpha, k_bit


def build_one_hot(c: Circuit, bits: Sequence[int]) -> List[int]:
    """Build a 2^b one-hot indicator vector from b input bits in 2^b - b - 1 ANDs."""
    b = len(bits)
    if b == 0:
        return [CONST_1]
    if b == 1:
        return [c.inv(bits[0]), bits[0]]
    prev = build_one_hot(c, bits[:-1])
    x = bits[-1]
    hi = [c.and_(p, x) for p in prev[:-1]]  # 2^(b-1) - 1 ANDs
    hi.append(c.xor_all([x] + hi))          # 0 ANDs (since XOR of prev is 1)
    lo = [c.xor(p, h) for p, h in zip(prev, hi)]  # 0 ANDs
    return lo + hi


def build_gate_inputs(
    c: Circuit, alpha_low: Sequence[int], l_lo: int
) -> Tuple[List[int], List[int], List[int], List[int]]:
    """Compute one-hot vectors (E, U) and suffix-XOR vectors (T_hi, T_lo).

    Uses 11 + 11 = 22 ANDs for l_lo = 16 and 11 + 26 = 37 ANDs for l_lo = 32.
    """
    lo_bits = 4 if l_lo == 16 else 5
    assert len(alpha_low) == lo_bits + 4
    e_vec = build_one_hot(c, alpha_low[lo_bits:])  # 11 ANDs
    u_vec = build_one_hot(c, alpha_low[:lo_bits])  # 11 or 26 ANDs
    t_hi = [c.xor_all(e_vec[i + 1 :]) for i in range(16)]
    t_lo = [c.xor_all(u_vec[j + 1 :]) for j in range(l_lo)]
    return e_vec, u_vec, t_hi, t_lo


def build_feq_256(c: Circuit, x0: Sequence[int], x1: Sequence[int]) -> int:
    """256-bit equality test [x0 == x1] using 255 AND gates."""
    assert len(x0) == 256 and len(x1) == 256
    eq_bits = [c.inv(c.xor(a, b)) for a, b in zip(x0, x1)]
    return c.and_tree(eq_bits)


# ----------------------------------------------------------------------
# Standalone sub-circuit factories
# ----------------------------------------------------------------------


def make_flag_circuit() -> Circuit:
    c = Circuit("flag_23")
    x = c.add_input("x", Q_BITS, "P1")
    c.start_phase("flag")
    f = build_flag(c, x)
    c.end_phase()
    c.add_output("flag", [f], "both")
    return c


def make_subq_circuit() -> Circuit:
    c = Circuit("subq_23")
    x = c.add_input("x", Q_BITS, "P0")
    xp = c.add_input("xp", Q_BITS, "P1")
    c.start_phase("subq")
    res = build_subq(c, x, xp)
    c.end_phase()
    c.add_output("diff_mod_q", res, "secret")
    return c


def make_addq_circuit() -> Circuit:
    c = Circuit("addq_23")
    x = c.add_input("x", Q_BITS, "P0")
    xp = c.add_input("xp", Q_BITS, "P1")
    c.start_phase("addq")
    res = build_addq(c, x, xp)
    c.end_phase()
    c.add_output("sum_mod_q", res, "secret")
    return c


def make_add_mod_2n_circuit(level: int) -> Circuit:
    p = PARAMS[level]
    c = Circuit(f"add_mod_2n_l{level}")
    x = c.add_input("x", p.n, "P0")
    y = c.add_input("y", p.n, "P0")
    c.start_phase("add_mod_2n")
    res, _ = build_add(c, x, y, need_carry_out=False)
    c.end_phase()
    c.add_output("sum", res, "secret")
    return c


def make_feq_circuit() -> Circuit:
    c = Circuit("feq_256")
    x0 = c.add_input("x0", 256, "P0")
    x1 = c.add_input("x1", 256, "P1")
    c.start_phase("feq")
    eq = build_feq_256(c, x0, x1)
    c.end_phase()
    c.add_output("equal", [eq], "both")
    return c


def make_decompose_circuit(level: int) -> Circuit:
    p = PARAMS[level]
    c = Circuit(f"decompose_u_l{level}")
    w = c.add_input("w", Q_BITS, "P0")
    w1, u = build_decompose_u(c, w, p.gamma2, track_phases=True)
    c.add_output("w1", w1, "secret")
    c.add_output("u", u, "secret")
    return c


def make_cases_circuit(level: int, kind: str) -> Circuit:
    p = PARAMS[level]
    if kind == "z":
        width, gamma = p.a, p.gamma1
    elif kind == "w":
        width, gamma = p.w0_bits, p.gamma2
    else:
        raise ValueError(f"Unknown kind {kind!r}")
    c = Circuit(f"cases_{kind}_l{level}")
    u = c.add_input("u", width, "joint-random")
    c.start_phase("cases")
    hi, lo = build_cases(c, u, gamma, p.beta)
    c.end_phase()
    c.add_output("hi", [hi], "secret")
    c.add_output("lo", [lo], "secret")
    return c


def make_thr_dir_circuit(level: int, kind: str) -> Circuit:
    p = PARAMS[level]
    if kind == "z":
        width, gamma = p.a, p.gamma1
    elif kind == "w":
        width, gamma = p.w0_bits, p.gamma2
    else:
        raise ValueError(f"Unknown kind {kind!r}")
    c = Circuit(f"thr_dir_{kind}_l{level}")
    u = c.add_input("u", width, "joint-random")
    hi = c.add_input("hi", 1, "joint-random")[0]
    lo = c.add_input("lo", 1, "joint-random")[0]
    c.start_phase("thr")
    thr, dir_bit = build_thr_dir(c, u, hi, lo, gamma, p.beta, p.n)
    c.end_phase()
    c.add_output("thr", thr, "secret")
    c.add_output("dir", [dir_bit], "secret")
    return c


def make_alpha_k_circuit(level: int) -> Circuit:
    p = PARAMS[level]
    c = Circuit(f"alpha_k_l{level}")
    r0 = c.add_input("r0", p.n, "P0")
    r1 = c.add_input("r1", p.n, "P1")
    thr = c.add_input("thr", p.n - 1, "joint-random")
    dir_bit = c.add_input("dir", 1, "joint-random")[0]
    c.start_phase("alpha")
    alpha, k_bit = build_alpha_k(c, r0, r1, thr, dir_bit, p.n)
    c.end_phase()
    c.add_output("alpha", alpha, "secret")
    c.add_output("K", [k_bit], "secret")
    return c


def make_gate_inputs_circuit(level: int) -> Circuit:
    p = PARAMS[level]
    c = Circuit(f"gate_inputs_l{level}")
    alpha_low = c.add_input("alpha_low", p.n - 1, "joint-random")
    c.start_phase("one_hot")
    e_vec, u_vec, t_hi, t_lo = build_gate_inputs(c, alpha_low, p.l_lo)
    c.end_phase()
    c.add_output("E", e_vec, "secret")
    c.add_output("U", u_vec, "secret")
    c.add_output("T_hi", t_hi, "secret")
    c.add_output("T_lo", t_lo, "secret")
    return c


# ----------------------------------------------------------------------
# Full per-coefficient preprocessing circuits (z-coeff and w-coeff)
# ----------------------------------------------------------------------


def make_z_coeff_circuit(level: int, include_gate_inputs: bool = True) -> Circuit:
    """Full per-coefficient z-gate preprocessing circuit.

    Inputs:
      - ubar (a bits, joint-random): random nonce bits; y = ubar - (gamma1 - 1)
      - R (23 bits, P1): P1's additive nonce share mod q
      - r0 (n bits, P0): P0's mask share mod 2^n
      - r1 (n bits, P1): P1's mask share mod 2^n
    Outputs:
      - flag_R (1 bit, both): exact range check [R >= q]
      - y0 (23 bits, P0): SUBQ(ubar, R)
      - K (1 bit, secret): table polarity bit
      - E (16 bits, secret), T_hi (16 bits, secret), T_lo (l_lo bits, secret)
        (if include_gate_inputs is True; otherwise alpha[0..n-2] is output)
    """
    p = PARAMS[level]
    suffix = "" if include_gate_inputs else "_nogate"
    c = Circuit(f"z_coeff{suffix}_l{level}")
    ubar = c.add_input("ubar", p.a, "joint-random")
    r_share = c.add_input("R", Q_BITS, "P1")
    r0 = c.add_input("r0", p.n, "P0")
    r1 = c.add_input("r1", p.n, "P1")

    # Range flag on P1's private Z_q input R (same wires as SUBQ)
    c.start_phase("flag")
    flag_r = build_flag(c, r_share)
    c.end_phase()

    # Share conversion y0 = SUBQ(ubar, R)
    c.start_phase("subq")
    ubar_23 = list(ubar) + [CONST_0] * (Q_BITS - p.a)
    y0 = build_subq(c, ubar_23, r_share)
    c.end_phase()

    # u = gamma1 - y = bitwise complement of ubar (0 ANDs)
    u = [c.inv(b) for b in ubar]

    c.start_phase("cases")
    hi, lo = build_cases(c, u, p.gamma1, p.beta)
    c.end_phase()

    c.start_phase("thr")
    thr, dir_bit = build_thr_dir(c, u, hi, lo, p.gamma1, p.beta, p.n)
    c.end_phase()

    c.start_phase("alpha")
    alpha, k_bit = build_alpha_k(c, r0, r1, thr, dir_bit, p.n)
    c.end_phase()

    c.add_output("flag_R", [flag_r], "both")
    c.add_output("y0", y0, "P0")
    c.add_output("K", [k_bit], "secret")

    if include_gate_inputs:
        c.start_phase("one_hot")
        e_vec, _u_vec, t_hi, t_lo = build_gate_inputs(c, alpha[: p.n - 1], p.l_lo)
        c.end_phase()
        c.add_output("E", e_vec, "secret")
        c.add_output("T_hi", t_hi, "secret")
        c.add_output("T_lo", t_lo, "secret")
    else:
        c.add_output("alpha_low", alpha[: p.n - 1], "secret")
    return c


def make_w_coeff_circuit(level: int, include_gate_inputs: bool = True) -> Circuit:
    """Full per-coefficient w-gate preprocessing circuit.

    Inputs:
      - w0_share (23 bits, P0): P0's share w^0 = (A y^0) mod q
      - n1_share (23 bits, P1): P1's negated share n^1 = (-A y^1) mod q
      - r0 (n bits, P0): P0's mask share mod 2^n
      - r1 (n bits, P1): P1's mask share mod 2^n
    Outputs:
      - flag_w0 (1 bit, both): exact range check [w^0 >= q]
      - flag_n1 (1 bit, both): exact range check [n^1 >= q]
      - w1 (b_w bits, secret): HighBits(w)
      - K (1 bit, secret): table polarity bit
      - E, T_hi, T_lo (if include_gate_inputs is True; else alpha_low)
    """
    p = PARAMS[level]
    suffix = "" if include_gate_inputs else "_nogate"
    c = Circuit(f"w_coeff{suffix}_l{level}")
    w0_share = c.add_input("w0_share", Q_BITS, "P0")
    n1_share = c.add_input("n1_share", Q_BITS, "P1")
    r0 = c.add_input("r0", p.n, "P0")
    r1 = c.add_input("r1", p.n, "P1")

    # Exact range flags on both private Z_q inputs (same wires as SUBQ)
    c.start_phase("flag")
    flag_w0 = build_flag(c, w0_share)
    flag_n1 = build_flag(c, n1_share)
    c.end_phase()

    # Reconstruct w = SUBQ(w^0, n^1)
    c.start_phase("subq")
    w = build_subq(c, w0_share, n1_share)
    c.end_phase()

    # Decompose(w) -> (w1, u = gamma2 - w0)
    w1, u = build_decompose_u(c, w, p.gamma2, track_phases=True)

    c.start_phase("cases")
    hi, lo = build_cases(c, u, p.gamma2, p.beta)
    c.end_phase()

    c.start_phase("thr")
    thr, dir_bit = build_thr_dir(c, u, hi, lo, p.gamma2, p.beta, p.n)
    c.end_phase()

    c.start_phase("alpha")
    alpha, k_bit = build_alpha_k(c, r0, r1, thr, dir_bit, p.n)
    c.end_phase()

    c.add_output("flag_w0", [flag_w0], "both")
    c.add_output("flag_n1", [flag_n1], "both")
    c.add_output("w1", w1, "secret")
    c.add_output("K", [k_bit], "secret")

    if include_gate_inputs:
        c.start_phase("one_hot")
        e_vec, _u_vec, t_hi, t_lo = build_gate_inputs(c, alpha[: p.n - 1], p.l_lo)
        c.end_phase()
        c.add_output("E", e_vec, "secret")
        c.add_output("T_hi", t_hi, "secret")
        c.add_output("T_lo", t_lo, "secret")
    else:
        c.add_output("alpha_low", alpha[: p.n - 1], "secret")
    return c


# ----------------------------------------------------------------------
# Key-generation / key-import circuit C_kg (per coefficient of s1, s2)
# ----------------------------------------------------------------------


def make_keygen_coeff_circuit(level: int, mode: str = "keygen", importer: str = "P0") -> Circuit:
    """Per-coefficient key-generation or key-import circuit C_kg.

    mode == "keygen": t' comes from joint-random bits (3 bits for eta=2, 4 bits for eta=4).
                      Outputs valid = [t' <= 2*eta] to both parties.
    mode == "import": t' is provided by `importer` ("P0" or "P1").
                      Outputs invalid = [t' > 2*eta] to both parties (1 is fatal).
    In both modes:
      - P1 inputs R_q (23 bits) and R_n (n bits).
      - flag_Rq = [R_q >= q] is opened to both parties (1 is fatal).
      - s0_q = (eta - t' - R_q) mod q and s0_n = (eta - t' - R_n) mod 2^n are output to P0.
    """
    p = PARAMS[level]
    t_width = 3 if p.eta == 2 else 4
    if mode == "keygen":
        t_owner = "joint-random"
    elif mode == "import":
        if importer not in ("P0", "P1"):
            raise ValueError(f"Invalid importer {importer!r}")
        t_owner = importer
    else:
        raise ValueError(f"Invalid mode {mode!r}; expected 'keygen' or 'import'")

    c = Circuit(f"c_kg_{mode}_l{level}")
    t_prime = c.add_input("t_prime", t_width, t_owner)
    r_q = c.add_input("R_q", Q_BITS, "P1")
    r_n = c.add_input("R_n", p.n, "P1")

    inv_rq = [c.inv(b) for b in r_q]

    if p.eta == 2:
        t0, t1, t2 = t_prime
        # Validity: invalid iff t' > 4 iff t2 & (t1 | t0) (2 ANDs)
        c.start_phase("validity")
        t1_or_t0 = c.or_(t1, t0)
        invalid = c.and_(t2, t1_or_t0)
        c.end_phase()

        # Range flag [R_q >= q] (22 ANDs), reusing adjacent-bit equalities to obtain
        # hi_all_zero, mid_all_zero, and is_qm1 = [R_q == q - 1] with 0 extra ANDs.
        c.start_phase("flag")
        eq_hi = c.and_tree([c.inv(c.xor(r_q[i], r_q[i + 1])) for i in range(13, 22)])  # 8 ANDs
        hi_all_one = c.and_(eq_hi, r_q[22])  # 1 AND
        hi_all_zero = c.xor(eq_hi, hi_all_one)  # 0 ANDs
        lo_hi = c.or_tree(r_q[2:13])  # 10 ANDs
        lo_lo = c.or_(r_q[0], r_q[1])  # 1 AND
        lo_any_one = c.or_(lo_hi, lo_lo)  # 1 AND
        flag_rq = c.and_(hi_all_one, lo_any_one)  # 1 AND -> 22 ANDs
        c.end_phase()

        # s0_q = (c*q + 2 - t' - R_q) mod 2^23 = (~R_q + (4 - t' - c0 + c2) - c*2^13) mod 2^23
        # where c = 1 - c0 + c2 in {0, 1, 2}, c0 = [R_q <= 2 - t'], c2 = [R_q == q - 1 and t' == 4].
        c.start_phase("subq")
        is_qm1 = c.xor(hi_all_one, flag_rq)  # [R_q == q - 1]
        c2 = c.and_(is_qm1, t2)  # 1 AND
        is_small = c.and_(hi_all_zero, c.inv(lo_hi))  # [R_q < 4], 1 AND
        # [R_q[0:2] + t[0:2] <= 2] = ~carry_out(R_q[0:2] + t[0:2] + 1) (2 ANDs)
        _, lk1 = _full_adder(c, r_q[0], t0, CONST_1)
        _, lk2 = _full_adder(c, r_q[1], t1, lk1)
        c0 = c.and_(c.and_(is_small, c.inv(t2)), c.inv(lk2))  # 2 ANDs

        # 3-bit non-negative base_lo = 4 - t' - c0 + c2 in [0, 4] (2 ANDs)
        b0 = c.xor(c.xor(t0, c0), c2)
        bw1 = c.and_(c.inv(t0), c0)
        b1 = c.xor(c.xor(t0, t1), bw1)
        b2 = c.and_(c.inv(t1_or_t0), c.inv(c.xor(t2, c0)))

        # Single 23-bit addition: (~R_q[0:13]) + base_lo (13 ANDs) and
        # (~R_q[13:23]) + (-c) + k13 mod 2^10 (9 ANDs).
        s0_lo, k13 = build_add(
            c, inv_rq[0:13], [b0, b1, b2] + [CONST_0] * 10, need_carry_out=True
        )
        nc0 = c.inv(c0)
        neg_c = [c.inv(c.xor(c0, c2))] + [nc0] * 9
        s0_hi, _ = build_add(c, inv_rq[13:23], neg_c, carry_in=k13, need_carry_out=False)
        s0_q = s0_lo + s0_hi
        c.end_phase()

        # Encode e_n = (2 - t') mod 2^n (1 AND) and subtract R_n (n - 1 ANDs)
        c.start_phase("encode")
        is_m1 = c.and_(t1, t0)
        neg = c.xor(is_m1, t2)
        e_n = [t0, c.inv(c.xor(t1, t0))] + [neg] * (p.n - 2)
        c.end_phase()

        c.start_phase("sub_2n")
        s0_n, _ = build_sub(c, e_n, r_n, need_borrow_out=False)
        c.end_phase()
    else:
        assert p.eta == 4
        t0, t1, t2, t3 = t_prime
        # Validity: invalid iff t' > 8 iff t3 & (t2 | t1 | t0) (3 ANDs)
        c.start_phase("validity")
        invalid = c.and_(t3, c.or_tree([t0, t1, t2]))
        c.end_phase()

        # Signed 4-bit d = (4 - t') mod 16 in [-4, 4] (2 ANDs), reused for e_n, c0, and base_lo
        c.start_phase("encode")
        nt0, nt1, nt2, nt3 = c.inv(t0), c.inv(t1), c.inv(t2), c.inv(t3)
        d0 = t0
        d1 = c.xor(nt1, nt0)
        dc2 = c.and_(nt1, nt0)
        d2 = c.xor(t2, dc2)
        dc3 = c.or_(nt2, dc2)
        neg = c.xor(nt3, dc3)
        e_n = [d0, d1, d2] + [neg] * (p.n - 3)
        c.end_phase()

        # Range flag [R_q >= q] (22 ANDs), reusing shared trees for hi/mid/low indicators.
        c.start_phase("flag")
        eq_hi9 = c.and_tree([c.inv(c.xor(r_q[i], r_q[i + 1])) for i in range(14, 22)])  # 7 ANDs
        hi9_1 = c.and_(eq_hi9, r_q[22])  # 1 AND
        hi9_0 = c.xor(eq_hi9, hi9_1)  # 0 ANDs
        hi_all_one = c.and_(hi9_1, r_q[13])  # 1 AND
        hi_qm23 = c.xor(hi9_1, hi_all_one)  # [R_q[13:23] == 1111111110], 0 ANDs

        eq_mid = c.and_tree([c.inv(c.xor(r_q[i], r_q[i + 1])) for i in range(3, 12)])  # 8 ANDs
        mid_all_zero = c.and_(eq_mid, c.inv(r_q[12]))  # 1 AND
        mid_all_one = c.xor(eq_mid, mid_all_zero)  # 0 ANDs

        eq12 = c.inv(c.xor(r_q[1], r_q[2]))  # 0 ANDs
        r12_both0 = c.and_(eq12, c.inv(r_q[1]))  # 1 AND
        r12_both1 = c.xor(eq12, r12_both0)  # [R_q[1] & R_q[2]], 0 ANDs
        lo3_any = c.or_(r_q[0], c.inv(r12_both0))  # 1 AND
        lo_any_one = c.or_(c.inv(mid_all_zero), lo3_any)  # 1 AND
        flag_rq = c.and_(hi_all_one, lo_any_one)  # 1 AND -> 22 ANDs
        c.end_phase()

        # s0_q = (~R_q + (6 - c0 + c2 - t') - c*2^13) mod 2^23
        c.start_phase("subq")
        # c0 = [R_q <= 4 - t'] = [R_q < 8] & ~neg & [R_q[0:3] <= d[0:3]] (7 ANDs)
        hi_all_zero = c.and_(hi9_0, c.inv(r_q[13]))  # 1 AND
        is_small = c.and_(hi_all_zero, mid_all_zero)  # 1 AND
        _, bo_lo3 = build_sub(c, [d0, d1, d2], r_q[0:3], need_borrow_out=True)  # 3 ANDs
        c0 = c.and_(c.and_(is_small, c.inv(neg)), c.inv(bo_lo3))  # 2 ANDs

        # c2 = [R_q > q + 4 - t'] for R_q in {q-1, q-2, q-3} (7 ANDs)
        is_qm1 = c.xor(hi_all_one, flag_rq)  # [R_q == q - 1], 0 ANDs
        is_qm23 = c.and_(c.and_(hi_qm23, mid_all_one), r12_both1)  # 2 ANDs
        t21 = c.and_(t2, t1)  # 1 AND
        cond_qm1 = c.xor(t3, t21)  # [t' >= 6]
        cond_qm23 = c.xor(t3, c.and_(c.and_(t21, t0), r_q[0]))  # [t'>=7 if q-2 else t'==8], 2 ANDs
        c2 = c.xor(c.and_(is_qm1, cond_qm1), c.and_(is_qm23, cond_qm23))  # 2 ANDs

        # Signed 4-bit base_lo = d + (2 - c0 + c2) in [-2, 6] (3 ANDs)
        nc0 = c.inv(c0)
        b0, bk1 = _half_adder(c, d0, c.xor(c0, c2))
        b1, bk2 = _full_adder(c, d1, nc0, bk1)
        b2, bk3 = _half_adder(c, d2, bk2)
        b3 = c.xor(neg, bk3)  # sign bit of base_lo

        # Lower 13 bits: (~R_q[0:13]) + sign_ext(base_lo) (13 ANDs); true carry is k13 - b3.
        s0_lo, k13 = build_add(
            c, inv_rq[0:13], [b0, b1, b2] + [b3] * 10, need_carry_out=True
        )
        # Upper 10 bits: (~R_q[13:23]) + (-c - b3) + k13 mod 2^10 (1 + 9 = 10 ANDs).
        # Since c0 and b3 are never both 1, (-c - b3) in {0, -1, -2, -3}.
        neg_cb = [
            c.inv(c.xor(c.xor(c0, c2), b3)),
            c.inv(c.xor(c0, c.and_(c2, b3))),
        ] + [nc0] * 8
        s0_hi, _ = build_add(c, inv_rq[13:23], neg_cb, carry_in=k13, need_carry_out=False)
        s0_q = s0_lo + s0_hi
        c.end_phase()

        c.start_phase("sub_2n")
        s0_n, _ = build_sub(c, e_n, r_n, need_borrow_out=False)
        c.end_phase()

    if mode == "keygen":
        c.add_output("valid", [c.inv(invalid)], "both")
    else:
        c.add_output("invalid", [invalid], "both")
    c.add_output("flag_Rq", [flag_rq], "both")
    c.add_output("s0_q", s0_q, "P0")
    c.add_output("s0_n", s0_n, "P0")
    return c


def make_level_template_circuit(level: int) -> Circuit:
    """Combined per-level template circuit: one z-coeff, one w-coeff, and one F_Eq.

    Useful as a compact per-level netlist bundling all gate types of an attempt.
    """
    p = PARAMS[level]
    c = Circuit(f"level_template_l{level}")
    ubar = c.add_input("ubar", p.a, "joint-random")
    r_share = c.add_input("R", Q_BITS, "P1")
    rz0 = c.add_input("rz0", p.n, "P0")
    rz1 = c.add_input("rz1", p.n, "P1")
    w0_share = c.add_input("w0_share", Q_BITS, "P0")
    n1_share = c.add_input("n1_share", Q_BITS, "P1")
    rw0 = c.add_input("rw0", p.n, "P0")
    rw1 = c.add_input("rw1", p.n, "P1")
    eq0 = c.add_input("eq0", 256, "P0")
    eq1 = c.add_input("eq1", 256, "P1")

    # z coefficient
    c.start_phase("z_coeff")
    flag_r = build_flag(c, r_share)
    y0 = build_subq(c, list(ubar) + [CONST_0] * (Q_BITS - p.a), r_share)
    uz = [c.inv(b) for b in ubar]
    hi_z, lo_z = build_cases(c, uz, p.gamma1, p.beta)
    thr_z, dir_z = build_thr_dir(c, uz, hi_z, lo_z, p.gamma1, p.beta, p.n)
    alpha_z, k_z = build_alpha_k(c, rz0, rz1, thr_z, dir_z, p.n)
    c.end_phase()

    c.start_phase("z_one_hot")
    ez, _uz_oh, thi_z, tlo_z = build_gate_inputs(c, alpha_z[: p.n - 1], p.l_lo)
    c.end_phase()

    # w coefficient
    c.start_phase("w_coeff")
    flag_w0 = build_flag(c, w0_share)
    flag_n1 = build_flag(c, n1_share)
    w = build_subq(c, w0_share, n1_share)
    w1, uw = build_decompose_u(c, w, p.gamma2, track_phases=False)
    hi_w, lo_w = build_cases(c, uw, p.gamma2, p.beta)
    thr_w, dir_w = build_thr_dir(c, uw, hi_w, lo_w, p.gamma2, p.beta, p.n)
    alpha_w, k_w = build_alpha_k(c, rw0, rw1, thr_w, dir_w, p.n)
    c.end_phase()

    c.start_phase("w_one_hot")
    ew, _uw_oh, thi_w, tlo_w = build_gate_inputs(c, alpha_w[: p.n - 1], p.l_lo)
    c.end_phase()

    # 256-bit equality test
    c.start_phase("feq")
    eq = build_feq_256(c, eq0, eq1)
    c.end_phase()

    c.add_output("flag_R", [flag_r], "both")
    c.add_output("y0", y0, "P0")
    c.add_output("K_z", [k_z], "secret")
    c.add_output("E_z", ez, "secret")
    c.add_output("T_hi_z", thi_z, "secret")
    c.add_output("T_lo_z", tlo_z, "secret")
    c.add_output("flag_w0", [flag_w0], "both")
    c.add_output("flag_n1", [flag_n1], "both")
    c.add_output("w1", w1, "secret")
    c.add_output("K_w", [k_w], "secret")
    c.add_output("E_w", ew, "secret")
    c.add_output("T_hi_w", thi_w, "secret")
    c.add_output("T_lo_w", tlo_w, "secret")
    c.add_output("eq", [eq], "both")
    return c
