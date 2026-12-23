#!/usr/bin/env python3
"""Mechanical deviation check for the offline preprocessing circuits.

Treating the Boolean circuit as evaluated on authenticated shares (where a
corrupted party's only freedom is its private input bits), this script:
  1. Enumerates every input port controlled by P0 and by P1 directly from the
     synthesized circuits' port metadata.
  2. Verifies exhaustively on a same-shape modulus (q_toy = 2^10 - 2^4 + 1)
     that flag + SUBQ is exact on every unflagged pair.
  3. Verifies for corrupted P1 (across >= 1,000 adversarial input choices
     including boundary values 0, q-1, q, 2^23-1, and >= 10^4 random nonce
     samples each) that every unflagged choice changes w only by an additive
     shift b independent of the joint-random nonce bits ubar, and that mask
     share choices do not alter w, w1, or the online fail bit.
  4. Verifies the symmetric property for corrupted P0 conditioned on P0's
     view y0 from the share-conversion output.
  5. Verifies that with the range flags disabled, the out-of-range inputs
     R = q + T, n^1 = q + T, and w^0 = q + T produce nonce-dependent shifts.
"""

from __future__ import annotations

import random
import sys
import time
from pathlib import Path
from typing import List, Set

sys.path.insert(0, str(Path(__file__).resolve().parent))

from builder import CONST_0, Circuit, pack_bitplanes, unpack_bitplanes
from gadgets import (
    build_add,
    build_sub,
    make_flag_circuit,
    make_keygen_coeff_circuit,
    make_subq_circuit,
    make_w_coeff_circuit,
    make_z_coeff_circuit,
)
from params import PARAMS, Q, Q_BITS, fips_decompose


# ----------------------------------------------------------------------
# Independent bit-sliced reference arithmetic helpers (not using Circuit)
# ----------------------------------------------------------------------


def _ref_add(a: List[int], b: List[int]) -> List[int]:
    out = []
    carry = 0
    for ai, bi in zip(a, b):
        out.append(ai ^ bi ^ carry)
        carry = (ai & bi) | (carry & (ai ^ bi))
    out.append(carry)
    return out


def _ref_sub_mod_q(a: List[int], b: List[int], q_planes: List[int], mask: int) -> List[int]:
    """Independent reference (a - b) mod Q on canonical 23-bit bitplanes."""
    d = []
    bo = 0
    for ai, bi in zip(a, b):
        d.append(ai ^ bi ^ bo)
        bo = ((~ai & mask) & bi) | (bo & (~(ai ^ bi) & mask))
    # Add bo * Q mod 2^23
    res = []
    carry = 0
    for i in range(Q_BITS):
        qi = q_planes[i] & bo
        res.append(d[i] ^ qi ^ carry)
        carry = (d[i] & qi) | (carry & (d[i] ^ qi))
    return res


def _ref_ge_q(x: List[int], mask: int) -> int:
    hi = mask
    for i in range(13, Q_BITS):
        hi &= x[i]
    lo = 0
    for i in range(13):
        lo |= x[i]
    return hi & lo


def _ref_eq(a: List[int], b: List[int], mask: int) -> int:
    diff = 0
    for ai, bi in zip(a, b):
        diff |= ai ^ bi
    return (~diff) & mask


def _const_planes(val: int, width: int, mask: int) -> List[int]:
    return [mask if (val >> b) & 1 else 0 for b in range(width)]


# ----------------------------------------------------------------------
# Checks
# ----------------------------------------------------------------------


def check_port_enumeration() -> None:
    """Enumerate and assert every input controlled by P0, P1, and joint-random."""
    for lv in (44, 65, 87):
        zc = make_z_coeff_circuit(lv, include_gate_inputs=True)
        wc = make_w_coeff_circuit(lv, include_gate_inputs=True)
        kg = make_keygen_coeff_circuit(lv, mode="keygen")
        im = make_keygen_coeff_circuit(lv, mode="import", importer="P0")

        assert {p.name for p in zc.inputs_by_owner("P0")} == {"r0"}
        assert {p.name for p in zc.inputs_by_owner("P1")} == {"R", "r1"}
        assert {p.name for p in zc.inputs_by_owner("joint-random")} == {"ubar"}

        # Only flag_R (both) and y0 (P0) are revealed; gate outputs stay secret.
        assert {p.name for p in zc.outputs_by_receiver("both")} == {"flag_R"}
        assert {p.name for p in zc.outputs_by_receiver("P0")} == {"y0"}
        assert {p.name for p in zc.outputs_by_receiver("P1")} == set()

        assert {p.name for p in wc.inputs_by_owner("P0")} == {"w0_share", "r0"}
        assert {p.name for p in wc.inputs_by_owner("P1")} == {"n1_share", "r1"}
        assert {p.name for p in wc.inputs_by_owner("joint-random")} == set()
        assert {p.name for p in wc.outputs_by_receiver("both")} == {"flag_w0", "flag_n1"}
        assert {p.name for p in wc.outputs_by_receiver("P0")} == set()
        assert {p.name for p in wc.outputs_by_receiver("P1")} == set()

        assert {p.name for p in kg.inputs_by_owner("P1")} == {"R_q", "R_n"}
        assert {p.name for p in kg.inputs_by_owner("joint-random")} == {"t_prime"}
        assert {p.name for p in im.inputs_by_owner("P0")} == {"t_prime"}

    print("[PASS] Port control enumeration: every private Z_q input is range-flagged")


def check_toy_exhaustive_symbolic() -> None:
    """Exhaustive check over all 2^20 pairs for toy modulus q = 2^10 - 2^4 + 1 = 1009."""
    t0 = time.perf_counter()
    w_bits, s_bits = 10, 4
    q_toy = (1 << w_bits) - (1 << s_bits) + 1  # 1009

    c = Circuit("toy_flag_subq")
    x = c.add_input("x", w_bits, "P0")
    xp = c.add_input("xp", w_bits, "P1")
    fx = c.and_(c.and_tree(x[s_bits:w_bits]), c.or_tree(x[0:s_bits]))
    fxp = c.and_(c.and_tree(xp[s_bits:w_bits]), c.or_tree(xp[0:s_bits]))
    d, bo = build_sub(c, x, xp, need_borrow_out=True)
    q_masked = [bo] + [CONST_0] * (s_bits - 1) + [bo] * (w_bits - s_bits)
    res, _ = build_add(c, d, q_masked, need_carry_out=False)
    c.add_output("fx", [fx], "both")
    c.add_output("fxp", [fxp], "both")
    c.add_output("res", res, "secret")
    assert c.and_count == (w_bits - 1) * 2 + (2 * w_bits - 1)  # 37

    n_vals = 1 << w_bits
    pxp = pack_bitplanes(list(range(n_vals)), w_bits)
    mask = (1 << n_vals) - 1

    in_range_ok = 0
    flagged_bad = 0
    for xv in range(n_vals):
        px = _const_planes(xv, w_bits, mask)
        out = c.eval_bitsliced({"x": px, "xp": pxp}, n_vals)
        fx_v = unpack_bitplanes(out["fx"], n_vals)
        fxp_v = unpack_bitplanes(out["fxp"], n_vals)
        res_v = unpack_bitplanes(out["res"], n_vals)
        for xpv in range(n_vals):
            assert fx_v[xpv] == int(xv >= q_toy)
            assert fxp_v[xpv] == int(xpv >= q_toy)
            if fx_v[xpv] == 0 and fxp_v[xpv] == 0:
                assert res_v[xpv] == (xv - xpv) % q_toy
                assert res_v[xpv] < q_toy
                in_range_ok += 1
            else:
                if res_v[xpv] != (xv - xpv) % q_toy or res_v[xpv] >= q_toy:
                    flagged_bad += 1

    assert in_range_ok == q_toy * q_toy
    assert flagged_bad > 0
    print(
        f"[PASS] Toy exhaustive (q={q_toy}, all 2^20={n_vals*n_vals:,} pairs): "
        f"{in_range_ok:,} unflagged exact, {flagged_bad} flagged wrong/non-canonical "
        f"({time.perf_counter() - t0:.2f}s)"
    )


def _build_adversarial_pool(rng: random.Random, total: int) -> List[int]:
    """Build >= total adversarial 23-bit values covering boundaries + random values."""
    boundaries = [
        0,
        1,
        2,
        3,
        (1 << 13) - 2,
        (1 << 13) - 1,
        1 << 13,
        (1 << 13) + 1,
        Q // 2 - 1,
        Q // 2,
        Q // 2 + 1,
        Q - 2,
        Q - 1,
        Q,
        Q + 1,
        Q + 5000,
        (1 << Q_BITS) - 2,
        (1 << Q_BITS) - 1,
    ]
    pool = list(boundaries)
    n_oor = max(50, total // 10)
    for _ in range(n_oor):
        pool.append(rng.randint(Q, (1 << Q_BITS) - 1))
    while len(pool) < total:
        pool.append(rng.randrange(Q))
    return pool


def check_corrupted_p1(
    lv: int, n_adv: int = 1024, n_nonces: int = 10_000, seed: int = 1001
) -> None:
    """Verify corrupted P1: every unflagged (R', n', r1') gives constant shift b."""
    t0 = time.perf_counter()
    rng = random.Random(seed + lv)
    p = PARAMS[lv]
    mod_n = 1 << p.n
    flag_c = make_flag_circuit()
    subq_c = make_subq_circuit()
    wc = make_w_coeff_circuit(lv, include_gate_inputs=True)

    # Random public matrix row A = (a0, a1) in Z_q^2 mapping 2 nonce coords to 1 w coord.
    a0 = rng.randrange(1, Q)
    a1 = rng.randrange(1, Q)

    ub0 = [rng.getrandbits(p.a) for _ in range(n_nonces)]
    ub1 = [rng.getrandbits(p.a) for _ in range(n_nonces)]
    g1m1 = p.gamma1 - 1
    ay_true = [
        (a0 * ((u0 - g1m1) % Q) + a1 * ((u1 - g1m1) % Q)) % Q
        for u0, u1 in zip(ub0, ub1)
    ]

    mask = (1 << n_nonces) - 1
    q_planes = _const_planes(Q, Q_BITS, mask)
    pub0 = pack_bitplanes(ub0, Q_BITS)
    pub1 = pack_bitplanes(ub1, Q_BITS)
    pay_true = pack_bitplanes(ay_true, Q_BITS)

    r0_pool = _build_adversarial_pool(rng, n_adv)
    r1_pool = [rng.randrange(Q) for _ in range(n_adv)]
    n1_pool = _build_adversarial_pool(rng, n_adv)
    rng.shuffle(n1_pool)
    for idx, bv in enumerate([0, 1, Q - 1, Q, Q + 5000, (1 << Q_BITS) - 1]):
        n1_pool[idx] = bv

    aborted = 0
    passed = 0
    for i in range(n_adv):
        rp0 = r0_pool[i]
        rp1 = r1_pool[i]
        np1 = n1_pool[i]

        fr0 = flag_c.eval_one({"x": rp0})["flag"]
        fr1 = flag_c.eval_one({"x": rp1})["flag"]
        fn1 = flag_c.eval_one({"x": np1})["flag"]
        assert fr0 == int(rp0 >= Q)
        assert fr1 == int(rp1 >= Q)
        assert fn1 == int(np1 >= Q)

        if fr0 or fr1 or fn1:
            aborted += 1
            continue

        passed += 1
        p_rp0 = _const_planes(rp0, Q_BITS, mask)
        p_rp1 = _const_planes(rp1, Q_BITS, mask)
        # Share conversion: evaluate actual gate-level SUBQ(ubar_j, R'_j) across all n_nonces lanes
        y0_0_p = subq_c.eval_bitsliced({"x": pub0, "xp": p_rp0}, n_nonces)["diff_mod_q"]
        y0_1_p = subq_c.eval_bitsliced({"x": pub1, "xp": p_rp1}, n_nonces)["diff_mod_q"]

        # Verify share-conversion outputs match exact (ubar_j - R'_j) mod Q and are canonical
        assert _ref_ge_q(y0_0_p, mask) == 0
        assert _ref_ge_q(y0_1_p, mask) == 0
        assert _ref_eq(y0_0_p, _ref_sub_mod_q(pub0, p_rp0, q_planes, mask), mask) == mask
        assert _ref_eq(y0_1_p, _ref_sub_mod_q(pub1, p_rp1, q_planes, mask), mask) == mask

        # Since y0_j == (ubar_j - R'_j) mod Q on all lanes, honest P0's linear combination
        # w^0 = A (y0 - (gamma1 - 1)) mod Q equals (A y - A R') mod Q.
        ar_mod = (a0 * rp0 + a1 * rp1) % Q
        pw0 = _ref_sub_mod_q(pay_true, _const_planes(ar_mod, Q_BITS, mask), q_planes, mask)

        # Direct unpacked cross-check of w^0 on boundary cases (first 32 choices)
        if i < 32:
            y0_0_u = unpack_bitplanes(y0_0_p, 64)
            y0_1_u = unpack_bitplanes(y0_1_p, 64)
            w0_u = unpack_bitplanes(pw0, 64)
            for j in range(64):
                assert w0_u[j] == (a0 * ((y0_0_u[j] - g1m1) % Q) + a1 * ((y0_1_u[j] - g1m1) % Q)) % Q

        # Commitment reconstruction: evaluate actual gate-level SUBQ(w^0, n') across all n_nonces lanes
        p_np1 = _const_planes(np1, Q_BITS, mask)
        w_out_p = subq_c.eval_bitsliced({"x": pw0, "xp": p_np1}, n_nonces)["diff_mod_q"]

        # Verify w_out < Q and shift (w_out - A y) mod Q is constant == -(A R' + n') mod Q
        assert _ref_ge_q(w_out_p, mask) == 0
        shift_p = _ref_sub_mod_q(w_out_p, pay_true, q_planes, mask)
        exp_shift = (-(a0 * rp0 + a1 * rp1 + np1)) % Q
        assert _ref_eq(shift_p, _const_planes(exp_shift, Q_BITS, mask), mask) == mask

    # Verify varying P1's mask share r1 leaves w_out, w1, and online fail bit invariant
    for _ in range(200):
        w0_v = rng.randrange(Q)
        n1_v = rng.randrange(Q)
        r0_v = rng.randrange(mod_n)
        cs_v = rng.randint(-p.beta, p.beta)
        v_val = (p.beta + cs_v) % mod_n
        ref_w1, ref_w0 = fips_decompose((w0_v - n1_v) % Q, p.gamma2)
        exp_fail = int(not (abs(ref_w0 - cs_v) < p.gamma2 - p.beta))
        for r1_v in (0, 1, mod_n // 2, mod_n - 1, rng.randrange(mod_n)):
            res = wc.eval_one({"w0_share": w0_v, "n1_share": n1_v, "r0": r0_v, "r1": r1_v})
            assert res["flag_w0"] == 0 and res["flag_n1"] == 0
            assert res["w1"] == ref_w1
            xhat = (r0_v + r1_v + v_val) % mod_n
            pub = ((xhat >> (p.n - 1)) & 1) ^ 1
            xh, xl = divmod(xhat % p.d_table, p.l_lo)
            ft = res["K"] ^ ((res["T_hi"] >> xh) & 1) ^ (((res["E"] >> xh) & 1) & ((res["T_lo"] >> xl) & 1))
            assert (pub ^ ft) == exp_fail

    assert aborted > 0 and passed > 0
    print(
        f"[PASS] Corrupted P1 ML-DSA-{lv}: {n_adv} choices ({passed} passed -> constant shift "
        f"across {n_nonces:,} nonces each; {aborted} aborted by flags): "
        f"{time.perf_counter() - t0:.2f}s"
    )


def check_corrupted_p0(
    lv: int, n_adv: int = 1024, n_nonces: int = 10_000, seed: int = 2002
) -> None:
    """Verify corrupted P0: for fixed view y0 and unflagged w', shift b is constant."""
    t0 = time.perf_counter()
    rng = random.Random(seed + lv)
    p = PARAMS[lv]
    mod_n = 1 << p.n
    flag_c = make_flag_circuit()
    subq_c = make_subq_circuit()
    wc = make_w_coeff_circuit(lv, include_gate_inputs=True)

    a0 = rng.randrange(1, Q)
    a1 = rng.randrange(1, Q)
    g1m1 = p.gamma1 - 1

    # Fix P0's view y0 = (y0_view_0, y0_view_1) observed from share conversion before choosing w'.
    y0_view_0 = rng.randrange(Q)
    y0_view_1 = rng.randrange(Q)
    ay0_view = (a0 * ((y0_view_0 - g1m1) % Q) + a1 * ((y0_view_1 - g1m1) % Q)) % Q

    # Sample n_nonces joint-random nonces and matching honest P1 shares R = (ubar - y0) mod Q
    ub0 = [rng.getrandbits(p.a) for _ in range(n_nonces)]
    ub1 = [rng.getrandbits(p.a) for _ in range(n_nonces)]
    r_hon_0 = [(u - y0_view_0) % Q for u in ub0]
    r_hon_1 = [(u - y0_view_1) % Q for u in ub1]

    mask = (1 << n_nonces) - 1
    q_planes = _const_planes(Q, Q_BITS, mask)

    # Verify via actual gate-level SUBQ that share conversion outputs y0_view identically on all lanes
    y0_out_0 = subq_c.eval_bitsliced(
        {"x": pack_bitplanes(ub0, Q_BITS), "xp": pack_bitplanes(r_hon_0, Q_BITS)},
        n_nonces,
    )["diff_mod_q"]
    y0_out_1 = subq_c.eval_bitsliced(
        {"x": pack_bitplanes(ub1, Q_BITS), "xp": pack_bitplanes(r_hon_1, Q_BITS)},
        n_nonces,
    )["diff_mod_q"]
    assert _ref_eq(y0_out_0, _const_planes(y0_view_0, Q_BITS, mask), mask) == mask
    assert _ref_eq(y0_out_1, _const_planes(y0_view_1, Q_BITS, mask), mask) == mask

    # Honest P1 inputs n^1 = -(A R) mod Q
    n1_hon = [(-(a0 * r0 + a1 * r1)) % Q for r0, r1 in zip(r_hon_0, r_hon_1)]
    pn1_hon = pack_bitplanes(n1_hon, Q_BITS)

    ay_true = [
        (a0 * ((u0 - g1m1) % Q) + a1 * ((u1 - g1m1) % Q)) % Q
        for u0, u1 in zip(ub0, ub1)
    ]
    pay_true = pack_bitplanes(ay_true, Q_BITS)

    w_pool = _build_adversarial_pool(rng, n_adv)
    aborted = 0
    passed = 0
    for i, wp in enumerate(w_pool):
        fw0 = flag_c.eval_one({"x": wp})["flag"]
        assert fw0 == int(wp >= Q)
        if fw0:
            aborted += 1
            continue

        passed += 1
        p_wp = _const_planes(wp, Q_BITS, mask)
        w_out_p = subq_c.eval_bitsliced({"x": p_wp, "xp": pn1_hon}, n_nonces)["diff_mod_q"]

        assert _ref_ge_q(w_out_p, mask) == 0
        shift_p = _ref_sub_mod_q(w_out_p, pay_true, q_planes, mask)
        exp_shift = (wp - ay0_view) % Q
        assert _ref_eq(shift_p, _const_planes(exp_shift, Q_BITS, mask), mask) == mask

        if i < 32:
            w_out_u = unpack_bitplanes(w_out_p, 64)
            for j in range(64):
                assert (w_out_u[j] - ay_true[j]) % Q == exp_shift

    # Verify varying P0's mask share r0 leaves w_out, w1, and online fail bit invariant
    for _ in range(200):
        w0_v = rng.randrange(Q)
        n1_v = rng.randrange(Q)
        r1_v = rng.randrange(mod_n)
        cs_v = rng.randint(-p.beta, p.beta)
        v_val = (p.beta + cs_v) % mod_n
        ref_w1, ref_w0 = fips_decompose((w0_v - n1_v) % Q, p.gamma2)
        exp_fail = int(not (abs(ref_w0 - cs_v) < p.gamma2 - p.beta))
        for r0_v in (0, 1, mod_n // 2, mod_n - 1, rng.randrange(mod_n)):
            res = wc.eval_one({"w0_share": w0_v, "n1_share": n1_v, "r0": r0_v, "r1": r1_v})
            assert res["flag_w0"] == 0 and res["flag_n1"] == 0
            assert res["w1"] == ref_w1
            xhat = (r0_v + r1_v + v_val) % mod_n
            pub = ((xhat >> (p.n - 1)) & 1) ^ 1
            xh, xl = divmod(xhat % p.d_table, p.l_lo)
            ft = res["K"] ^ ((res["T_hi"] >> xh) & 1) ^ (((res["E"] >> xh) & 1) & ((res["T_lo"] >> xl) & 1))
            assert (pub ^ ft) == exp_fail

    assert aborted > 0 and passed > 0
    print(
        f"[PASS] Corrupted P0 ML-DSA-{lv}: {n_adv} choices ({passed} passed -> constant shift "
        f"across {n_nonces:,} nonces each; {aborted} aborted by flags): "
        f"{time.perf_counter() - t0:.2f}s"
    )


def check_disabled_flags_attack() -> None:
    """Verify that disabling range flags allows R = q + T (and n^1 = q + T, w^0 = q + T)
    to create a nonce-dependent shift (8191 mod q when the honest input < T, 0 otherwise)."""
    t0 = time.perf_counter()
    rng = random.Random(3003)
    flag_c = make_flag_circuit()
    subq_c = make_subq_circuit()
    t_val = 5000
    bad_val = Q + t_val  # 8,385,417 < 2^23
    assert bad_val < (1 << Q_BITS)
    assert flag_c.eval_one({"x": bad_val})["flag"] == 1

    # 1. Corrupted P1 inputs R = q + T with flag_R disabled (share conversion)
    n_samples = 16_384
    ubars = [rng.randrange(0, t_val) for _ in range(n_samples // 2)] + [
        rng.randrange(t_val, 1 << 18) for _ in range(n_samples // 2)
    ]
    mask = (1 << n_samples) - 1
    p_bad = _const_planes(bad_val, Q_BITS, mask)
    y0_out = unpack_bitplanes(
        subq_c.eval_bitsliced({"x": pack_bitplanes(ubars, Q_BITS), "xp": p_bad}, n_samples)[
            "diff_mod_q"
        ],
        n_samples,
    )
    err_lt: Set[int] = set()
    err_ge: Set[int] = set()
    shifts_w: Set[int] = set()
    a_coeff = 1234567
    g1m1 = (1 << 17) - 1
    n1_honest_mod = (-(a_coeff * (bad_val % Q))) % Q
    for ub, y0 in zip(ubars, y0_out):
        err = (y0 - (ub - bad_val)) % Q
        if ub < t_val:
            err_lt.add(err)
        else:
            err_ge.add(err)
        y_true = (ub - g1m1) % Q
        y0_share = (y0 - g1m1) % Q
        w0_share = (a_coeff * y0_share) % Q
        w_out = (w0_share - n1_honest_mod) % Q
        shifts_w.add((w_out - a_coeff * y_true) % Q)

    assert err_lt == {8191}, f"Expected error 8191 for ubar < T, got {err_lt}"
    assert err_ge == {0}, f"Expected error 0 for ubar >= T, got {err_ge}"
    assert shifts_w == {0, (a_coeff * 8191) % Q}

    # 2. Corrupted P1 inputs n^1 = q + T with flag_n1 disabled (commitment reconstruction)
    w0s = [rng.randrange(0, t_val) for _ in range(n_samples // 2)] + [
        rng.randrange(t_val, Q) for _ in range(n_samples // 2)
    ]
    w_out_t6 = unpack_bitplanes(
        subq_c.eval_bitsliced({"x": pack_bitplanes(w0s, Q_BITS), "xp": p_bad}, n_samples)[
            "diff_mod_q"
        ],
        n_samples,
    )
    t6_err_lt: Set[int] = set()
    t6_err_ge: Set[int] = set()
    non_canonical_cnt = 0
    for w0, wo in zip(w0s, w_out_t6):
        err = (wo - (w0 - bad_val)) % Q
        if wo >= Q:
            non_canonical_cnt += 1
        if w0 < t_val:
            t6_err_lt.add(err)
        else:
            t6_err_ge.add(err)
    assert t6_err_lt == {8191}
    assert t6_err_ge == {0}
    assert non_canonical_cnt == n_samples // 2

    # 3. Corrupted P0 inputs w^0 = q + T with flag_w0 disabled (commitment reconstruction)
    n1s = [rng.randrange(0, t_val) for _ in range(n_samples // 2)] + [
        rng.randrange(t_val, Q) for _ in range(n_samples // 2)
    ]
    w_out_p0 = unpack_bitplanes(
        subq_c.eval_bitsliced({"x": p_bad, "xp": pack_bitplanes(n1s, Q_BITS)}, n_samples)[
            "diff_mod_q"
        ],
        n_samples,
    )
    p0_non_canonical = sum(1 for wo in w_out_p0 if wo >= Q)
    assert p0_non_canonical == n_samples // 2

    print(
        f"[PASS] Disabled-flag attack verified (T={t_val}): "
        f"R=q+T gives y0 error {{8191 if ubar<T else 0}} and 2 distinct w shifts; "
        f"n1=q+T gives error {{8191 if w0<T else 0}} and {non_canonical_cnt} non-canonical outputs; "
        f"w0=q+T gives {p0_non_canonical} non-canonical outputs ({time.perf_counter() - t0:.2f}s)"
    )


def main() -> None:
    t_all = time.perf_counter()
    check_port_enumeration()
    check_toy_exhaustive_symbolic()
    for lv in (44, 65, 87):
        check_corrupted_p1(lv, n_adv=1024, n_nonces=10_000)
        check_corrupted_p0(lv, n_adv=1024, n_nonces=10_000)
    check_disabled_flags_attack()
    print(f"\nALL DEVIATION CHECKS PASSED in {time.perf_counter() - t_all:.2f}s")


if __name__ == "__main__":
    main()
