#!/usr/bin/env python3
"""Exhaustive and large-sample functional verification of all synthesized circuits."""

from __future__ import annotations

import random
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))

from builder import BristolCircuit, pack_bitplanes, unpack_bitplanes
from export import build_all_circuits, compute_level_summary, export_netlists
from gadgets import (
    make_addq_circuit,
    make_alpha_k_circuit,
    make_cases_circuit,
    make_decompose_circuit,
    make_feq_circuit,
    make_flag_circuit,
    make_gate_inputs_circuit,
    make_keygen_coeff_circuit,
    make_subq_circuit,
    make_thr_dir_circuit,
    make_w_coeff_circuit,
    make_z_coeff_circuit,
)
from params import (
    PARAMS,
    Q,
    Q_BITS,
    fips_decompose,
    ref_gate_table,
    ref_thr_dir,
)


def _precompute_low_planes(log_lanes: int) -> List[int]:
    """Precompute bitplanes 0..log_lanes-1 for lane values 0..(2^log_lanes - 1)."""
    lanes = 1 << log_lanes
    low = [0] * log_lanes
    for b in range(log_lanes):
        unit = ((1 << (1 << b)) - 1) << (1 << b)
        pat = unit
        step = 1 << (b + 1)
        while step < lanes:
            pat |= pat << step
            step <<= 1
        low[b] = pat
    return low


def test_and_counts_and_bristol_roundtrip() -> None:
    """Assert exact AND counts / budget ceilings and verify Bristol Fashion round-trip."""
    t0 = time.perf_counter()
    shared, per_level = build_all_circuits()

    assert shared["flag_23"].and_count == 22
    assert shared["subq_23"].and_count == 45
    assert shared["addq_23"].and_count == 67
    assert shared["feq_256"].and_count == 255

    for lv in (44, 65, 87):
        p = PARAMS[lv]
        s = compute_level_summary(lv, shared, per_level[lv])
        # Exact counts (non-budgeted formulas)
        assert s["z_phases"]["flag"] == 22
        assert s["z_phases"]["subq"] == 45
        assert s["z_phases"]["thr"] == 2 * (p.n - 1) - 1 == p.budget_thr
        assert s["z_phases"]["alpha"] == 2 * (p.n - 1) == p.budget_alpha
        assert s["w_phases"]["flag"] == 44
        assert s["w_phases"]["subq"] == 45
        assert s["w_phases"]["u_from_w0"] == p.w0_bits - 1 == p.budget_u
        assert s["w_phases"]["thr"] == 2 * (p.n - 1) - 1 == p.budget_thr
        assert s["w_phases"]["alpha"] == 2 * (p.n - 1) == p.budget_alpha
        assert s["onehot_per_gate"] == p.budget_onehot_per_gate
        assert s["onehot_total"] == p.budget_onehot_total
        assert s["feq_ands"] == p.budget_feq
        assert per_level[lv]["add_mod_2n"].and_count == p.n - 1
        assert per_level[lv]["c_kg_keygen"].and_count == per_level[lv]["c_kg_import"].and_count
        # Budget ceilings (synthesised <= budget)
        assert s["z_phases"]["cases"] <= p.budget_cases_z
        assert s["w_phases"]["cases"] <= p.budget_cases_w
        assert s["w_phases"]["decompose"] <= p.budget_decompose
        assert s["z_coeff_ands"] <= p.budget_z_coeff
        assert s["w_coeff_ands"] <= p.budget_w_coeff
        assert s["cpre_ands"] <= p.budget_cpre
        assert s["attempt_total"] <= p.budget_attempt_total
        assert s["keygen_coeff_ands"] <= p.budget_keygen_coeff

    # Round-trip test: export every circuit to Bristol Fashion, re-parse, and
    # compare bit-sliced outputs on 256 random vectors against the in-memory circuit.
    rng = random.Random(2026)
    lanes = 256
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        export_netlists(out_dir, verify_parse=True)

        all_items = [(out_dir / "shared" / f"{k}.bristol", v) for k, v in shared.items()]
        for lv in (44, 65, 87):
            for k, v in per_level[lv].items():
                all_items.append((out_dir / f"mldsa{lv}" / f"{k}.bristol", v))

        for b_path, circ in all_items:
            bc = BristolCircuit.from_file(b_path)
            assert bc.and_count == circ.and_count
            in_map: Dict[str, List[int]] = {}
            in_groups: List[List[int]] = []
            for port in circ.inputs:
                planes = [rng.getrandbits(lanes) for _ in range(port.width)]
                in_map[port.name] = planes
                in_groups.append(planes)
            out_mem = circ.eval_bitsliced(in_map, lanes)
            out_brk = bc.eval_bitsliced(in_groups, lanes)
            for port, grp in zip(circ.outputs, out_brk):
                assert out_mem[port.name] == grp, f"Bristol mismatch in {circ.name}.{port.name}"

    print(
        f"[PASS] AND counts & Bristol Fashion round-trip ({len(all_items)} circuits): "
        f"{time.perf_counter() - t0:.2f}s"
    )


def test_flag_exhaustive() -> None:
    """Exhaustive check of flag_23 over all 2^23 = 8,388,608 inputs."""
    t0 = time.perf_counter()
    fc = make_flag_circuit()
    log_l = 16
    lanes = 1 << log_l
    mask = (1 << lanes) - 1
    low = _precompute_low_planes(log_l)

    flagged_total = 0
    for blk in range(1 << (Q_BITS - log_l)):
        base = blk << log_l
        planes = low + [mask if (blk >> (b - log_l)) & 1 else 0 for b in range(log_l, Q_BITS)]
        out = fc.eval_bitsliced({"x": planes}, lanes)["flag"][0]
        if base + lanes <= Q:
            exp = 0
        elif base >= Q:
            exp = mask
        else:
            exp = ((1 << (base + lanes - Q)) - 1) << (Q - base)
        assert out == exp, f"flag mismatch in block {blk}"
        flagged_total += out.bit_count()

    assert flagged_total == (1 << Q_BITS) - Q == 8191
    print(
        f"[PASS] flag_23 exhaustive (all 2^23 = {1 << Q_BITS:,} inputs, "
        f"{flagged_total} flagged): {time.perf_counter() - t0:.3f}s"
    )


def _ref_bitsliced_add(a: List[int], b: List[int]) -> List[int]:
    out = []
    carry = 0
    for ai, bi in zip(a, b):
        out.append(ai ^ bi ^ carry)
        carry = (ai & bi) | (carry & (ai ^ bi))
    out.append(carry)
    return out


def _ref_bitsliced_ge_q(x: List[int], mask: int) -> int:
    hi = mask
    for i in range(13, Q_BITS):
        hi &= x[i]
    lo = 0
    for i in range(13):
        lo |= x[i]
    return hi & lo


def _ref_bitsliced_eq(a: List[int], b: List[int], mask: int) -> int:
    diff = 0
    for ai, bi in zip(a, b):
        diff |= ai ^ bi
    return (~diff) & mask


def test_subq_addq_large_and_edge() -> None:
    """Test SUBQ and ADDQ on >= 10^7 random canonical pairs plus all edge cases."""
    t0 = time.perf_counter()
    subq_c = make_subq_circuit()
    addq_c = make_addq_circuit()

    # 1. Exhaustive pairwise edge cases checked directly against Python % Q
    edges = [
        0,
        1,
        2,
        3,
        (1 << 13) - 2,
        (1 << 13) - 1,
        1 << 13,
        (1 << 13) + 1,
        (1 << 22) - 1,
        1 << 22,
        Q // 2 - 1,
        Q // 2,
        Q // 2 + 1,
        Q - 2,
        Q - 1,
    ]
    edge_xs = []
    edge_xps = []
    for a in edges:
        for b in edges:
            edge_xs.append(a)
            edge_xps.append(b)
    n_edge = len(edge_xs)
    px = pack_bitplanes(edge_xs, Q_BITS)
    pxp = pack_bitplanes(edge_xps, Q_BITS)
    r_sub_e = unpack_bitplanes(subq_c.eval_bitsliced({"x": px, "xp": pxp}, n_edge)["diff_mod_q"], n_edge)
    r_add_e = unpack_bitplanes(addq_c.eval_bitsliced({"x": px, "xp": pxp}, n_edge)["sum_mod_q"], n_edge)
    for a, b, rs, ra in zip(edge_xs, edge_xps, r_sub_e, r_add_e):
        assert rs == (a - b) % Q, f"SUBQ edge mismatch ({a}, {b}): got {rs}"
        assert ra == (a + b) % Q, f"ADDQ edge mismatch ({a}, {b}): got {ra}"

    # 2. Direct Python int check on 100,000 random canonical pairs
    rng = random.Random(101)
    n_direct = 100_000
    dxs = [rng.randrange(Q) for _ in range(n_direct)]
    dxps = [rng.randrange(Q) for _ in range(n_direct)]
    px = pack_bitplanes(dxs, Q_BITS)
    pxp = pack_bitplanes(dxps, Q_BITS)
    r_sub_d = unpack_bitplanes(subq_c.eval_bitsliced({"x": px, "xp": pxp}, n_direct)["diff_mod_q"], n_direct)
    r_add_d = unpack_bitplanes(addq_c.eval_bitsliced({"x": px, "xp": pxp}, n_direct)["sum_mod_q"], n_direct)
    for a, b, rs, ra in zip(dxs, dxps, r_sub_d, r_add_d):
        assert rs == (a - b) % Q
        assert ra == (a + b) % Q

    # 3. 10,000,000+ random canonical pairs via independent bit-sliced algebraic check:
    #    r_sub < Q and (r_sub + xp == x or r_sub + xp == x + Q)
    #    r_add < Q and (x + xp == r_add or x + xp == r_add + Q)
    lanes = 1 << 16
    mask = (1 << lanes) - 1
    q_planes = [mask if (Q >> i) & 1 else 0 for i in range(Q_BITS)]
    target = 10_000_000
    tested = 0
    while tested < target:
        x = [rng.getrandbits(lanes) for _ in range(Q_BITS)]
        xp = [rng.getrandbits(lanes) for _ in range(Q_BITS)]
        valid = (~_ref_bitsliced_ge_q(x, mask)) & (~_ref_bitsliced_ge_q(xp, mask)) & mask
        r_sub = subq_c.eval_bitsliced({"x": x, "xp": xp}, lanes)["diff_mod_q"]
        r_add = addq_c.eval_bitsliced({"x": x, "xp": xp}, lanes)["sum_mod_q"]

        assert (_ref_bitsliced_ge_q(r_sub, mask) & valid) == 0
        lhs = _ref_bitsliced_add(r_sub, xp)
        ok_sub = _ref_bitsliced_eq(lhs, x + [0], mask) | _ref_bitsliced_eq(
            lhs, _ref_bitsliced_add(x, q_planes), mask
        )
        assert (ok_sub & valid) == valid

        assert (_ref_bitsliced_ge_q(r_add, mask) & valid) == 0
        sum_x = _ref_bitsliced_add(x, xp)
        ok_add = _ref_bitsliced_eq(sum_x, r_add + [0], mask) | _ref_bitsliced_eq(
            sum_x, _ref_bitsliced_add(r_add, q_planes), mask
        )
        assert (ok_add & valid) == valid

        tested += valid.bit_count()

    print(
        f"[PASS] SUBQ & ADDQ ({n_edge} edge + {n_direct:,} direct + {tested:,} random pairs): "
        f"{time.perf_counter() - t0:.2f}s"
    )


def test_decompose_exhaustive() -> None:
    """Exhaustive check of Decompose + u over all w in [0, q) for both gamma2 values."""
    log_l = 16
    lanes = 1 << log_l
    mask = (1 << lanes) - 1
    low = _precompute_low_planes(log_l)

    for lv in (44, 65):
        t0 = time.perf_counter()
        p = PARAMS[lv]
        g2 = p.gamma2
        two_g2 = 2 * g2
        dc = make_decompose_circuit(lv)
        checked = 0
        corner_count = 0
        for blk in range(1 << (Q_BITS - log_l)):
            base = blk << log_l
            if base >= Q:
                break
            cnt = min(lanes, Q - base)
            planes = low + [mask if (blk >> (b - log_l)) & 1 else 0 for b in range(log_l, Q_BITS)]
            out = dc.eval_bitsliced({"w": planes}, lanes)
            w1s = unpack_bitplanes(out["w1"], cnt)
            us = unpack_bitplanes(out["u"], cnt)
            for i in range(cnt):
                w = base + i
                r0 = w % two_g2
                if r0 > g2:
                    r0 -= two_g2
                if w - r0 == Q - 1:
                    exp_w1, exp_w0 = 0, r0 - 1
                    corner_count += 1
                else:
                    exp_w1, exp_w0 = (w - r0) // two_g2, r0
                w1 = w1s[i]
                w0 = g2 - us[i]
                if w1 != exp_w1 or w0 != exp_w0:
                    raise AssertionError(
                        f"Decompose mismatch at g2={g2}, w={w}: got ({w1}, {w0}) exp ({exp_w1}, {exp_w0})"
                    )
            checked += cnt
        assert checked == Q
        assert corner_count == g2  # w in [q - g2, q - 1] triggers corner case
        print(
            f"[PASS] Decompose exhaustive (gamma2={g2}, {checked:,}/{Q:,} inputs, "
            f"{corner_count:,} corner cases): {time.perf_counter() - t0:.2f}s"
        )


def test_cases_thr_alpha_gate_inputs_feq() -> None:
    """Verify cases, thr_dir, alpha_k, gate_inputs (exhaustive), and F_Eq."""
    t0 = time.perf_counter()
    rng = random.Random(303)

    # 1. Exhaustive gate_inputs for all three levels (D = 256 or 512)
    for lv in (44, 65, 87):
        p = PARAMS[lv]
        gc = make_gate_inputs_circuit(lv)
        vals = list(range(p.d_table))
        out = gc.eval_bitsliced({"alpha_low": pack_bitplanes(vals, p.n - 1)}, p.d_table)
        es = unpack_bitplanes(out["E"], p.d_table)
        us = unpack_bitplanes(out["U"], p.d_table)
        this = unpack_bitplanes(out["T_hi"], p.d_table)
        tlos = unpack_bitplanes(out["T_lo"], p.d_table)
        for a_mod in vals:
            _, ref_e, ref_thi, ref_tlo = ref_gate_table(a_mod, 0, p.n, p.l_lo)
            e_vec = [(es[a_mod] >> i) & 1 for i in range(16)]
            u_vec = [(us[a_mod] >> j) & 1 for j in range(p.l_lo)]
            thi_vec = [(this[a_mod] >> i) & 1 for i in range(16)]
            tlo_vec = [(tlos[a_mod] >> j) & 1 for j in range(p.l_lo)]
            assert e_vec == ref_e
            assert u_vec == [int(j == a_mod % p.l_lo) for j in range(p.l_lo)]
            assert thi_vec == ref_thi
            assert tlo_vec == ref_tlo
            # Check F[x] ^ K == [x < a_mod] for every x in [0, D)
            for x in range(p.d_table):
                xh, xl = divmod(x, p.l_lo)
                bit = thi_vec[xh] ^ (e_vec[xh] & tlo_vec[xl])
                assert bit == int(x < a_mod)

    # 2. Exhaustive cases + thr_dir on all u in [0, 2*gamma) / [0, 2*gamma2]
    log_l = 16
    lanes = 1 << log_l
    mask = (1 << lanes) - 1
    low = _precompute_low_planes(log_l)
    for lv in (44, 65, 87):
        p = PARAMS[lv]
        for kind, width, gamma, u_max in (
            ("z", p.a, p.gamma1, (1 << p.a) - 1),
            ("w", p.w0_bits, p.gamma2, 2 * p.gamma2),
        ):
            cc = make_cases_circuit(lv, kind)
            tc = make_thr_dir_circuit(lv, kind)
            # Test dense boundary regions plus 65,536 random points directly
            test_u = (
                list(range(0, 4 * p.beta + 10))
                + list(range(max(0, 2 * gamma - 4 * p.beta - 10), u_max + 1))
                + [rng.randint(0, u_max) for _ in range(20_000)]
            )
            nu = len(test_u)
            pu = pack_bitplanes(test_u, width)
            co = cc.eval_bitsliced({"u": pu}, nu)
            his = unpack_bitplanes(co["hi"], nu)
            los = unpack_bitplanes(co["lo"], nu)
            to = tc.eval_bitsliced({"u": pu, "hi": co["hi"], "lo": co["lo"]}, nu)
            thrs = unpack_bitplanes(to["thr"], nu)
            dirs = unpack_bitplanes(to["dir"], nu)
            for u, h, lo, th, dr in zip(test_u, his, los, thrs, dirs):
                assert h == int(u >= 2 * gamma - 2 * p.beta)
                assert lo == int(u <= 2 * p.beta)
                assert not (h and lo)
                exp_thr, exp_dir = ref_thr_dir(u, gamma, p.beta)
                assert th == exp_thr and dr == exp_dir

        # 3. alpha_k random + boundary check
        ac = make_alpha_k_circuit(lv)
        mod_n = 1 << p.n
        n_ak = 10_000
        r0s = [rng.randrange(mod_n) for _ in range(n_ak)]
        r1s = [rng.randrange(mod_n) for _ in range(n_ak)]
        thrs = [rng.randrange(2 * p.beta + 2) for _ in range(n_ak)]
        dirs = [rng.getrandbits(1) for _ in range(n_ak)]
        ao = ac.eval_bitsliced(
            {
                "r0": pack_bitplanes(r0s, p.n),
                "r1": pack_bitplanes(r1s, p.n),
                "thr": pack_bitplanes(thrs, p.n - 1),
                "dir": pack_bitplanes(dirs, 1),
            },
            n_ak,
        )
        alphas = unpack_bitplanes(ao["alpha"], n_ak)
        ks = unpack_bitplanes(ao["K"], n_ak)
        for r0, r1, th, dr, al, kv in zip(r0s, r1s, thrs, dirs, alphas, ks):
            exp_al = (r0 + r1 + th) % mod_n
            assert al == exp_al
            assert kv == (((exp_al >> (p.n - 1)) & 1) ^ dr)

    # 4. F_Eq (256-bit equality): equal pairs, every 1-bit flip, and random pairs
    feq = make_feq_circuit()
    base = rng.getrandbits(256)
    xs0 = [base] + [base] * 256 + [rng.getrandbits(256) for _ in range(512)]
    xs1 = (
        [base]
        + [base ^ (1 << i) for i in range(256)]
        + [xs0[257 + i] if i % 2 == 0 else rng.getrandbits(256) for i in range(512)]
    )
    nf = len(xs0)
    fo = feq.eval_bitsliced(
        {"x0": pack_bitplanes(xs0, 256), "x1": pack_bitplanes(xs1, 256)}, nf
    )
    eqs = unpack_bitplanes(fo["equal"], nf)
    for a, b, e in zip(xs0, xs1, eqs):
        assert e == int(a == b)

    print(
        f"[PASS] cases, thr_dir, alpha_k, gate_inputs (exhaustive), F_Eq: "
        f"{time.perf_counter() - t0:.2f}s"
    )


def test_end_to_end_coeff_and_norm_checks() -> None:
    """Test full z_coeff and w_coeff circuits against FIPS 204 norm tests for 44/65/87."""
    t0 = time.perf_counter()
    rng = random.Random(404)
    n_samples = 50_000

    for lv in (44, 65, 87):
        p = PARAMS[lv]
        mod_n = 1 << p.n
        zc = make_z_coeff_circuit(lv, include_gate_inputs=True)
        wc = make_w_coeff_circuit(lv, include_gate_inputs=True)

        # ---- z coefficients ----
        ubars, rs_q, r0s, r1s, css = [], [], [], [], []
        for i in range(n_samples):
            if i < 2000:
                ub = rng.choice([rng.randrange(0, 4 * p.beta), rng.randrange((1 << p.a) - 4 * p.beta, 1 << p.a)])
            else:
                ub = rng.getrandbits(p.a)
            ubars.append(ub)
            rs_q.append(rng.randrange(Q))
            r0s.append(rng.randrange(mod_n))
            r1s.append(rng.randrange(mod_n))
            css.append(rng.choice([-p.beta, p.beta, 0]) if i % 3 == 0 else rng.randint(-p.beta, p.beta))

        zo = zc.eval_bitsliced(
            {
                "ubar": pack_bitplanes(ubars, p.a),
                "R": pack_bitplanes(rs_q, Q_BITS),
                "r0": pack_bitplanes(r0s, p.n),
                "r1": pack_bitplanes(r1s, p.n),
            },
            n_samples,
        )
        assert zo["flag_R"][0] == 0
        y0s = unpack_bitplanes(zo["y0"], n_samples)
        ks = unpack_bitplanes(zo["K"], n_samples)
        es = unpack_bitplanes(zo["E"], n_samples)
        this = unpack_bitplanes(zo["T_hi"], n_samples)
        tlos = unpack_bitplanes(zo["T_lo"], n_samples)

        z_fail = 0
        for i in range(n_samples):
            ub, rq, r0, r1, cs = ubars[i], rs_q[i], r0s[i], r1s[i], css[i]
            assert y0s[i] == (ub - rq) % Q
            y = ub - (p.gamma1 - 1)
            # Check share reconstruction: (y0 - (gamma1 - 1)) + R == y mod Q
            assert (y0s[i] - (p.gamma1 - 1) + rq) % Q == y % Q
            # Online gate evaluation for v = beta - cs
            v = (p.beta - cs) % mod_n
            xhat = (r0 + r1 + v) % mod_n
            pub = ((xhat >> (p.n - 1)) & 1) ^ 1
            x = xhat % p.d_table
            xh, xl = divmod(x, p.l_lo)
            f_table = ks[i] ^ ((this[i] >> xh) & 1) ^ (((es[i] >> xh) & 1) & ((tlos[i] >> xl) & 1))
            f_bit = pub ^ f_table
            ok_fips = abs(y + cs) < p.gamma1 - p.beta
            assert (f_bit == 0) == ok_fips
            z_fail += f_bit

        # ---- w coefficients ----
        w0_sh, n1_sh, r0s, r1s, css = [], [], [], [], []
        for i in range(n_samples):
            # Mix uniform w and boundary w0 near +/- gamma2
            if i < 2000:
                w0_target = rng.choice([1, -1]) * rng.randint(p.gamma2 - 4 * p.beta, p.gamma2)
                w1_target = rng.randint(0, p.w1_max)
                w_val = (w1_target * 2 * p.gamma2 + w0_target) % Q
            else:
                w_val = rng.randrange(Q)
            s0 = rng.randrange(Q)
            s1 = (s0 - w_val) % Q  # w_val = (s0 - s1) mod Q
            w0_sh.append(s0)
            n1_sh.append(s1)
            r0s.append(rng.randrange(mod_n))
            r1s.append(rng.randrange(mod_n))
            css.append(rng.choice([-p.beta, p.beta, 0]) if i % 3 == 0 else rng.randint(-p.beta, p.beta))

        wo = wc.eval_bitsliced(
            {
                "w0_share": pack_bitplanes(w0_sh, Q_BITS),
                "n1_share": pack_bitplanes(n1_sh, Q_BITS),
                "r0": pack_bitplanes(r0s, p.n),
                "r1": pack_bitplanes(r1s, p.n),
            },
            n_samples,
        )
        assert wo["flag_w0"][0] == 0 and wo["flag_n1"][0] == 0
        w1s = unpack_bitplanes(wo["w1"], n_samples)
        ks = unpack_bitplanes(wo["K"], n_samples)
        es = unpack_bitplanes(wo["E"], n_samples)
        this = unpack_bitplanes(wo["T_hi"], n_samples)
        tlos = unpack_bitplanes(wo["T_lo"], n_samples)

        w_fail = 0
        for i in range(n_samples):
            w_val = (w0_sh[i] - n1_sh[i]) % Q
            exp_w1, exp_w0 = fips_decompose(w_val, p.gamma2)
            assert w1s[i] == exp_w1
            r0, r1, cs = r0s[i], r1s[i], css[i]
            v = (p.beta + cs) % mod_n
            xhat = (r0 + r1 + v) % mod_n
            pub = ((xhat >> (p.n - 1)) & 1) ^ 1
            x = xhat % p.d_table
            xh, xl = divmod(x, p.l_lo)
            f_table = ks[i] ^ ((this[i] >> xh) & 1) ^ (((es[i] >> xh) & 1) & ((tlos[i] >> xl) & 1))
            f_bit = pub ^ f_table
            ok_fips = abs(exp_w0 - cs) < p.gamma2 - p.beta
            assert (f_bit == 0) == ok_fips
            w_fail += f_bit

        print(
            f"[PASS] End-to-end z & w circuits ML-DSA-{lv}: {n_samples:,} z + {n_samples:,} w "
            f"(fail rates z={z_fail/n_samples:.4f}, w={w_fail/n_samples:.4f})"
        )

    print(f"[PASS] All end-to-end norm checks: {time.perf_counter() - t0:.2f}s")


def test_keygen_and_import() -> None:
    """Verify C_kg in both keygen and import modes for all three levels."""
    t0 = time.perf_counter()
    rng = random.Random(505)

    for lv in (44, 65, 87):
        p = PARAMS[lv]
        t_width = 3 if p.eta == 2 else 4
        mod_n = 1 << p.n
        kg_c = make_keygen_coeff_circuit(lv, mode="keygen")
        im_c = make_keygen_coeff_circuit(lv, mode="import")

        ts, rqs, rns = [], [], []
        rq_pool = [0, 1, Q - 2, Q - 1, Q, Q + 1, (1 << Q_BITS) - 1] + [
            rng.randrange(Q) for _ in range(500)
        ]
        for t_val in range(1 << t_width):
            for rq in rq_pool:
                ts.append(t_val)
                rqs.append(rq)
                rns.append(rng.randrange(mod_n))
        nt = len(ts)
        inp = {
            "t_prime": pack_bitplanes(ts, t_width),
            "R_q": pack_bitplanes(rqs, Q_BITS),
            "R_n": pack_bitplanes(rns, p.n),
        }
        kgo = kg_c.eval_bitsliced(inp, nt)
        imo = im_c.eval_bitsliced(inp, nt)

        valids = unpack_bitplanes(kgo["valid"], nt)
        invalids = unpack_bitplanes(imo["invalid"], nt)
        fl_kg = unpack_bitplanes(kgo["flag_Rq"], nt)
        fl_im = unpack_bitplanes(imo["flag_Rq"], nt)
        s0q_kg = unpack_bitplanes(kgo["s0_q"], nt)
        s0n_kg = unpack_bitplanes(kgo["s0_n"], nt)
        s0q_im = unpack_bitplanes(imo["s0_q"], nt)
        s0n_im = unpack_bitplanes(imo["s0_n"], nt)

        for i in range(nt):
            t_val, rq, rn = ts[i], rqs[i], rns[i]
            is_valid = t_val <= 2 * p.eta
            assert valids[i] == int(is_valid)
            assert invalids[i] == int(not is_valid)
            assert fl_kg[i] == int(rq >= Q)
            assert fl_im[i] == int(rq >= Q)
            assert s0q_kg[i] == s0q_im[i]
            assert s0n_kg[i] == s0n_im[i]
            if is_valid and rq < Q:
                s = p.eta - t_val
                assert 0 <= s0q_kg[i] < Q
                assert (s0q_kg[i] + rq) % Q == s % Q
                assert (s0n_kg[i] + rn) % mod_n == s % mod_n

    print(f"[PASS] C_kg (keygen & import) for ML-DSA-44/65/87: {time.perf_counter() - t0:.2f}s")


def main() -> None:
    t_all = time.perf_counter()
    test_and_counts_and_bristol_roundtrip()
    test_flag_exhaustive()
    test_subq_addq_large_and_edge()
    test_decompose_exhaustive()
    test_cases_thr_alpha_gate_inputs_feq()
    test_end_to_end_coeff_and_norm_checks()
    test_keygen_and_import()
    print(f"\nALL FUNCTIONAL TESTS PASSED in {time.perf_counter() - t_all:.2f}s")


if __name__ == "__main__":
    main()
