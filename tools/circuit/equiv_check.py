#!/usr/bin/env python3
"""Formal SAT-based equivalence verification of exported Bristol Fashion netlists.

Independently encodes FIPS 204 and protocol value-level specifications directly
into CNF (without importing the circuit generator) and checks UNSAT of the miter
  OR_i (out_ref[i] XOR out_net[i])
under the specification domain preconditions for every circuit in manifest.json.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

try:
    from pysat.solvers import Solver

    HAS_PYSAT = True
except ImportError:
    HAS_PYSAT = False


# ---------------------------------------------------------------------------
# FIPS 204 constants (independent of the generator's params.py)
# ---------------------------------------------------------------------------

Q = 8380417  # 2^23 - 2^13 + 1
Q_BITS = 23

SPEC_LEVELS = {
    44: dict(
        eta=2,
        tau=39,
        beta=78,
        gamma1=1 << 17,
        gamma2=95232,
        delta_w=44,
        b_w=6,
        a=18,
        w0_bits=18,
        n=9,
        d_table=256,
        l_lo=16,
        t_bits=3,
    ),
    65: dict(
        eta=4,
        tau=49,
        beta=196,
        gamma1=1 << 19,
        gamma2=261888,
        delta_w=16,
        b_w=4,
        a=20,
        w0_bits=19,
        n=10,
        d_table=512,
        l_lo=32,
        t_bits=4,
    ),
    87: dict(
        eta=2,
        tau=60,
        beta=120,
        gamma1=1 << 19,
        gamma2=261888,
        delta_w=16,
        b_w=4,
        a=20,
        w0_bits=19,
        n=9,
        d_table=256,
        l_lo=16,
        t_bits=3,
    ),
}


# ---------------------------------------------------------------------------
# Standalone Tseitin CNF builder and textbook arithmetic primitives
# ---------------------------------------------------------------------------

class CnfBuilder:
    """Minimal Tseitin CNF builder for independent reference specifications."""

    def __init__(self) -> None:
        self.next_var = 1
        self.clauses: List[List[int]] = []
        # Reserve variable 1 as constant TRUE; -1 is constant FALSE.
        self.TRUE = self.new_var()
        self.FALSE = -self.TRUE
        self.clauses.append([self.TRUE])

    def new_var(self) -> int:
        v = self.next_var
        self.next_var += 1
        return v

    def new_vec(self, width: int) -> List[int]:
        return [self.new_var() for _ in range(width)]

    def const_vec(self, val: int, width: int) -> List[int]:
        return [self.TRUE if ((val >> i) & 1) else self.FALSE for i in range(width)]

    def add_clause(self, lits: Sequence[int]) -> None:
        # Simplify trivial constants
        out = []
        for lit in lits:
            if lit == self.TRUE:
                return
            if lit == self.FALSE:
                continue
            out.append(lit)
        self.clauses.append(out)

    def assert_true(self, lit: int) -> None:
        self.add_clause([lit])

    def assert_false(self, lit: int) -> None:
        self.add_clause([-lit])

    def neg(self, a: int) -> int:
        return -a

    def and2(self, a: int, b: int) -> int:
        if a == self.FALSE or b == self.FALSE:
            return self.FALSE
        if a == self.TRUE:
            return b
        if b == self.TRUE:
            return a
        if a == b:
            return a
        if a == -b:
            return self.FALSE
        z = self.new_var()
        self.clauses.append([-z, a])
        self.clauses.append([-z, b])
        self.clauses.append([z, -a, -b])
        return z

    def or2(self, a: int, b: int) -> int:
        return -self.and2(-a, -b)

    def xor2(self, a: int, b: int) -> int:
        if a == self.FALSE:
            return b
        if b == self.FALSE:
            return a
        if a == self.TRUE:
            return -b
        if b == self.TRUE:
            return -a
        if a == b:
            return self.FALSE
        if a == -b:
            return self.TRUE
        z = self.new_var()
        self.clauses.append([-z, a, b])
        self.clauses.append([-z, -a, -b])
        self.clauses.append([z, -a, b])
        self.clauses.append([z, a, -b])
        return z

    def mux(self, sel: int, when_true: int, when_false: int) -> int:
        """If sel then when_true else when_false."""
        if sel == self.TRUE:
            return when_true
        if sel == self.FALSE:
            return when_false
        if when_true == when_false:
            return when_true
        z = self.new_var()
        self.clauses.append([-sel, -when_true, z])
        self.clauses.append([-sel, when_true, -z])
        self.clauses.append([sel, -when_false, z])
        self.clauses.append([sel, when_false, -z])
        return z

    def mux_vec(self, sel: int, a: Sequence[int], b: Sequence[int]) -> List[int]:
        assert len(a) == len(b)
        return [self.mux(sel, ai, bi) for ai, bi in zip(a, b)]

    def and_all(self, lits: Sequence[int]) -> int:
        cur = self.TRUE
        for lit in lits:
            cur = self.and2(cur, lit)
        return cur

    def or_all(self, lits: Sequence[int]) -> int:
        cur = self.FALSE
        for lit in lits:
            cur = self.or2(cur, lit)
        return cur

    # --- Textbook bit-vector arithmetic (LSB-first) ---

    def add(self, a: Sequence[int], b: Sequence[int], cin: Optional[int] = None) -> Tuple[List[int], int]:
        """Textbook ripple-carry adder: returns (sum_bits, cout)."""
        assert len(a) == len(b)
        c = self.FALSE if cin is None else cin
        out = []
        for ai, bi in zip(a, b):
            s = self.xor2(self.xor2(ai, bi), c)
            c_next = self.or2(self.and2(ai, bi), self.and2(c, self.xor2(ai, bi)))
            out.append(s)
            c = c_next
        return out, c

    def sub(self, a: Sequence[int], b: Sequence[int]) -> Tuple[List[int], int]:
        """Textbook ripple-borrow subtractor: returns (diff_bits, borrow_out)."""
        assert len(a) == len(b)
        # a - b = a + (~b) + 1; borrow = ~cout
        nb = [-bi for bi in b]
        diff, cout = self.add(a, nb, cin=self.TRUE)
        return diff, -cout

    def add_const(self, a: Sequence[int], c: int) -> Tuple[List[int], int]:
        return self.add(a, self.const_vec(c, len(a)))

    def sub_const(self, a: Sequence[int], c: int) -> Tuple[List[int], int]:
        return self.sub(a, self.const_vec(c, len(a)))

    def ult_const(self, a: Sequence[int], c: int) -> int:
        """Unsigned a < c."""
        w = len(a)
        if c <= 0:
            return self.FALSE
        if c >= (1 << w):
            return self.TRUE
        _, borrow = self.sub_const(a, c)
        return borrow

    def uge_const(self, a: Sequence[int], c: int) -> int:
        """Unsigned a >= c."""
        return -self.ult_const(a, c)

    def ule_const(self, a: Sequence[int], c: int) -> int:
        """Unsigned a <= c."""
        return self.ult_const(a, c + 1)

    def ugt_const(self, a: Sequence[int], c: int) -> int:
        """Unsigned a > c."""
        return -self.ule_const(a, c)

    def eq_const(self, a: Sequence[int], c: int) -> int:
        return self.and_all([ai if ((c >> i) & 1) else -ai for i, ai in enumerate(a)])

    def zext(self, a: Sequence[int], width: int) -> List[int]:
        assert width >= len(a)
        return list(a) + [self.FALSE] * (width - len(a))


# ---------------------------------------------------------------------------
# Standalone Bristol Fashion parser & CNF encoder
# ---------------------------------------------------------------------------

def encode_bristol_netlist(cnf: CnfBuilder, bristol_path: Path, input_lits: Sequence[int]) -> List[int]:
    """Parse a Bristol Fashion netlist and encode it directly into cnf."""
    lines = [ln.strip() for ln in bristol_path.read_text().splitlines() if ln.strip()]
    num_gates, num_wires = map(int, lines[0].split())
    in_hdr = list(map(int, lines[1].split()))
    out_hdr = list(map(int, lines[2].split()))
    total_in = sum(in_hdr[1:])
    total_out = sum(out_hdr[1:])
    assert len(input_lits) == total_in, f"{bristol_path.name}: expected {total_in} inputs, got {len(input_lits)}"

    wires: List[Optional[int]] = [None] * num_wires
    for i in range(total_in):
        wires[i] = input_lits[i]

    gate_lines = lines[3:]
    assert len(gate_lines) == num_gates, f"{bristol_path.name}: gate count mismatch"

    for ln in gate_lines:
        parts = ln.split()
        nin, nout = int(parts[0]), int(parts[1])
        op = parts[-1]
        if op == "INV":
            assert nin == 1 and nout == 1
            w_in, w_out = int(parts[2]), int(parts[3])
            assert wires[w_in] is not None
            wires[w_out] = cnf.neg(wires[w_in])
        elif op == "XOR":
            assert nin == 2 and nout == 1
            w0, w1, w_out = int(parts[2]), int(parts[3]), int(parts[4])
            assert wires[w0] is not None and wires[w1] is not None
            wires[w_out] = cnf.xor2(wires[w0], wires[w1])
        elif op == "AND":
            assert nin == 2 and nout == 1
            w0, w1, w_out = int(parts[2]), int(parts[3]), int(parts[4])
            assert wires[w0] is not None and wires[w1] is not None
            wires[w_out] = cnf.and2(wires[w0], wires[w1])
        else:
            raise ValueError(f"Unsupported gate op {op} in {bristol_path}")

    out_lits = wires[num_wires - total_out :]
    assert all(w is not None for w in out_lits)
    return [int(w) for w in out_lits]


# ---------------------------------------------------------------------------
# Independent FIPS 204 & protocol reference specifications in CNF
# ---------------------------------------------------------------------------

def ref_flag_23(cnf: CnfBuilder, x: Sequence[int]) -> int:
    """Reference [x >= q] via textbook 23-bit comparator."""
    return cnf.uge_const(x, Q)


def ref_subq_23(cnf: CnfBuilder, x: Sequence[int], xp: Sequence[int]) -> List[int]:
    """Reference (x - xp) mod q for x, xp in [0, q)."""
    diff, borrow = cnf.sub(x, xp)
    diff_plus_q, _ = cnf.add_const(diff, Q)
    return cnf.mux_vec(borrow, diff_plus_q, diff)


def ref_addq_23(cnf: CnfBuilder, x: Sequence[int], xp: Sequence[int]) -> List[int]:
    """Reference (x + xp) mod q for x, xp in [0, q)."""
    s24, cout = cnf.add(x, xp)
    s_full = s24 + [cout]
    ge_q = cnf.uge_const(s_full, Q)
    s_minus_q, _ = cnf.sub_const(s_full, Q)
    return cnf.mux_vec(ge_q, s_minus_q[:Q_BITS], s_full[:Q_BITS])


def ref_feq_256(cnf: CnfBuilder, x0: Sequence[int], x1: Sequence[int]) -> int:
    """Reference 256-bit equality: NOT OR_i (x0[i] XOR x1[i])."""
    diffs = [cnf.xor2(a, b) for a, b in zip(x0, x1)]
    return cnf.neg(cnf.or_all(diffs))


def ref_decompose_u(cnf: CnfBuilder, w: Sequence[int], gamma2: int, delta_w: int, b_w: int, w0_bits: int) -> Tuple[List[int], List[int]]:
    """Direct FIPS 204 Algorithm 36 Decompose(w) -> (w1, u = gamma2 - w0).

    Uses textbook restoring division by alpha = 2*gamma2 (completely independent
    of the generator's bit-level circuits):
      1. Divide w by alpha = 2*gamma2 to get quotient q0 and remainder r0 in [0, alpha).
      2. Centered remainder: if r0 > gamma2, r0_c = r0 - alpha and q_adj = q0 + 1;
         else r0_c = r0 and q_adj = q0. (So w - r0_c = q_adj * alpha.)
      3. Corner case (FIPS 204 line 3): if w - r0_c == q - 1 (i.e. q_adj == delta_w),
         return w1 = 0, w0 = r0_c - 1; else return w1 = q_adj, w0 = r0_c.
      4. Return u = gamma2 - w0 in [0, 2*gamma2].
    """
    alpha = 2 * gamma2
    q_bits = (delta_w).bit_length()  # 6 for 44, 5 for 16
    # Restoring division of 23-bit w by alpha = 2*gamma2
    rem = list(w)  # 23 bits
    quot_bits = [cnf.FALSE] * q_bits
    for bit in range(q_bits - 1, -1, -1):
        shifted = alpha << bit
        if shifted >= (1 << Q_BITS):
            quot_bits[bit] = cnf.FALSE
            continue
        ge = cnf.uge_const(rem, shifted)
        sub_rem, _ = cnf.sub_const(rem, shifted)
        rem = cnf.mux_vec(ge, sub_rem, rem)
        quot_bits[bit] = ge

    # rem is in [0, 2*gamma2 - 1], fits in w0_bits (18 for g2=95232, 19 for g2=261888)
    rem_w = rem[:w0_bits]
    r0_gt = cnf.ugt_const(rem_w, gamma2)

    q_plus_1, _ = cnf.add_const(quot_bits, 1)
    q_adj = cnf.mux_vec(r0_gt, q_plus_1, quot_bits)

    corner = cnf.eq_const(q_adj, delta_w)
    w1_full = cnf.mux_vec(corner, cnf.const_vec(0, q_bits), q_adj)
    w1 = w1_full[:b_w]

    # Compute u = gamma2 - w0 directly in (w0_bits + 1) bits to avoid overflow:
    #   if r0_gt:  w0 = (rem - 2*gamma2) - corner  =>  u = 3*gamma2 - rem + corner
    #   else:      w0 = rem - corner               =>  u = gamma2 - rem + corner
    ext_w = w0_bits + 1
    rem_ext = cnf.zext(rem_w, ext_w)
    u_gt, _ = cnf.sub(cnf.const_vec(3 * gamma2, ext_w), rem_ext)
    u_le, _ = cnf.sub(cnf.const_vec(gamma2, ext_w), rem_ext)
    u_base = cnf.mux_vec(r0_gt, u_gt, u_le)
    u_plus_1, _ = cnf.add_const(u_base, 1)
    u_ext = cnf.mux_vec(corner, u_plus_1, u_base)
    return w1, u_ext[:w0_bits]


def ref_cases(cnf: CnfBuilder, u: Sequence[int], gamma: int, beta: int) -> Tuple[int, int]:
    """Reference boundary case flags hi = [u >= 2*gamma - 2*beta], lo = [u <= 2*beta]."""
    hi = cnf.uge_const(u, 2 * gamma - 2 * beta)
    lo = cnf.ule_const(u, 2 * beta)
    return hi, lo


def ref_thr_dir(
    cnf: CnfBuilder,
    u: Sequence[int],
    hi: int,
    lo: int,
    gamma: int,
    beta: int,
    n: int,
) -> Tuple[List[int], int]:
    """Reference threshold thr (n-1 bits) and direction dir."""
    d_bits = n - 1
    u_low = list(u[:d_bits])
    c_hi = (2 * gamma) & ((1 << d_bits) - 1)
    c_lo = (2 * beta + 1) & ((1 << d_bits) - 1)
    thr_hi, _ = cnf.sub(cnf.const_vec(c_hi, d_bits), u_low)
    thr_lo, _ = cnf.sub(cnf.const_vec(c_lo, d_bits), u_low)
    zero_d = cnf.const_vec(0, d_bits)
    thr_if_not_hi = cnf.mux_vec(lo, thr_lo, zero_d)
    thr = cnf.mux_vec(hi, thr_hi, thr_if_not_hi)
    dir_bit = cnf.neg(hi)
    return thr, dir_bit


def ref_alpha_k(
    cnf: CnfBuilder,
    r0: Sequence[int],
    r1: Sequence[int],
    thr: Sequence[int],
    dir_bit: int,
    n: int,
) -> Tuple[List[int], int]:
    """Reference alpha = (r0 + r1 + thr) mod 2^n and K = alpha[n-1] XOR dir."""
    s01, _ = cnf.add(r0, r1)
    alpha, _ = cnf.add(s01, cnf.zext(thr, n))
    k_bit = cnf.xor2(alpha[n - 1], dir_bit)
    return alpha, k_bit


def ref_gate_inputs(
    cnf: CnfBuilder, alpha_low: Sequence[int], l_lo: int
) -> Tuple[List[int], List[int], List[int], List[int]]:
    """Reference one-hot (E, U) and strict suffix-XOR / thermometer (T_hi, T_lo).

    alpha_low = a_hi * l_lo + a_lo, with l_lo in {16, 32} (power of two).
    E[i] = [a_hi == i], T_hi[i] = [a_hi > i] for i in 0..15.
    U[j] = [a_lo == j], T_lo[j] = [a_lo > j] for j in 0..l_lo-1.
    """
    lo_bits = l_lo.bit_length() - 1
    a_lo = list(alpha_low[:lo_bits])
    a_hi = list(alpha_low[lo_bits:])
    assert len(a_hi) == 4
    e_vec = [cnf.eq_const(a_hi, i) for i in range(16)]
    u_vec = [cnf.eq_const(a_lo, j) for j in range(l_lo)]
    t_hi = [cnf.ugt_const(a_hi, i) for i in range(16)]
    t_lo = [cnf.ugt_const(a_lo, j) for j in range(l_lo)]
    return e_vec, u_vec, t_hi, t_lo


def ref_z_coeff(
    cnf: CnfBuilder,
    ubar: Sequence[int],
    r_val: Sequence[int],
    r0: Sequence[int],
    r1: Sequence[int],
    sp: dict,
    with_gate: bool,
) -> List[int]:
    """Reference z-coefficient preprocessing circuit."""
    flag_r = ref_flag_23(cnf, r_val)
    y0 = ref_subq_23(cnf, cnf.zext(ubar, Q_BITS), r_val)
    u = [cnf.neg(b) for b in ubar]  # u = (2^a - 1) - ubar = gamma1 - y
    hi, lo = ref_cases(cnf, u, sp["gamma1"], sp["beta"])
    thr, dir_bit = ref_thr_dir(cnf, u, hi, lo, sp["gamma1"], sp["beta"], sp["n"])
    alpha, k_bit = ref_alpha_k(cnf, r0, r1, thr, dir_bit, sp["n"])
    alpha_low = alpha[: sp["n"] - 1]
    if not with_gate:
        return [flag_r] + y0 + [k_bit] + alpha_low
    e_vec, _, t_hi, t_lo = ref_gate_inputs(cnf, alpha_low, sp["l_lo"])
    return [flag_r] + y0 + [k_bit] + e_vec + t_hi + t_lo


def ref_w_coeff(
    cnf: CnfBuilder,
    w0_share: Sequence[int],
    n1_share: Sequence[int],
    r0: Sequence[int],
    r1: Sequence[int],
    sp: dict,
    with_gate: bool,
) -> List[int]:
    """Reference w-coefficient preprocessing circuit."""
    flag_w0 = ref_flag_23(cnf, w0_share)
    flag_n1 = ref_flag_23(cnf, n1_share)
    w = ref_subq_23(cnf, w0_share, n1_share)
    w1, u = ref_decompose_u(cnf, w, sp["gamma2"], sp["delta_w"], sp["b_w"], sp["w0_bits"])
    hi, lo = ref_cases(cnf, u, sp["gamma2"], sp["beta"])
    thr, dir_bit = ref_thr_dir(cnf, u, hi, lo, sp["gamma2"], sp["beta"], sp["n"])
    alpha, k_bit = ref_alpha_k(cnf, r0, r1, thr, dir_bit, sp["n"])
    alpha_low = alpha[: sp["n"] - 1]
    if not with_gate:
        return [flag_w0, flag_n1] + w1 + [k_bit] + alpha_low
    e_vec, _, t_hi, t_lo = ref_gate_inputs(cnf, alpha_low, sp["l_lo"])
    return [flag_w0, flag_n1] + w1 + [k_bit] + e_vec + t_hi + t_lo


def ref_c_kg(
    cnf: CnfBuilder,
    t_prime: Sequence[int],
    r_q: Sequence[int],
    r_n: Sequence[int],
    sp: dict,
    is_import: bool,
) -> List[int]:
    """Reference C_kg key generation / import circuit.

    Valid iff t_prime <= 2*eta. When valid and R_q < q:
      s = eta - t_prime in [-eta, eta]
      s_mod_q = s mod q = (eta - t_prime) mod q
      s0_q = (s_mod_q - R_q) mod q
      s0_n = (eta - t_prime - R_n) mod 2^n
    """
    eta = sp["eta"]
    n = sp["n"]
    valid = cnf.ule_const(t_prime, 2 * eta)
    status_bit = cnf.neg(valid) if is_import else valid
    flag_rq = ref_flag_23(cnf, r_q)

    # s_mod_q = (eta - t_prime) mod q = ref_subq_23(eta, t_prime)
    s_mod_q = ref_subq_23(cnf, cnf.const_vec(eta, Q_BITS), cnf.zext(t_prime, Q_BITS))
    s0_q = ref_subq_23(cnf, s_mod_q, r_q)

    # s0_n = (eta - t_prime - R_n) mod 2^n
    s_mod_2n, _ = cnf.sub(cnf.const_vec(eta, n), cnf.zext(t_prime, n))
    s0_n, _ = cnf.sub(s_mod_2n, r_n)
    return [status_bit, flag_rq] + s0_q + s0_n


# ---------------------------------------------------------------------------
# SAT miter runner
# ---------------------------------------------------------------------------

def _find_external_solver() -> Optional[str]:
    for cand in ("cadical", "kissat", "minisat"):
        path = shutil.which(cand)
        if path:
            return path
    return None


def _solve_cnf_with_timeout(
    clauses: List[List[int]],
    num_vars: int,
    timeout_sec: float,
    solver_name: str = "cadical195",
) -> Tuple[str, float]:
    """Solve CNF with wall-clock timeout. Returns ('UNSAT'|'SAT'|'TIMEOUT', elapsed)."""
    t0 = time.perf_counter()
    if HAS_PYSAT:
        with Solver(name=solver_name, bootstrap_with=clauses) as solver:
            timed_out = False

            def _interrupt() -> None:
                nonlocal timed_out
                timed_out = True
                solver.interrupt()

            timer = threading.Timer(timeout_sec, _interrupt)
            timer.start()
            try:
                sat = solver.solve_limited(expect_interrupt=True)
            finally:
                timer.cancel()
            elapsed = time.perf_counter() - t0
            if timed_out or sat is None:
                return "TIMEOUT", elapsed
            return ("SAT" if sat else "UNSAT"), elapsed

    ext = _find_external_solver()
    if ext is None:
        raise RuntimeError("Neither python-sat (pysat) nor cadical/kissat/minisat is available")
    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=True) as fh:
        fh.write(f"p cnf {num_vars} {len(clauses)}\n")
        for cl in clauses:
            fh.write(" ".join(str(x) for x in cl) + " 0\n")
        fh.flush()
        try:
            proc = subprocess.run(
                [ext, fh.name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout_sec,
            )
        except subprocess.TimeoutExpired:
            return "TIMEOUT", time.perf_counter() - t0
        elapsed = time.perf_counter() - t0
        if proc.returncode == 20:
            return "UNSAT", elapsed
        if proc.returncode == 10:
            return "SAT", elapsed
        raise RuntimeError(f"External solver {ext} exited with unexpected code {proc.returncode}")


def _check_miter(
    bristol_path: Path,
    meta: dict,
    kind: str,
    level: Optional[int],
    timeout_sec: float,
    solver_name: str,
) -> Tuple[str, int, float, str]:
    """Build independent reference + netlist miter and run SAT check.

    Returns (result_str, total_in_bits, total_time, domain_note).
    For circuits with range/validity flags, verifies BOTH:
      (a) flag/validity/eq bits unconditionally over all 2^in_bits inputs;
      (b) all outputs under the specification domain preconditions.
    """
    in_ports = [(p["name"], p["width"]) for p in meta["inputs"]]
    total_in = sum(w for _, w in in_ports)
    sp = SPEC_LEVELS[level] if level is not None else None

    def build_and_solve(unconditional_flag_indices: Optional[List[int]]) -> Tuple[str, float]:
        cnf = CnfBuilder()
        in_lits: List[int] = []
        ports: Dict[str, List[int]] = {}
        for pname, pw in in_ports:
            vec = cnf.new_vec(pw)
            ports[pname] = vec
            in_lits.extend(vec)

        net_out = encode_bristol_netlist(cnf, bristol_path, in_lits)

        # Build independent reference outputs and domain precondition literals
        preconds: List[int] = []
        if kind == "flag_23":
            ref_out = [ref_flag_23(cnf, ports["x"])]
        elif kind == "subq_23":
            ref_out = ref_subq_23(cnf, ports["x"], ports["xp"])
            preconds = [cnf.ult_const(ports["x"], Q), cnf.ult_const(ports["xp"], Q)]
        elif kind == "addq_23":
            ref_out = ref_addq_23(cnf, ports["x"], ports["xp"])
            preconds = [cnf.ult_const(ports["x"], Q), cnf.ult_const(ports["xp"], Q)]
        elif kind == "feq_256":
            ref_out = [ref_feq_256(cnf, ports["x0"], ports["x1"])]
        elif kind == "decompose_u":
            assert sp is not None
            w1, u = ref_decompose_u(cnf, ports["w"], sp["gamma2"], sp["delta_w"], sp["b_w"], sp["w0_bits"])
            ref_out = w1 + u
            preconds = [cnf.ult_const(ports["w"], Q)]
        elif kind == "cases_z":
            assert sp is not None
            hi, lo = ref_cases(cnf, ports["u"], sp["gamma1"], sp["beta"])
            ref_out = [hi, lo]
        elif kind == "cases_w":
            assert sp is not None
            hi, lo = ref_cases(cnf, ports["u"], sp["gamma2"], sp["beta"])
            ref_out = [hi, lo]
            preconds = [cnf.ule_const(ports["u"], 2 * sp["gamma2"])]
        elif kind == "thr_dir_z":
            assert sp is not None
            thr, d = ref_thr_dir(cnf, ports["u"], ports["hi"][0], ports["lo"][0], sp["gamma1"], sp["beta"], sp["n"])
            ref_out = thr + [d]
            exp_hi, exp_lo = ref_cases(cnf, ports["u"], sp["gamma1"], sp["beta"])
            preconds = [
                cnf.neg(cnf.xor2(ports["hi"][0], exp_hi)),
                cnf.neg(cnf.xor2(ports["lo"][0], exp_lo)),
            ]
        elif kind == "thr_dir_w":
            assert sp is not None
            thr, d = ref_thr_dir(cnf, ports["u"], ports["hi"][0], ports["lo"][0], sp["gamma2"], sp["beta"], sp["n"])
            ref_out = thr + [d]
            exp_hi, exp_lo = ref_cases(cnf, ports["u"], sp["gamma2"], sp["beta"])
            preconds = [
                cnf.ule_const(ports["u"], 2 * sp["gamma2"]),
                cnf.neg(cnf.xor2(ports["hi"][0], exp_hi)),
                cnf.neg(cnf.xor2(ports["lo"][0], exp_lo)),
            ]
        elif kind == "alpha_k":
            assert sp is not None
            alpha, k_bit = ref_alpha_k(cnf, ports["r0"], ports["r1"], ports["thr"], ports["dir"][0], sp["n"])
            ref_out = alpha + [k_bit]
        elif kind == "gate_inputs":
            assert sp is not None
            e_v, u_v, th_v, tl_v = ref_gate_inputs(cnf, ports["alpha_low"], sp["l_lo"])
            ref_out = e_v + u_v + th_v + tl_v
        elif kind == "add_mod_2n":
            s, _ = cnf.add(ports["x"], ports["y"])
            ref_out = s
        elif kind in ("z_coeff_nogate", "z_coeff"):
            assert sp is not None
            ref_out = ref_z_coeff(cnf, ports["ubar"], ports["R"], ports["r0"], ports["r1"], sp, with_gate=(kind == "z_coeff"))
            preconds = [cnf.ult_const(ports["R"], Q)]
        elif kind in ("w_coeff_nogate", "w_coeff"):
            assert sp is not None
            ref_out = ref_w_coeff(cnf, ports["w0_share"], ports["n1_share"], ports["r0"], ports["r1"], sp, with_gate=(kind == "w_coeff"))
            preconds = [cnf.ult_const(ports["w0_share"], Q), cnf.ult_const(ports["n1_share"], Q)]
        elif kind in ("c_kg_keygen", "c_kg_import"):
            assert sp is not None
            ref_out = ref_c_kg(cnf, ports["t_prime"], ports["R_q"], ports["R_n"], sp, is_import=(kind == "c_kg_import"))
            preconds = [cnf.ule_const(ports["t_prime"], 2 * sp["eta"]), cnf.ult_const(ports["R_q"], Q)]
        elif kind == "level_template":
            assert sp is not None
            z_out = ref_z_coeff(cnf, ports["ubar"], ports["R"], ports["rz0"], ports["rz1"], sp, with_gate=True)
            w_out = ref_w_coeff(cnf, ports["w0_share"], ports["n1_share"], ports["rw0"], ports["rw1"], sp, with_gate=True)
            eq_out = [ref_feq_256(cnf, ports["eq0"], ports["eq1"])]
            ref_out = z_out + w_out + eq_out
            preconds = [
                cnf.ult_const(ports["R"], Q),
                cnf.ult_const(ports["w0_share"], Q),
                cnf.ult_const(ports["n1_share"], Q),
            ]
        else:
            raise ValueError(f"Unknown circuit kind: {kind}")

        assert len(ref_out) == len(net_out), f"{kind}: ref len {len(ref_out)} != net len {len(net_out)}"

        if unconditional_flag_indices is not None:
            # Check flag/validity outputs unconditionally over ALL 2^total_in inputs
            diffs = [cnf.xor2(ref_out[i], net_out[i]) for i in unconditional_flag_indices]
            cnf.assert_true(cnf.or_all(diffs))
            return _solve_cnf_with_timeout(cnf.clauses, cnf.next_var - 1, timeout_sec, solver_name=solver_name)

        for p_lit in preconds:
            cnf.assert_true(p_lit)
        # Non-vacuity check: verify preconditions + circuits are satisfiable
        sat_check, dt_nv = _solve_cnf_with_timeout(cnf.clauses, cnf.next_var - 1, timeout_sec, solver_name=solver_name)
        if sat_check != "SAT":
            return f"VACUOUS({sat_check})", dt_nv
        diffs = [cnf.xor2(r, n) for r, n in zip(ref_out, net_out)]
        cnf.assert_true(cnf.or_all(diffs))
        res_m, dt_m = _solve_cnf_with_timeout(cnf.clauses, cnf.next_var - 1, timeout_sec, solver_name=solver_name)
        return res_m, dt_nv + dt_m

    # Identify unconditional flag/status output indices when preconditions exist
    flag_indices: Optional[List[int]] = None
    domain_note = "all 2^in"
    if kind in ("subq_23", "addq_23"):
        domain_note = "x, xp < q"
    elif kind == "decompose_u":
        domain_note = "w < q"
    elif kind == "cases_w":
        domain_note = "u <= 2*gamma2"
    elif kind == "thr_dir_z":
        domain_note = "(hi, lo) = cases_z(u)"
    elif kind == "thr_dir_w":
        domain_note = "u <= 2*gamma2, (hi, lo) = cases_w(u)"
    elif kind in ("z_coeff_nogate", "z_coeff"):
        flag_indices = [0]  # flag_R
        domain_note = "flag_R all; rest R < q"
    elif kind in ("w_coeff_nogate", "w_coeff"):
        flag_indices = [0, 1]  # flag_w0, flag_n1
        domain_note = "flags all; rest w0, n1 < q"
    elif kind in ("c_kg_keygen", "c_kg_import"):
        flag_indices = [0, 1]  # valid/invalid, flag_Rq
        domain_note = "status+flag all; rest valid & R_q < q"
    elif kind == "level_template":
        # flag_R is index 0; flag_w0, flag_n1 start right after z_coeff; eq is last output
        assert sp is not None
        z_out_len = 1 + Q_BITS + 1 + 16 + 16 + sp["l_lo"]
        total_out = sum(p["width"] for p in meta["outputs"])
        flag_indices = [0, z_out_len, z_out_len + 1, total_out - 1]
        domain_note = "flags+eq all; rest R, w0, n1 < q"

    total_t = 0.0
    if flag_indices is not None:
        res_f, dt_f = build_and_solve(flag_indices)
        total_t += dt_f
        if res_f != "UNSAT":
            return res_f, total_in, total_t, domain_note

    res_main, dt_m = build_and_solve(None)
    total_t += dt_m
    return res_main, total_in, total_t, domain_note


@dataclass
class EquivResult:
    circuit_id: str
    method: str
    in_bits: int
    out_bits: int
    and_count: int
    result: str
    elapsed_sec: float
    domain: str


FAST_CIRCUITS = {
    "shared/flag_23",
    "shared/subq_23",
    "shared/addq_23",
    "shared/feq_256",
    "mldsa44/decompose_u",
    "mldsa65/decompose_u",
    "mldsa44/cases_z",
    "mldsa44/cases_w",
    "mldsa44/thr_dir_z",
    "mldsa44/thr_dir_w",
    "mldsa44/alpha_k",
    "mldsa44/gate_inputs",
    "mldsa44/add_mod_2n",
    "mldsa44/c_kg_keygen",
    "mldsa44/c_kg_import",
    "mldsa44/z_coeff",
    "mldsa44/w_coeff",
}


def collect_manifest_entries(netlists_dir: Path) -> List[Tuple[str, Path, dict, str, Optional[int]]]:
    manifest = json.loads((netlists_dir / "manifest.json").read_text())
    entries: List[Tuple[str, Path, dict, str, Optional[int]]] = []
    for kind, meta in manifest["shared"].items():
        cid = f"shared/{kind}"
        entries.append((cid, netlists_dir / "shared" / f"{kind}.bristol", meta, kind, None))
    for lv_str, circs in manifest["levels"].items():
        lv = int(lv_str)
        for kind, meta in circs.items():
            cid = f"mldsa{lv}/{kind}"
            entries.append((cid, netlists_dir / f"mldsa{lv}" / f"{kind}.bristol", meta, kind, lv))
    return entries


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Formal SAT equivalence verification of Bristol Fashion netlists."
    )
    ap.add_argument(
        "--netlists-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "netlists",
        help="Path to exported netlists directory containing manifest.json.",
    )
    ap.add_argument(
        "--subset",
        choices=("fast", "full"),
        default="fast",
        help="Circuit subset to verify: fast (<60s core gadgets) or full (all 49 netlists).",
    )
    ap.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Per-circuit SAT solver timeout in seconds (default: 300).",
    )
    ap.add_argument(
        "--solver",
        default="cadical195",
        help="PySAT solver backend (default: cadical195).",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON.",
    )
    args = ap.parse_args()

    if not HAS_PYSAT and _find_external_solver() is None:
        print("ERROR: neither python-sat (pysat) nor cadical/kissat/minisat is installed.", file=sys.stderr)
        return 2

    # Sanity check: verify miter detects an injected 1-bit output fault on flag_23.
    flag_path = args.netlists_dir / "shared" / "flag_23.bristol"
    if flag_path.exists():
        cnf_fault = CnfBuilder()
        x_vec = cnf_fault.new_vec(Q_BITS)
        net_f = encode_bristol_netlist(cnf_fault, flag_path, x_vec)
        ref_f = [cnf_fault.neg(ref_flag_23(cnf_fault, x_vec))]  # intentional fault
        cnf_fault.assert_true(cnf_fault.xor2(ref_f[0], net_f[0]))
        f_res, _ = _solve_cnf_with_timeout(cnf_fault.clauses, cnf_fault.next_var - 1, 10.0, solver_name=args.solver)
        assert f_res == "SAT", f"Fault-detection sanity check failed: expected SAT, got {f_res}"

    entries = collect_manifest_entries(args.netlists_dir)
    if args.subset == "fast":
        entries = [e for e in entries if e[0] in FAST_CIRCUITS]

    t_start = time.perf_counter()
    results: List[EquivResult] = []
    for cid, bpath, meta, kind, lv in entries:
        res, in_bits, dt, domain = _check_miter(
            bpath, meta, kind, lv, timeout_sec=args.timeout, solver_name=args.solver
        )
        out_bits = sum(p["width"] for p in meta["outputs"])
        results.append(
            EquivResult(
                circuit_id=cid,
                method=f"SAT({args.solver})",
                in_bits=in_bits,
                out_bits=out_bits,
                and_count=int(meta["and_count"]),
                result="EQUIV (UNSAT)" if res == "UNSAT" else res,
                elapsed_sec=dt,
                domain=domain,
            )
        )
    total_elapsed = time.perf_counter() - t_start
    all_equiv = all(r.result == "EQUIV (UNSAT)" for r in results)

    if args.json:
        print(
            json.dumps(
                {
                    "subset": args.subset,
                    "solver": args.solver,
                    "total_circuits": len(results),
                    "all_equiv": all_equiv,
                    "total_elapsed_sec": round(total_elapsed, 4),
                    "results": [r.__dict__ for r in results],
                },
                indent=2,
            )
        )
    else:
        print(
            f"SAT Netlist Equivalence ({args.subset}, solver={args.solver}, "
            f"{len(results)} circuits, {total_elapsed:.2f}s)"
        )
        print(
            f"{'Circuit':28s} {'Method':16s} {'In':>4s} {'AND':>4s} "
            f"{'Result':14s} {'Time(s)':>8s}  {'Domain'}"
        )
        print("-" * 104)
        for r in results:
            print(
                f"{r.circuit_id:28s} {r.method:16s} {r.in_bits:4d} {r.and_count:4d} "
                f"{r.result:14s} {r.elapsed_sec:8.3f}  {r.domain}"
            )
        print("-" * 104)
        passed = sum(1 for r in results if r.result == "EQUIV (UNSAT)")
        print(f"Summary: {passed}/{len(results)} EQUIV (UNSAT) in {total_elapsed:.2f}s")

    return 0 if all_equiv else 1


if __name__ == "__main__":
    sys.exit(main())
