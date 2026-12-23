"""ML-DSA (FIPS 204) parameters and reference arithmetic for circuit verification."""

from dataclasses import dataclass

Q = 8380417  # 2^23 - 2^13 + 1
Q_BITS = 23
Q_MASK = (1 << Q_BITS) - 1
N_POLY = 256


@dataclass(frozen=True)
class LevelParams:
    name: str
    level: int
    k: int
    l: int
    eta: int
    tau: int
    beta: int
    gamma1: int
    gamma2: int
    b_w: int
    a: int
    w0_bits: int
    n: int
    d_table: int
    m_hi: int
    l_lo: int
    w1_max: int
    # Reference budgets for comparison
    budget_subq: int
    budget_decompose: int
    budget_u: int
    budget_cases_z: int
    budget_cases_w: int
    budget_thr: int
    budget_alpha: int
    budget_z_coeff: int
    budget_w_coeff: int
    budget_cpre: int
    budget_onehot_per_gate: int
    budget_onehot_total: int
    budget_feq: int
    budget_attempt_total: int
    budget_keygen_coeff: int

    @property
    def num_z(self) -> int:
        return self.l * N_POLY

    @property
    def num_w(self) -> int:
        return self.k * N_POLY

    @property
    def num_gates(self) -> int:
        return (self.l + self.k) * N_POLY


PARAMS = {
    44: LevelParams(
        name="ML-DSA-44",
        level=44,
        k=4,
        l=4,
        eta=2,
        tau=39,
        beta=78,
        gamma1=1 << 17,
        gamma2=95232,
        b_w=6,
        a=18,
        w0_bits=18,
        n=9,
        d_table=256,
        m_hi=16,
        l_lo=16,
        w1_max=43,
        budget_subq=46,
        budget_decompose=100,
        budget_u=17,
        budget_cases_z=36,
        budget_cases_w=36,
        budget_thr=15,
        budget_alpha=16,
        budget_z_coeff=135,
        budget_w_coeff=274,
        budget_cpre=418816,
        budget_onehot_per_gate=22,
        budget_onehot_total=45056,
        budget_feq=255,
        budget_attempt_total=464127,
        budget_keygen_coeff=110,
    ),
    65: LevelParams(
        name="ML-DSA-65",
        level=65,
        k=6,
        l=5,
        eta=4,
        tau=49,
        beta=196,
        gamma1=1 << 19,
        gamma2=261888,
        b_w=4,
        a=20,
        w0_bits=19,
        n=10,
        d_table=512,
        m_hi=16,
        l_lo=32,
        w1_max=15,
        budget_subq=46,
        budget_decompose=43,
        budget_u=18,
        budget_cases_z=40,
        budget_cases_w=38,
        budget_thr=17,
        budget_alpha=18,
        budget_z_coeff=143,
        budget_w_coeff=224,
        budget_cpre=527104,
        budget_onehot_per_gate=37,
        budget_onehot_total=104192,
        budget_feq=255,
        budget_attempt_total=631551,
        budget_keygen_coeff=110,
    ),
    87: LevelParams(
        name="ML-DSA-87",
        level=87,
        k=8,
        l=7,
        eta=2,
        tau=60,
        beta=120,
        gamma1=1 << 19,
        gamma2=261888,
        b_w=4,
        a=20,
        w0_bits=19,
        n=9,
        d_table=256,
        m_hi=16,
        l_lo=16,
        w1_max=15,
        budget_subq=46,
        budget_decompose=43,
        budget_u=18,
        budget_cases_z=40,
        budget_cases_w=38,
        budget_thr=15,
        budget_alpha=16,
        budget_z_coeff=139,
        budget_w_coeff=220,
        budget_cpre=699648,
        budget_onehot_per_gate=22,
        budget_onehot_total=84480,
        budget_feq=255,
        budget_attempt_total=784383,
        budget_keygen_coeff=110,
    ),
}


def fips_decompose(w: int, gamma2: int) -> tuple[int, int]:
    """FIPS 204 Algorithm 36: Decompose(w) -> (w1, w0) for w in [0, q)."""
    two_g2 = 2 * gamma2
    r0 = w % two_g2
    if r0 > gamma2:
        r0 -= two_g2
    if w - r0 == Q - 1:
        return 0, r0 - 1
    return (w - r0) // two_g2, r0


def fips_high_bits(w: int, gamma2: int) -> int:
    """FIPS 204 Algorithm 37: HighBits(w)."""
    return fips_decompose(w, gamma2)[0]


def fips_low_bits(w: int, gamma2: int) -> int:
    """FIPS 204 Algorithm 38: LowBits(w)."""
    return fips_decompose(w, gamma2)[1]


def ref_thr_dir(u: int, gamma: int, beta: int) -> tuple[int, int]:
    """Reference threshold and direction for u in [0, 2*gamma]."""
    if u >= 2 * gamma - 2 * beta:
        return 2 * gamma - u, 0
    if u <= 2 * beta:
        return 2 * beta + 1 - u, 1
    return 0, 1


def ref_gate_table(alpha: int, dir_bit: int, n: int, l_lo: int) -> tuple[int, list[int], list[int], list[int]]:
    """Reference comparison-table decomposition inputs (K, E, T_hi, T_lo)."""
    d_table = 1 << (n - 1)
    a_mod = alpha % d_table
    a_hi, a_lo = divmod(a_mod, l_lo)
    e_vec = [int(i == a_hi) for i in range(16)]
    u_vec = [int(j == a_lo) for j in range(l_lo)]
    t_hi = [sum(e_vec[i + 1 :]) & 1 for i in range(16)]
    t_lo = [sum(u_vec[j + 1 :]) & 1 for j in range(l_lo)]
    k_bit = ((alpha >> (n - 1)) & 1) ^ dir_bit
    return k_bit, e_vec, t_hi, t_lo
