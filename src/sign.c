/*
 * Three-round online signing protocol and local completion.
 *
 * Round 1 opens the authenticated shares of w1 with a digest bound to mu;
 * both parties then derive c~ and c. Round 2 opens, per gate j, the masked
 * input xhat_j = r_j + v_j modulo 2^n as a public linear combination of
 * committed values (mask shares and key shares), checked with Galois-ring
 * MACs. Each party looks up its share of the gate output, hashes the G
 * shares into a release key, and in round 3 sends its share of z encrypted
 * under that key together with a direction-specific tag. The two release
 * keys agree exactly when every fail bit is 0, i.e. when both FIPS 204
 * norm tests pass.
 */

#include <stdlib.h>
#include <string.h>

#include "fips204.h"
#include "oracle.h"
#include "prg.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif
#include "tpc.h"

int tpc_party_begin_sign(tpc_party_t *P, const uint32_t *atts, size_t K,
                         tpc_attempt_data_t **out);
int tpc_party_end_sign(tpc_party_t *P);
#ifdef TPC_TESTING
int tpc_party_no_state_allowed(const tpc_party_t *P);
#endif
void tpc_sign_scratch_free(tpc_party_t *P);

static void zeroize(void *ptr, size_t len)
{
    if (ptr != NULL && len > 0U) {
        memset(ptr, 0, len);
        __asm__ __volatile__("" : : "r"(ptr) : "memory");
    }
}

static void zfree(void *ptr, size_t len)
{
    if (ptr != NULL) {
        zeroize(ptr, len);
        free(ptr);
    }
}

#define Z_FIELD_BITS 23U
#define CTX_MAX_BYTES (9U + TPC_PID_BYTES + TPC_MAX_CTILDE_BYTES)

/*
 * Normative lifetime reject-rate monitor (Chernoff-Hoeffding bound):
 *
 * Monitored event:
 *   - Round 1 rejects attempts with ||c t0||_inf >= gamma2 before Round 2;
 *     those attempts do not increment N = passed_r2 or
 *     R = rejected_after_r2.
 *   - Every attempt passing Round 1 (||c t0||_inf < gamma2) and Round 2
 *     increments N = passed_r2.
 *   - Among those, Round 3 increments R = rejected_after_r2 on a Round-3
 *     tag mismatch. This covers the masked norm-check rejections
 *     (||z||_inf >= gamma1 - beta or ||LowBits(w - c s2)||_inf >=
 *     gamma2 - beta) and any malicious Round-3 tag suppression.
 *   - Hint-weight rejections (||h||_1 > omega) are not counted in R. The
 *     hint is a public function of the released z, c and the public key,
 *     fixed before either party sees the peer's Round-3 message, and a
 *     hint-rejected attempt yields no signature that could be filtered.
 *     Before such an attempt goes uncounted, the receiver checks that
 *     HighBits(A z - c t) reproduces c~; a peer that alters its z share
 *     to force the rejection fails this check and the pairing aborts.
 *     Their rate depends on the key through t0 (between 0.13% and 0.64%
 *     per attempt across keys at ML-DSA-44), whereas the norm-check rate
 *     does not: the z-check probability is exactly key-independent and
 *     the r0-check probability depends on the key only through A, within
 *     the Fourier bound p_z * eps_A(L_Z) of its value on a uniform input.
 *     The resulting exact rates are 0.767304 / 0.804645 / 0.741975.
 *
 * Choice of the honest upper bound q and corroboration:
 *   The monitor sets q = 482/625 (0.7712), 8073/10000 (0.8073), and
 *   373/500 (0.7460) for ML-DSA-44 / 65 / 87, about 0.39 / 0.27 / 0.40
 *   percentage points above the exact rates. A peer that suppresses a
 *   fraction f of valid attempts raises the counted rate to
 *   p + (1 - p) f, so suppression above f = (q - p) / (1 - p), that is
 *   1.7% / 1.4% / 1.6% of valid attempts, eventually retires the
 *   pairing. As empirical corroboration, 10,000,000 honest attempts per
 *   level (200 keys x 50,000 attempts; tools/calib) give norm-check
 *   rejection rates given ||c t0||_inf < gamma2 of 0.767230 / 0.804639 /
 *   0.742049, with 99.99% Wilson upper bounds 0.767749 / 0.805126 /
 *   0.742587 and no between-key variation beyond binomial noise.
 *
 * Over N independent honest post-Round-2 attempts, R is stochastically
 * dominated by Binomial(N, q). By the Chernoff-Hoeffding KL-divergence
 * tail bound (Hoeffding 1963, Theorem 1), for any observed rate
 * a = R / N > q:
 *
 *   Pr[Binomial(N, q) >= R] <= exp(-N * D_KL(a || q)),
 *
 * where D_KL(a || q) = a * ln(a / q) + (1 - a) * ln((1 - a) / (1 - q))
 * and D_KL(1 || q) = -ln(q). After at least N_min = 256 attempts, we
 * retire the pairing whenever a > q and N * D_KL(a || q) > 131 * ln(2),
 * so each individual check has a one-sided false-alarm probability below
 * 2^-131. The check repeats after every attempt, so the lifetime
 * probability that an honest pairing is ever retired is larger; an exact
 * computation over the whole sequence of checks certifies it below
 * 2^-128 at the exact theoretical rate plus 2^-14 for all three
 * parameter sets, covering every key outside a 2^-120 fraction of
 * matrices A.
 *
 * Lifetime of N and R: the counters are never reset, and with a state log
 * attached they survive a restart. Before a request sends its first byte
 * the log receives, in the write that records its K attempts as consumed,
 * the counts (N + K, R + K); when the request returns without retiring
 * the pairing, the log receives the true counts. A request cut short by a
 * crash is thus replayed as K monitored and rejected attempts. The rule
 * is monotone in that direction: it fires for (N + K, R + K) at every
 * later point at which it would fire for the true counts.
 */
#define TPC_REJECT_MIN_ATTEMPTS 256ULL
#define TPC_REJECT_LOG2_ALPHA 131ULL
#define TPC_REJECT_INIT_LIMBS 2U
#define TPC_REJECT_STACK_LIMBS 32U

/*
 * Return the honest post-Round-2 rejection threshold as an exact reduced
 * rational q_num / q_den:
 *   ML-DSA-44: 7712 / 10000 = 482 / 625
 *   ML-DSA-65: 8073 / 10000
 *   ML-DSA-87: 7460 / 10000 = 373 / 500
 */
static void expected_reject_prob_rat(const tpc_params_t *p,
                                     uint32_t *q_num, uint32_t *q_den)
{
    switch (p->level) {
        case TPC_LEVEL_44:
            *q_num = 482U;
            *q_den = 625U;
            break;
        case TPC_LEVEL_65:
            *q_num = 8073U;
            *q_den = 10000U;
            break;
        case TPC_LEVEL_87:
            *q_num = 373U;
            *q_den = 500U;
            break;
        default:
            *q_num = 8073U;
            *q_den = 10000U;
            break;
    }
}

/* Exact 96-bit (3 little-endian 32-bit limbs) integer helpers. */
static void u96_mul_u64_u32(uint32_t out[3], uint64_t a, uint32_t b)
{
    uint64_t lo = (a & 0xFFFFFFFFULL) * (uint64_t)b;
    uint64_t hi = (a >> 32) * (uint64_t)b + (lo >> 32);
    out[0] = (uint32_t)lo;
    out[1] = (uint32_t)hi;
    out[2] = (uint32_t)(hi >> 32);
}

static int u96_cmp(const uint32_t a[3], const uint32_t b[3])
{
    size_t i;
    for (i = 3U; i > 0U; i--) {
        if (a[i - 1U] != b[i - 1U]) {
            return (a[i - 1U] > b[i - 1U]) ? 1 : -1;
        }
    }
    return 0;
}

static void u96_add(uint32_t out[3], const uint32_t a[3],
                    const uint32_t b[3])
{
    uint64_t c = (uint64_t)a[0] + (uint64_t)b[0];
    out[0] = (uint32_t)c;
    c = (c >> 32) + (uint64_t)a[1] + (uint64_t)b[1];
    out[1] = (uint32_t)c;
    c = (c >> 32) + (uint64_t)a[2] + (uint64_t)b[2];
    out[2] = (uint32_t)c;
}

static void u96_sub(uint32_t out[3], const uint32_t a[3],
                    const uint32_t b[3])
{
    uint64_t borrow = 0ULL;
    size_t i;
    for (i = 0U; i < 3U; i++) {
        uint64_t sub = (uint64_t)b[i] + borrow;
        uint64_t ai = (uint64_t)a[i];
        if (ai >= sub) {
            out[i] = (uint32_t)(ai - sub);
            borrow = 0ULL;
        } else {
            out[i] = (uint32_t)(((1ULL << 32) + ai) - sub);
            borrow = 1ULL;
        }
    }
}

static unsigned int u96_bitlen(const uint32_t a[3])
{
    size_t i;
    for (i = 3U; i > 0U; i--) {
        uint32_t w = a[i - 1U];
        if (w != 0U) {
            unsigned int bits = (unsigned int)((i - 1U) * 32U);
            while (w != 0U) {
                bits++;
                w >>= 1;
            }
            return bits;
        }
    }
    return 0U;
}

static void u96_shl(uint32_t out[3], const uint32_t a[3],
                    unsigned int shift)
{
    unsigned int ws = shift / 32U;
    unsigned int bs = shift % 32U;
    uint32_t tmp[3] = {0U, 0U, 0U};
    size_t i;
    for (i = 0U; i < 3U; i++) {
        if (i + ws < 3U) {
            tmp[i + ws] |= a[i] << bs;
        }
        if (bs != 0U && i + ws + 1U < 3U) {
            tmp[i + ws + 1U] |= a[i] >> (32U - bs);
        }
    }
    out[0] = tmp[0];
    out[1] = tmp[1];
    out[2] = tmp[2];
}

static void u96_shl1(uint32_t a[3])
{
    a[2] = (a[2] << 1) | (a[1] >> 31);
    a[1] = (a[1] << 1) | (a[0] >> 31);
    a[0] <<= 1;
}

static void u96_shr1(uint32_t a[3])
{
    a[0] = (a[0] >> 1) | (a[1] << 31);
    a[1] = (a[1] >> 1) | (a[2] << 31);
    a[2] >>= 1;
}

/* Multi-limb fixed-point helpers (little-endian base-2^32 limbs). */
static int fp_is_zero(const uint32_t *a, size_t len)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        if (a[i] != 0U) {
            return 0;
        }
    }
    return 1;
}

static int fp_le_u32(const uint32_t *a, size_t len, uint32_t v)
{
    size_t i;
    for (i = 1U; i < len; i++) {
        if (a[i] != 0U) {
            return 0;
        }
    }
    return a[0] <= v;
}

static void fp_add_u32(uint32_t *a, size_t len, uint32_t v)
{
    uint64_t carry = (uint64_t)v;
    size_t i;
    for (i = 0U; i < len && carry != 0ULL; i++) {
        uint64_t cur = (uint64_t)a[i] + carry;
        a[i] = (uint32_t)cur;
        carry = cur >> 32;
    }
}

static void fp_add(uint32_t *acc, const uint32_t *b, size_t len)
{
    uint64_t carry = 0ULL;
    size_t i;
    for (i = 0U; i < len; i++) {
        uint64_t cur = (uint64_t)acc[i] + (uint64_t)b[i] + carry;
        acc[i] = (uint32_t)cur;
        carry = cur >> 32;
    }
}

static void fp_shl1(uint32_t *a, size_t len)
{
    uint32_t carry = 0U;
    size_t i;
    for (i = 0U; i < len; i++) {
        uint32_t next_carry = a[i] >> 31;
        a[i] = (a[i] << 1) | carry;
        carry = next_carry;
    }
}

static int limb_cmp(const uint32_t *a, const uint32_t *b, size_t len)
{
    size_t i;
    for (i = len; i > 0U; i--) {
        if (a[i - 1U] != b[i - 1U]) {
            return (a[i - 1U] > b[i - 1U]) ? 1 : -1;
        }
    }
    return 0;
}

/* Exact accumulation acc[0..acc_len-1] += c * x[0..x_len-1]. */
static void limb_addmul_u32(uint32_t *acc, size_t acc_len,
                            const uint32_t *x, size_t x_len, uint32_t m,
                            size_t shift)
{
    uint64_t carry = 0ULL;
    size_t i;
    for (i = 0U; i < x_len; i++) {
        uint64_t cur = (uint64_t)acc[i + shift] +
                       (uint64_t)x[i] * (uint64_t)m + carry;
        acc[i + shift] = (uint32_t)cur;
        carry = cur >> 32;
    }
    for (i = x_len + shift; carry != 0ULL && i < acc_len; i++) {
        uint64_t cur = (uint64_t)acc[i] + carry;
        acc[i] = (uint32_t)cur;
        carry = cur >> 32;
    }
}

static void limb_addmul_u64(uint32_t *acc, size_t acc_len,
                            const uint32_t *x, size_t x_len, uint64_t c)
{
    limb_addmul_u32(acc, acc_len, x, x_len, (uint32_t)c, 0U);
    limb_addmul_u32(acc, acc_len, x, x_len, (uint32_t)(c >> 32), 1U);
}

/*
 * Outward-rounded fixed-point division for 0 <= num < den < 2^95:
 *   q_lo = floor(num * 2^(32*L) / den),
 *   q_hi = ceil(num * 2^(32*L) / den).
 */
static void fp_div_u96(uint32_t *q_lo, uint32_t *q_hi,
                       const uint32_t num[3], const uint32_t den[3],
                       size_t L)
{
    uint32_t rem[3];
    size_t limb;
    rem[0] = num[0];
    rem[1] = num[1];
    rem[2] = num[2];
    for (limb = L; limb > 0U; limb--) {
        uint32_t word = 0U;
        unsigned int bit;
        for (bit = 32U; bit > 0U; bit--) {
            u96_shl1(rem);
            if (u96_cmp(rem, den) >= 0) {
                u96_sub(rem, rem, den);
                word |= 1U << (bit - 1U);
            }
        }
        q_lo[limb - 1U] = word;
    }
    memcpy(q_hi, q_lo, L * sizeof(uint32_t));
    if ((rem[0] | rem[1] | rem[2]) != 0U) {
        fp_add_u32(q_hi, L, 1U);
    }
}

/*
 * Fixed-point multiplication of two L-limb fractions in [0, 1):
 *   out = floor(a * b / 2^(32*L))  when round_up == 0,
 *   out = ceil(a * b / 2^(32*L))   when round_up != 0.
 * `prod` must point to 2*L scratch limbs; `out` may alias `a` or `b`.
 */
static void fp_mul(uint32_t *out, const uint32_t *a, const uint32_t *b,
                   uint32_t *prod, size_t L, int round_up)
{
    size_t i;
    size_t j;
    memset(prod, 0, 2U * L * sizeof(uint32_t));
    for (i = 0U; i < L; i++) {
        uint64_t carry = 0ULL;
        uint64_t ai = (uint64_t)a[i];
        for (j = 0U; j < L; j++) {
            uint64_t cur =
                (uint64_t)prod[i + j] + ai * (uint64_t)b[j] + carry;
            prod[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        prod[i + L] = (uint32_t)carry;
    }
    memcpy(out, prod + L, L * sizeof(uint32_t));
    if (round_up) {
        uint32_t low_nz = 0U;
        for (i = 0U; i < L; i++) {
            low_nz |= prod[i];
        }
        if (low_nz != 0U) {
            fp_add_u32(out, L, 1U);
        }
    }
}

/* Outward-rounded division of an L-limb integer by a divisor d > 0. */
static void fp_div_small(uint32_t *out, const uint32_t *a, uint32_t d,
                         size_t L, int round_up)
{
    uint64_t rem = 0ULL;
    size_t i;
    for (i = L; i > 0U; i--) {
        uint64_t cur = (rem << 32) | (uint64_t)a[i - 1U];
        out[i - 1U] = (uint32_t)(cur / (uint64_t)d);
        rem = cur % (uint64_t)d;
    }
    if (round_up && rem != 0ULL) {
        fp_add_u32(out, L, 1U);
    }
}

/*
 * Certified outward-rounded enclosure of ln(u / v) * 2^(32*L) for exact
 * 96-bit positive integers with v <= u <= 2*v (so 0 <= ln(u/v) <= ln 2).
 *
 * Uses y = (u - v) / (u + v) in [0, 1/3] and the non-negative series
 *   ln(u / v) = 2 * sum_{k>=0} y^(2k+1) / (2k + 1).
 * `scratch` must provide 7*L limbs.
 */
static void fp_ln_enclosure(uint32_t *ln_lo, uint32_t *ln_hi,
                            const uint32_t u[3], const uint32_t v[3],
                            uint32_t *scratch, size_t L)
{
    uint32_t num[3];
    uint32_t den[3];
    uint32_t *y_lo = scratch;
    uint32_t *y_hi = y_lo + L;
    uint32_t *y2 = y_hi + L;
    uint32_t *pow_cur = y2 + L;
    uint32_t *term = pow_cur + L;
    uint32_t *prod = term + L;
    uint32_t k;

    u96_sub(num, u, v);
    if ((num[0] | num[1] | num[2]) == 0U) {
        memset(ln_lo, 0, L * sizeof(uint32_t));
        memset(ln_hi, 0, L * sizeof(uint32_t));
        return;
    }
    u96_add(den, u, v);
    fp_div_u96(y_lo, y_hi, num, den, L);

    /* Lower bound: floor every intermediate product and quotient. */
    memcpy(ln_lo, y_lo, L * sizeof(uint32_t));
    memcpy(pow_cur, y_lo, L * sizeof(uint32_t));
    fp_mul(y2, y_lo, y_lo, prod, L, 0);
    for (k = 1U;; k++) {
        fp_mul(pow_cur, pow_cur, y2, prod, L, 0);
        if (fp_is_zero(pow_cur, L)) {
            break;
        }
        fp_div_small(term, pow_cur, 2U * k + 1U, L, 0);
        if (fp_is_zero(term, L)) {
            break;
        }
        fp_add(ln_lo, term, L);
    }
    fp_shl1(ln_lo, L);

    /*
     * Upper bound: ceil every intermediate product and quotient.
     * Since y <= 1/3, once pow_cur <= k the exact tail satisfies
     *   sum_{j>=k} y^(2j+1)/(2j+1) <= (9/8) * y^(2k+1)/(2k+1)
     *                              <= (9/8) * k * 2^(-32L) / (2k+1)
     *                              < 2^(-32L),
     * so adding 1 ULP strictly upper-bounds all omitted terms.
     */
    memcpy(ln_hi, y_hi, L * sizeof(uint32_t));
    memcpy(pow_cur, y_hi, L * sizeof(uint32_t));
    fp_mul(y2, y_hi, y_hi, prod, L, 1);
    for (k = 1U;; k++) {
        fp_mul(pow_cur, pow_cur, y2, prod, L, 1);
        if (fp_le_u32(pow_cur, L, k)) {
            fp_add_u32(ln_hi, L, 1U);
            break;
        }
        fp_div_small(term, pow_cur, 2U * k + 1U, L, 1);
        fp_add(ln_hi, term, L);
    }
    fp_shl1(ln_hi, L);
}

/*
 * Attempt to decide
 *   R * ln(a1 / b1) > (N - R) * ln(a2 / v2) + k2 * ln(2)
 * using L fractional limbs (32*L bits).
 * Returns 1 if strictly greater, 0 if less or equal, or -1 if the
 * certified interval straddles equality and higher precision is needed.
 */
static int kl_decide_at_precision(uint64_t r, uint64_t n_minus_r,
                                  uint64_t k2, const uint32_t a1[3],
                                  const uint32_t b1[3],
                                  const uint32_t a2[3],
                                  const uint32_t v2[3], size_t L,
                                  uint32_t *work)
{
    static const uint32_t two_u96[3] = {2U, 0U, 0U};
    static const uint32_t one_u96[3] = {1U, 0U, 0U};
    size_t acc_len = L + 3U;
    uint32_t *ln1_lo = work;
    uint32_t *ln1_hi = ln1_lo + L;
    uint32_t *ln2_lo = ln1_hi + L;
    uint32_t *ln2_hi = ln2_lo + L;
    uint32_t *ln_two_lo = ln2_hi + L;
    uint32_t *ln_two_hi = ln_two_lo + L;
    uint32_t *lhs_lo = ln_two_hi + L;
    uint32_t *lhs_hi = lhs_lo + acc_len;
    uint32_t *rhs_lo = lhs_hi + acc_len;
    uint32_t *rhs_hi = rhs_lo + acc_len;
    uint32_t *scratch = rhs_hi + acc_len;

    fp_ln_enclosure(ln1_lo, ln1_hi, a1, b1, scratch, L);
    fp_ln_enclosure(ln2_lo, ln2_hi, a2, v2, scratch, L);
    fp_ln_enclosure(ln_two_lo, ln_two_hi, two_u96, one_u96, scratch, L);

    memset(lhs_lo, 0, acc_len * sizeof(uint32_t));
    memset(lhs_hi, 0, acc_len * sizeof(uint32_t));
    memset(rhs_lo, 0, acc_len * sizeof(uint32_t));
    memset(rhs_hi, 0, acc_len * sizeof(uint32_t));

    limb_addmul_u64(lhs_lo, acc_len, ln1_lo, L, r);
    limb_addmul_u64(lhs_hi, acc_len, ln1_hi, L, r);

    limb_addmul_u64(rhs_lo, acc_len, ln2_lo, L, n_minus_r);
    limb_addmul_u64(rhs_lo, acc_len, ln_two_lo, L, k2);

    limb_addmul_u64(rhs_hi, acc_len, ln2_hi, L, n_minus_r);
    limb_addmul_u64(rhs_hi, acc_len, ln_two_hi, L, k2);

    if (limb_cmp(lhs_lo, rhs_hi, acc_len) > 0) {
        return 1;
    }
    if (limb_cmp(lhs_hi, rhs_lo, acc_len) <= 0) {
        return 0;
    }
    return -1;
}

static int reject_rate_exceeded(const tpc_params_t *p, uint64_t attempts,
                                uint64_t rejected)
{
    uint32_t q_num;
    uint32_t q_den;
    uint64_t floor_nq;
    uint64_t r_eval;
    uint64_t n_minus_r;
    uint64_t k2;
    uint32_t a1[3];
    uint32_t b1[3];
    uint32_t a2[3];
    uint32_t b2[3];
    uint32_t v2[3];
    unsigned int e2;
    size_t L;
    uint32_t stack_work[17U * TPC_REJECT_STACK_LIMBS + 12U];

    if (p == NULL || attempts < TPC_REJECT_MIN_ATTEMPTS) {
        return 0;
    }
    expected_reject_prob_rat(p, &q_num, &q_den);

    /*
     * Exact overflow-free check for rejected <= attempts * q:
     *   floor(N * q_num / q_den) = (N / q_den) * q_num
     *                            + ((N % q_den) * q_num) / q_den.
     * With q_den <= 10000 and q_num < q_den, (N % q_den) * q_num < 10^8.
     */
    floor_nq =
        (attempts / (uint64_t)q_den) * (uint64_t)q_num +
        ((attempts % (uint64_t)q_den) * (uint64_t)q_num) / (uint64_t)q_den;
    if (rejected <= floor_nq) {
        return 0;
    }

    if (rejected >= attempts) {
        /*
         * Boundary R = N (clamping any R > N to a = 1):
         *   N * D_KL(1 || q) = N * ln(q_den / q_num) > 131 * ln(2).
         * At N = 256 this is not yet exceeded (first retirement is at
         * N = 350 / 425 / 310 for ML-DSA-44 / 65 / 87). Since q >=
         * 373/500 > 1/2, 1 < q_den / q_num <= 500/373 < 2, so the same
         * interval evaluator decides the inequality with n_minus_r = 0.
         */
        r_eval = attempts;
        n_minus_r = 0ULL;
        a1[0] = q_den;
        a1[1] = 0U;
        a1[2] = 0U;
        b1[0] = q_num;
        b1[1] = 0U;
        b1[2] = 0U;
        a2[0] = 1U;
        a2[1] = 0U;
        a2[2] = 0U;
        v2[0] = 1U;
        v2[1] = 0U;
        v2[2] = 0U;
        k2 = TPC_REJECT_LOG2_ALPHA;
    } else {
        /*
         * Now 256 <= N < 2^64 and floor(N*q) < R < N. Rewrite
         *   N * D_KL(R/N || q) > 131 * ln(2)
         * as
         *   R * ln(a1/b1) > (N - R) * ln(a2/v2)
         *                   + (131 + (N - R) * e2) * ln(2),
         * where:
         *   a1 = R * q_den, b1 = N * q_num (so 1 < a1/b1 < 500/373 < 2);
         *   a2 = N * (q_den - q_num), b2 = (N - R) * q_den;
         *   v2 = b2 * 2^e2 with v2 <= a2 < 2*v2 (so 1 <= a2/v2 < 2).
         * All 96-bit products are below 10000 * 2^64 < 2^78, so a1 + b1
         * and a2 + v2 are below 2^79 < 2^95. Since e2 <= 2^(e2 - 1) for
         * e2 >= 1 and (N - R) * 2^e2 <= N * (1 - q) < 0.254 * 2^64,
         * (N - R) * e2 <= N * (1 - q) / 2 < 2^62, so k2 fits in uint64_t
         * and (N - R) + k2 < 2^65 fits in the L + 3 limb accumulator.
         */
        r_eval = rejected;
        n_minus_r = attempts - rejected;
        u96_mul_u64_u32(a1, rejected, q_den);
        u96_mul_u64_u32(b1, attempts, q_num);
        u96_mul_u64_u32(a2, attempts, q_den - q_num);
        u96_mul_u64_u32(b2, n_minus_r, q_den);

        e2 = u96_bitlen(a2) - u96_bitlen(b2);
        u96_shl(v2, b2, e2);
        if (u96_cmp(v2, a2) > 0) {
            e2--;
            u96_shr1(v2);
        }
        k2 = TPC_REJECT_LOG2_ALPHA + n_minus_r * (uint64_t)e2;
    }

    /*
     * Adaptive-precision outward-rounded interval evaluation. For the
     * reduced rational thresholds q = q_num / q_den in {482/625,
     * 8073/10000, 373/500}, exact equality N * D_KL(R/N || q) = 131*ln(2)
     * has no integer solution with 0 < R <= N and R > N*q:
     *   - For R = N: q_den^N = 2^131 * q_num^N is impossible by 5-adic
     *     valuation (5 | q_den, 5 nmid 2 * q_num).
     *   - For 0 < R < N: letting d = gcd(R, N), r' = R/d, s' = (N-R)/d,
     *     n' = N/d, the equality reads R^R (N-R)^(N-R) q_den^N =
     *     2^131 N^N q_num^R (q_den - q_num)^(N-R); cancelling d^N and
     *     comparing odd-prime valuations (the power of 2 plays no role)
     *     forces odd(n') = odd(q_den),
     *     odd(s') = odd(q_den - q_num), and odd(r') = odd(q_num) (using
     *     q_num in {2*241, 3^3*13*23, 373}, q_den - q_num in {11*13,
     *     41*47, 127}, q_den in {5^4, 2^4*5^4, 2^2*5^3}). Parity then
     *     leaves only (r', s', n') = (q_num, q_den - q_num, q_den),
     *     contradicting R > N*q.
     * Doubling L is therefore guaranteed to resolve the inequality.
     */
    for (L = TPC_REJECT_INIT_LIMBS;; L *= 2U) {
        int res;
        if (L <= TPC_REJECT_STACK_LIMBS) {
            res = kl_decide_at_precision(r_eval, n_minus_r, k2, a1, b1, a2,
                                         v2, L, stack_work);
        } else {
            size_t words = 17U * L + 12U;
            uint32_t *heap_work;
            if (L > (SIZE_MAX / sizeof(uint32_t) - 12U) / 17U) {
                return 1;
            }
            heap_work = (uint32_t *)malloc(words * sizeof(uint32_t));
            if (heap_work == NULL) {
                return 1;
            }
            res = kl_decide_at_precision(r_eval, n_minus_r, k2, a1, b1, a2,
                                         v2, L, heap_work);
            free(heap_work);
        }
        if (res >= 0) {
            return res;
        }
    }
}

#ifdef TPC_TESTING
int tpc_test_reject_rate_exceeded(const tpc_params_t *p, uint64_t attempts,
                                  uint64_t rejected)
{
    return reject_rate_exceeded(p, attempts, rejected);
}
#endif

size_t tpc_r1_payload_bytes(const tpc_params_t *p)
{
    return p->w1_bits * p->k * TPC_N / 8U + TPC_HASH_BYTES;
}

size_t tpc_r2_payload_bytes(const tpc_params_t *p)
{
    return p->gates * p->n / 8U + TPC_HASH_BYTES;
}

size_t tpc_r3_payload_bytes(const tpc_params_t *p)
{
    return Z_FIELD_BITS * p->l * TPC_N / 8U + TPC_TAG_BYTES;
}

static void put_u32(uint8_t *o, uint32_t v)
{
    o[0] = (uint8_t)(v & 0xFFU);
    o[1] = (uint8_t)((v >> 8) & 0xFFU);
    o[2] = (uint8_t)((v >> 16) & 0xFFU);
    o[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t get_u32(const uint8_t *in)
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

static void put_hdr(uint8_t *f, uint8_t type, uint8_t sender, size_t count,
                    const uint8_t pid[TPC_PID_BYTES])
{
    f[0] = type;
    f[1] = TPC_FRAME_VERSION;
    f[2] = sender;
    f[3] = (uint8_t)(count & 0xFFU);
    f[4] = (uint8_t)((count >> 8) & 0xFFU);
    memcpy(f + 5, pid, TPC_PID_BYTES);
}

static int check_hdr(const uint8_t *f, uint8_t type, uint8_t sender,
                     size_t count, const uint8_t pid[TPC_PID_BYTES])
{
    return f[0] == type && f[1] == TPC_FRAME_VERSION && f[2] == sender &&
           ((size_t)f[3] | ((size_t)f[4] << 8)) == count &&
           memcmp(f + 5, pid, TPC_PID_BYTES) == 0;
}

static int ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t d = 0U;
    size_t i;
    for (i = 0U; i < len; i++) {
        d = (uint8_t)(d | (a[i] ^ b[i]));
    }
    return d == 0U;
}

/* Per-attempt working state of one request. */
typedef struct {
    uint32_t att;
    tpc_attempt_data_t *d;
    /* passed round 1: the c t0 test holds */
    int live;
    /* TPC_SIGNED, TPC_REJECTED, or 0 while pending */
    int outcome;
    uint8_t ctilde[TPC_MAX_CTILDE_BYTES];
    tpc_chal_t c;
    int32_t ct0[TPC_MAX_K * TPC_N];
    int32_t z_own[TPC_MAX_L * TPC_N];
    uint16_t *xhat;
    uint8_t *pad_own;
    uint8_t *pad_peer;
    uint8_t tag_own[TPC_TAG_BYTES];
    uint8_t tag_peer[TPC_TAG_BYTES];
} work_t;

typedef struct {
    tpc_party_t *P;
    tpc_net_t *net;
    const tpc_params_t *p;
    work_t *w;
    size_t K;
    uint8_t mu[TPC_MU_BYTES];
    /* max(w1 wires, G) blocks */
    tpc_block128_t *blk;
    uint8_t *sbuf;
    uint8_t *rbuf;
} sign_ctx_t;

/* Reusable per-party working buffers owned by tpc_party_t. */
typedef struct {
    size_t cap_K;
    size_t maxrec;
    size_t padlen;
    size_t nblk;
    work_t *w;
    tpc_block128_t *blk;
    uint8_t *sbuf;
    uint8_t *rbuf;
    uint8_t *pad_own_buf;
    uint8_t *pad_peer_buf;
} sign_scratch_t;

static int exchange(sign_ctx_t *S, unsigned int round, size_t slen,
                    size_t rlen)
{
#ifdef TPC_TESTING
    if (S->P->tamper != NULL) {
        S->P->tamper(S->P->tamper_ctx, round, S->sbuf, slen);
    }
#else
    (void)round;
#endif
    return tpc_net_exchange(S->net, S->sbuf, slen, S->rbuf, rlen);
}

/* acc[j] (+/-)= (c * in)[j] on (l + k) polynomials of `width`-element
 * coefficients: minus on the l z polynomials, plus on the k w ones. */
static void chal_comb(const tpc_params_t *p, const tpc_chal_t *c,
                      uint16_t *acc, const uint16_t *in, size_t width)
{
    size_t r;
    for (r = 0U; r < p->l + p->k; r++) {
        tpc_chal_mul_acc_u16(acc + r * TPC_N * width, c,
                             in + r * TPC_N * width, width,
                             (r < p->l) ? -1 : 1);
    }
}

static void mask_u16(uint16_t *v, size_t n, unsigned int bits)
{
    uint16_t m = (uint16_t)((1U << bits) - 1U);
    size_t i;
    for (i = 0U; i < n; i++) {
        v[i] = (uint16_t)(v[i] & m);
    }
}

/*
 * ---------------------------------------------------------------- R1 --
 */

static int round1(sign_ctx_t *S)
{
    const tpc_params_t *p = S->p;
    tpc_party_t *P = S->P;
    size_t nw = p->w1_bits * p->k * TPC_N;
    size_t shb = nw / 8U;
    size_t rec = TPC_RECORD_HDR_BYTES + tpc_r1_payload_bytes(p);
    size_t flen = TPC_FRAME_HDR_BYTES + S->K * rec;
    uint8_t peer = (uint8_t)(1U - P->id);
    size_t k;

    put_hdr(S->sbuf, 0x01U, P->id, S->K, P->pid);
    for (k = 0U; k < S->K; k++) {
        uint8_t *o = S->sbuf + TPC_FRAME_HDR_BYTES + k * rec;
        put_u32(o, S->w[k].att);
        memcpy(o + 4, S->w[k].d->w1_bits, shb);
        tpc_oracle_dig(o + 4 + shb, P->pid, S->w[k].att, P->id, S->mu,
                       S->w[k].d->w1_mac, nw);
    }
    if (exchange(S, 1U, flen, flen) != 0 ||
        !check_hdr(S->rbuf, 0x01U, peer, S->K, P->pid)) {
        return -1;
    }
    for (k = 0U; k < S->K; k++) {
        work_t *w = &S->w[k];
        const uint8_t *in = S->rbuf + TPC_FRAME_HDR_BYTES + k * rec;
        const uint8_t *sh = in + 4;
        uint8_t dig[TPC_HASH_BYTES];
        uint8_t w1enc[TPC_MAX_K * TPC_N];
        size_t b;
        size_t r;
        int32_t worst = 0;

        if (get_u32(in) != w->att) {
            return -1;
        }
        for (b = 0U; b < nw; b++) {
            uint64_t bit =
                (uint64_t)(((unsigned int)sh[b >> 3] >> (b & 7U)) & 1U);
            uint64_t m = 0ULL - bit;
            tpc_block128_t k0 = w->d->w1_key[b];
            S->blk[b] = tpc_block128_from_u64(k0.lo ^ (P->delta.lo & m),
                                              k0.hi ^ (P->delta.hi & m));
        }
        tpc_oracle_dig(dig, P->pid, w->att, peer, S->mu, S->blk, nw);
        if (!ct_memeq(dig, sh + shb, TPC_HASH_BYTES)) {
            return -1;
        }
        /* Wire (coeff * w1_bits + b) is bit b of coefficient coeff, so the
         * XOR of the two packed share strings is exactly w1Encode(w1). */
        for (b = 0U; b < shb; b++) {
            w1enc[b] = (uint8_t)(w->d->w1_bits[b] ^ sh[b]);
        }
        tpc_fips_h2(w->ctilde, p->ctilde_bytes, S->mu, TPC_MU_BYTES, w1enc,
                    shb);
        tpc_fips_sample_in_ball(&w->c, p, w->ctilde);
        for (r = 0U; r < p->k; r++) {
            tpc_chal_mul_i32(w->ct0 + r * TPC_N, &w->c, P->t0 + r * TPC_N);
        }
        for (b = 0U; b < p->k * TPC_N; b++) {
            int32_t a = (w->ct0[b] < 0) ? -w->ct0[b] : w->ct0[b];
            worst = (a > worst) ? a : worst;
        }
        if (worst >= p->gamma2) {
            w->outcome = TPC_REJECTED;
        } else {
            w->live = 1;
        }
    }
    return 0;
}

/*
 * ---------------------------------------------------------------- R2 --
 */

static void r2_build(sign_ctx_t *S, work_t *w, uint8_t *o)
{
    const tpc_params_t *p = S->p;
    tpc_party_t *P = S->P;
    size_t G = p->gates;
    uint8_t ctx[CTX_MAX_BYTES];
    size_t ctxlen;
    size_t j;
    size_t t;

    /* xhat^i = r^i + v^i, v^0 = (beta - c s1^0 || beta + c s2^0),
     * v^1 = (-c s1^1 || c s2^1); computed in place inside w->d->r. */
    chal_comb(p, &w->c, w->xhat, P->sn, 1U);
    if (P->id == 0U) {
        for (j = 0U; j < G; j++) {
            w->xhat[j] = (uint16_t)(w->xhat[j] + (uint16_t)p->beta);
        }
    }
    mask_u16(w->xhat, G, p->n);

    /* MACs of the same public combinations (in place in w->d->r_mac);
     * the constant has no MAC. Mask each repetition slice while hot in
     * cache. */
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        uint16_t *mt = w->d->r_mac + t * G * TPC_GR_DEG;
        chal_comb(p, &w->c, mt, P->sn_mac + t * G * TPC_GR_DEG,
                  TPC_GR_DEG);
        mask_u16(mt, G * TPC_GR_DEG, p->n);
    }

    {
        uint32_t tmp[TPC_MAX_K * TPC_N + TPC_MAX_L * TPC_N];
        for (j = 0U; j < G; j++) {
            tmp[j] = w->xhat[j];
        }
        put_u32(o, w->att);
        tpc_pack_bits(o + 4, tmp, G, p->n);
    }
    ctxlen =
        tpc_oracle_ctx_r2(ctx, P->pid, w->att, w->ctilde, p->ctilde_bytes);
    tpc_oracle_mac(o + 4 + G * p->n / 8U, ctx, ctxlen, P->id, w->d->r_mac,
                   TPC_MAC_REPS * G);
}

/* Verify the peer's opening; on success derive the release values. */
static int r2_check(sign_ctx_t *S, work_t *w, const uint8_t *in)
{
    const tpc_params_t *p = S->p;
    tpc_party_t *P = S->P;
    size_t G = p->gates;
    uint8_t peer = (uint8_t)(1U - P->id);
    uint8_t ctx[CTX_MAX_BYTES];
    uint8_t hm[TPC_HASH_BYTES];
    uint8_t krel[TPC_HASH_BYTES];
    uint8_t tg0[TPC_TAG_BYTES];
    uint8_t tg1[TPC_TAG_BYTES];
    uint32_t X[TPC_MAX_K * TPC_N + TPC_MAX_L * TPC_N];
    uint16_t cst = (peer == 0U) ? (uint16_t)p->beta : 0U;
    uint16_t nmask = (uint16_t)((1U << p->n) - 1U);
    uint32_t dmask = p->D - 1U;
    size_t padlen = Z_FIELD_BITS * p->l * TPC_N / 8U;
    size_t ctxlen;
    size_t j;
    size_t t;
    unsigned int e;

    if (get_u32(in) != w->att) {
        return -1;
    }
    tpc_unpack_bits(X, in + 4, G, p->n);

    /* Key of each combination (in place in w->d->r_key):
     * K' = sum a K + c0 Lambda; then N' = K' - X Lambda must equal the
     * sender's MAC. Fuse masking into the same cache-hot pass. */
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        uint16_t *kt = w->d->r_key + t * G * TPC_GR_DEG;
        uint8_t lam = P->lambda[t];
        uint16_t lmask[TPC_GR_DEG];
        for (e = 0U; e < TPC_GR_DEG; e++) {
            lmask[e] = (uint16_t)(0U - (((unsigned int)lam >> e) & 1U));
        }
        chal_comb(p, &w->c, kt, P->sn_key + t * G * TPC_GR_DEG,
                  TPC_GR_DEG);
        for (j = 0U; j < G; j++) {
            uint16_t coef = (uint16_t)(cst - (uint16_t)X[j]);
            uint16_t *row = kt + j * TPC_GR_DEG;
            for (e = 0U; e < TPC_GR_DEG; e++) {
                row[e] = (uint16_t)((row[e] + (coef & lmask[e])) & nmask);
            }
        }
    }
    ctxlen =
        tpc_oracle_ctx_r2(ctx, P->pid, w->att, w->ctilde, p->ctilde_bytes);
    tpc_oracle_mac(hm, ctx, ctxlen, peer, w->d->r_key, TPC_MAC_REPS * G);
    if (!ct_memeq(hm, in + 4 + G * p->n / 8U, TPC_HASH_BYTES)) {
        return -1;
    }
    P->passed_r2++;

    /* Gate: sigma^i_j = sigma^i_j[x_j] xor pub_j Delta_i. */
    for (j = 0U; j < G; j++) {
        uint16_t xh = (uint16_t)((w->xhat[j] + X[j]) & nmask);
        uint32_t pub = ((uint32_t)(xh >> (p->n - 1U)) & 1U) ^ 1U;
        tpc_block128_t s = w->d->table[j * p->D + ((uint32_t)xh & dmask)];
        tpc_block128_t m =
            tpc_block128_from_u64(P->delta.lo & (0ULL - (uint64_t)pub),
                                  P->delta.hi & (0ULL - (uint64_t)pub));
        S->blk[j] = tpc_block128_xor(s, m);
    }
    tpc_oracle_rel(krel, P->pid, w->att, w->ctilde, p->ctilde_bytes,
                   S->blk, G);
    if (P->id == 0U) {
        tpc_oracle_xof(tg0, tg1, w->pad_own, w->pad_peer, padlen, P->pid,
                       w->att, krel);
        memcpy(w->tag_own, tg0, TPC_TAG_BYTES);
        memcpy(w->tag_peer, tg1, TPC_TAG_BYTES);
    } else {
        tpc_oracle_xof(tg0, tg1, w->pad_peer, w->pad_own, padlen, P->pid,
                       w->att, krel);
        memcpy(w->tag_own, tg1, TPC_TAG_BYTES);
        memcpy(w->tag_peer, tg0, TPC_TAG_BYTES);
    }
    memset(krel, 0, sizeof(krel));
    return 0;
}

static int round2(sign_ctx_t *S, size_t nlive)
{
    const tpc_params_t *p = S->p;
    tpc_party_t *P = S->P;
    size_t rec = TPC_RECORD_HDR_BYTES + tpc_r2_payload_bytes(p);
    size_t flen = TPC_FRAME_HDR_BYTES + nlive * rec;
    uint8_t peer = (uint8_t)(1U - P->id);
    size_t k;
    size_t idx = 0U;

    put_hdr(S->sbuf, 0x02U, P->id, nlive, P->pid);
    for (k = 0U; k < S->K; k++) {
        if (S->w[k].live) {
            r2_build(S, &S->w[k],
                     S->sbuf + TPC_FRAME_HDR_BYTES + idx * rec);
            idx++;
        }
    }
    if (exchange(S, 2U, flen, flen) != 0 ||
        !check_hdr(S->rbuf, 0x02U, peer, nlive, P->pid)) {
        return -1;
    }
    idx = 0U;
    for (k = 0U; k < S->K; k++) {
        if (S->w[k].live) {
            if (r2_check(S, &S->w[k],
                         S->rbuf + TPC_FRAME_HDR_BYTES + idx * rec) != 0) {
                return -1;
            }
            idx++;
        }
    }
    return 0;
}

/*
 * ---------------------------------------------------------------- R3 --
 */

static void r3_build(sign_ctx_t *S, work_t *w, uint8_t *o)
{
    const tpc_params_t *p = S->p;
    tpc_party_t *P = S->P;
    size_t lN = p->l * TPC_N;
    size_t padlen = Z_FIELD_BITS * lN / 8U;
    int32_t tmp[TPC_N];
    uint32_t fields[TPC_MAX_L * TPC_N];
    size_t r;
    size_t m;

    /* z^i = y^i + c s1^i mod q */
    for (r = 0U; r < p->l; r++) {
        tpc_chal_mul_i32(tmp, &w->c, P->s1q + r * TPC_N);
        for (m = 0U; m < TPC_N; m++) {
            w->z_own[r * TPC_N + m] = tpc_mod_q(
                (int64_t)w->d->y[r * TPC_N + m] + (int64_t)tmp[m]);
        }
    }
    for (m = 0U; m < lN; m++) {
        fields[m] = (uint32_t)w->z_own[m];
    }
    put_u32(o, w->att);
    tpc_pack_bits(o + 4, fields, lN, Z_FIELD_BITS);
    tpc_xor_bytes_inplace(o + 4, w->pad_own, padlen);
    memcpy(o + 4 + padlen, w->tag_own, TPC_TAG_BYTES);
}

/*
 * Local completion of one attempt. Returns TPC_SIGNED (sig written),
 * TPC_REJECTED (peer tag mismatch), COMPLETE_HINT_REJECTED (public
 * hint-weight rejection, not counted by the reject-rate monitor), or
 * TPC_ABORT.
 */
#define COMPLETE_HINT_REJECTED 2
static int complete(sign_ctx_t *S, work_t *w, const uint8_t *in,
                    const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                    size_t ctxlen, uint8_t *sig)
{
    const tpc_params_t *p = S->p;
    tpc_party_t *P = S->P;
    size_t lN = p->l * TPC_N;
    size_t padlen = Z_FIELD_BITS * lN / 8U;
    uint8_t buf[Z_FIELD_BITS * TPC_MAX_L * TPC_N / 8U];
    uint32_t fields[TPC_MAX_L * TPC_N];
    int32_t z[TPC_MAX_L * TPC_N];
    int32_t az[TPC_MAX_K * TPC_N];
    int32_t ctv[TPC_N];
    uint8_t h[TPC_MAX_K * TPC_N];
    size_t m;
    size_t r;
    size_t wt = 0U;

    if (get_u32(in) != w->att) {
        return TPC_ABORT;
    }
    /* 1. tag of the peer's direction */
    if (!ct_memeq(in + 4 + padlen, w->tag_peer, TPC_TAG_BYTES)) {
        return TPC_REJECTED;
    }
    /* 2. decrypt the peer's share; every field must be canonical */
    tpc_xor_bytes(buf, in + 4, w->pad_peer, padlen);
    tpc_unpack_bits(fields, buf, lN, Z_FIELD_BITS);
    for (m = 0U; m < lN; m++) {
        if (fields[m] >= TPC_Q_U32) {
            return TPC_ABORT;
        }
        z[m] = tpc_center_q(tpc_add_mod(w->z_own[m], (int32_t)fields[m]));
        if (z[m] >= p->gamma1 - p->beta || -z[m] >= p->gamma1 - p->beta) {
            return TPC_ABORT;
        }
    }
    /* 3. h = MakeHint(-c t0, A z - c t + c t0) */
    tpc_fips_matvec(az, P->a_ntt, z, p);
    for (r = 0U; r < p->k; r++) {
        tpc_chal_mul_i32(ctv, &w->c, P->t + r * TPC_N);
        for (m = 0U; m < TPC_N; m++) {
            size_t j = r * TPC_N + m;
            int32_t rr = tpc_mod_q((int64_t)az[j] - (int64_t)ctv[m] +
                                   (int64_t)w->ct0[j]);
            int32_t zz = tpc_mod_q(-(int64_t)w->ct0[j]);
            h[j] = (uint8_t)tpc_fips_make_hint(zz, rr, p->gamma2);
            wt += h[j];
        }
    }
#ifdef TPC_TESTING
    if (wt > p->omega || P->force_hint_reject) {
#else
    if (wt > p->omega) {
#endif
        /*
         * An honest attempt reaching this point passed both norm checks,
         * so HighBits(A z - c t) = HighBits(w - c s2) = w1 and c~
         * recomputes. A peer share that changes z to force a hint-weight
         * rejection fails this test unless it yields a Module-SIS
         * solution, and aborts: only genuine hint-weight rejections go
         * uncounted.
         */
        int32_t w1v[TPC_MAX_K * TPC_N];
        uint8_t w1enc[TPC_MAX_K * TPC_N];
        uint8_t ct2[TPC_MAX_CTILDE_BYTES];
        for (r = 0U; r < p->k; r++) {
            tpc_chal_mul_i32(ctv, &w->c, P->t + r * TPC_N);
            for (m = 0U; m < TPC_N; m++) {
                size_t j = r * TPC_N + m;
                w1v[j] = tpc_fips_highbits(
                    tpc_mod_q((int64_t)az[j] - (int64_t)ctv[m]),
                    p->gamma2);
            }
        }
        tpc_fips_w1_encode(w1enc, w1v, p);
        tpc_fips_h2(ct2, p->ctilde_bytes, S->mu, TPC_MU_BYTES, w1enc,
                    p->w1_bits * p->k * TPC_N / 8U);
        if (!ct_memeq(ct2, w->ctilde, p->ctilde_bytes)) {
            return TPC_ABORT;
        }
        return COMPLETE_HINT_REJECTED;
    }
    /* 4. encode and verify */
    if (tpc_fips_sig_encode(sig, w->ctilde, z, h, p) != 0) {
        return TPC_REJECTED;
    }
    if (!tpc_fips_verify(p, sig, msg, msglen, ctx, ctxlen, P->pk)) {
        return TPC_ABORT;
    }
    return TPC_SIGNED;
}

static int round3(sign_ctx_t *S, size_t nlive, const uint8_t *msg,
                  size_t msglen, const uint8_t *ctx, size_t ctxlen,
                  uint8_t *sig, size_t *chosen)
{
    const tpc_params_t *p = S->p;
    tpc_party_t *P = S->P;
    size_t rec = TPC_RECORD_HDR_BYTES + tpc_r3_payload_bytes(p);
    size_t flen = TPC_FRAME_HDR_BYTES + nlive * rec;
    uint8_t peer = (uint8_t)(1U - P->id);
    uint8_t tmp_sig[TPC_MAX_SIG_BYTES];
    size_t k;
    size_t idx = 0U;
    int fatal = 0;
    int have = 0;

    put_hdr(S->sbuf, 0x03U, P->id, nlive, P->pid);
    for (k = 0U; k < S->K; k++) {
        if (S->w[k].live) {
            r3_build(S, &S->w[k],
                     S->sbuf + TPC_FRAME_HDR_BYTES + idx * rec);
            idx++;
        }
    }
    if (exchange(S, 3U, flen, flen) != 0 ||
        !check_hdr(S->rbuf, 0x03U, peer, nlive, P->pid)) {
        return TPC_ABORT;
    }
    idx = 0U;
    for (k = 0U; k < S->K; k++) {
        work_t *w = &S->w[k];
        int rc;
        if (!w->live) {
            continue;
        }
        rc = complete(S, w, S->rbuf + TPC_FRAME_HDR_BYTES + idx * rec, msg,
                      msglen, ctx, ctxlen, tmp_sig);
        idx++;
        if (rc == TPC_ABORT) {
            fatal = 1;
            continue;
        }
        if (rc == COMPLETE_HINT_REJECTED) {
            P->hint_rejected++;
            w->outcome = TPC_REJECTED;
            continue;
        }
        w->outcome = rc;
        if (rc == TPC_REJECTED) {
            P->rejected_after_r2++;
        } else if (!have) {
            memcpy(sig, tmp_sig, p->sig_bytes);
            *chosen = k;
            have = 1;
        }
    }
    if (fatal) {
        return TPC_ABORT;
    }
    return have ? TPC_SIGNED : TPC_REJECTED;
}

/*
 * ------------------------------------------------------------ driver --
 */

static void scratch_destroy(sign_scratch_t *sc)
{
    if (sc == NULL) {
        return;
    }
    zfree(sc->w, sc->cap_K * sizeof(work_t));
    zfree(sc->blk, sc->nblk * sizeof(tpc_block128_t));
    zfree(sc->sbuf, TPC_FRAME_HDR_BYTES + sc->cap_K * sc->maxrec);
    zfree(sc->rbuf, TPC_FRAME_HDR_BYTES + sc->cap_K * sc->maxrec);
    zfree(sc->pad_own_buf, sc->cap_K * sc->padlen);
    zfree(sc->pad_peer_buf, sc->cap_K * sc->padlen);
    zfree(sc, sizeof(*sc));
}

void tpc_sign_scratch_free(tpc_party_t *P)
{
    if (P != NULL && P->sign_scratch != NULL) {
        scratch_destroy((sign_scratch_t *)P->sign_scratch);
        P->sign_scratch = NULL;
    }
}

static sign_scratch_t *ensure_scratch(tpc_party_t *P, size_t K)
{
    sign_scratch_t *sc = (sign_scratch_t *)P->sign_scratch;
    const tpc_params_t *p = P->p;
    size_t nw;
    size_t nblk;
    size_t padlen;
    size_t maxrec;
    sign_scratch_t *ns;

    if (sc != NULL && sc->cap_K >= K) {
        return sc;
    }

    nw = p->w1_bits * p->k * TPC_N;
    nblk = (nw > p->gates) ? nw : p->gates;
    padlen = Z_FIELD_BITS * p->l * TPC_N / 8U;
    maxrec = tpc_r1_payload_bytes(p);
    if (tpc_r2_payload_bytes(p) > maxrec) {
        maxrec = tpc_r2_payload_bytes(p);
    }
    if (tpc_r3_payload_bytes(p) > maxrec) {
        maxrec = tpc_r3_payload_bytes(p);
    }
    maxrec += TPC_RECORD_HDR_BYTES;

    ns = (sign_scratch_t *)calloc(1U, sizeof(*ns));
    if (ns == NULL) {
        return NULL;
    }
    ns->cap_K = K;
    ns->maxrec = maxrec;
    ns->padlen = padlen;
    ns->nblk = nblk;
    ns->w = (work_t *)malloc(K * sizeof(work_t));
    ns->blk = (tpc_block128_t *)malloc(nblk * sizeof(tpc_block128_t));
    ns->sbuf = (uint8_t *)malloc(TPC_FRAME_HDR_BYTES + K * maxrec);
    ns->rbuf = (uint8_t *)malloc(TPC_FRAME_HDR_BYTES + K * maxrec);
    ns->pad_own_buf = (uint8_t *)malloc(K * padlen);
    ns->pad_peer_buf = (uint8_t *)malloc(K * padlen);
    if (ns->w == NULL || ns->blk == NULL || ns->sbuf == NULL ||
        ns->rbuf == NULL || ns->pad_own_buf == NULL ||
        ns->pad_peer_buf == NULL) {
        scratch_destroy(ns);
        return NULL;
    }
    scratch_destroy(sc);
    P->sign_scratch = ns;
    return ns;
}

static void cleanup_ctx(sign_ctx_t *S)
{
    size_t lN = S->p->l * TPC_N;
    size_t padlen = Z_FIELD_BITS * lN / 8U;
    size_t k;

    for (k = 0U; k < S->K; k++) {
        tpc_attempt_free(S->p, S->w[k].d);
        S->w[k].d = NULL;
        S->w[k].xhat = NULL;
        if (S->w[k].live) {
            zeroize(S->w[k].z_own, lN * sizeof(int32_t));
            zeroize(S->w[k].pad_own, padlen);
            zeroize(S->w[k].pad_peer, padlen);
            zeroize(S->w[k].tag_own, TPC_TAG_BYTES);
            zeroize(S->w[k].tag_peer, TPC_TAG_BYTES);
        }
    }
}

int tpc_sign(tpc_party_t *P, tpc_net_t *net, const uint8_t *msg,
             size_t msglen, const uint8_t *ctx, size_t ctxlen,
             const uint32_t *atts, size_t K, uint8_t *sig, size_t *chosen)
{
    const tpc_params_t *p;
    sign_scratch_t *sc;
    sign_ctx_t S;
    tpc_shake256_t st;
    uint8_t pre[2];
    size_t k;
    size_t nlive = 0U;
    size_t dummy;
    int rc;

    if (P == NULL || P->dead || !P->has_key || K == 0U ||
        K > TPC_MAX_REQUEST_ATTEMPTS || ctxlen > 255U ||
        (msglen > 0U && msg == NULL) || (ctxlen > 0U && ctx == NULL)) {
        return TPC_REFUSED;
    }
#ifdef TPC_TESTING
    if ((P->sec == 0U || P->sec >= 64U) && !P->state_attached &&
        !tpc_party_no_state_allowed(P)) {
        return TPC_REFUSED;
    }
#else
    if ((P->sec == 0U || P->sec >= 64U) && !P->state_attached) {
        return TPC_REFUSED;
    }
#endif
    for (k = 0U; k < K; k++) {
        if ((k > 0U && atts[k] <= atts[k - 1U]) ||
            tpc_party_attempt_status(P, atts[k]) != TPC_ATT_PREPARED) {
            return TPC_REFUSED;
        }
    }
    if (chosen == NULL) {
        chosen = &dummy;
    }
    sc = ensure_scratch(P, K);
    if (sc == NULL) {
        return TPC_REFUSED;
    }
    p = P->p;
    S.P = P;
    S.net = net;
    S.p = p;
    S.w = sc->w;
    S.K = K;
    S.blk = sc->blk;
    S.sbuf = sc->sbuf;
    S.rbuf = sc->rbuf;

    /* 0. Every attempt of the request is consumed (and synced if a state
     *    file is attached) before anything is sent, whatever the outcome;
     *    its material is erased on return. The same synced write counts
     *    all K attempts as monitored and rejected, so that a request cut
     *    short by a crash cannot lower the logged rejection rate. */
    {
        tpc_attempt_data_t *consumed[TPC_MAX_REQUEST_ATTEMPTS];
        if (tpc_party_begin_sign(P, atts, K, consumed) != 0) {
            tpc_party_retire(P);
            return TPC_ABORT;
        }
        for (k = 0U; k < K; k++) {
            S.w[k].att = atts[k];
            S.w[k].d = consumed[k];
            S.w[k].live = 0;
            S.w[k].outcome = 0;
            S.w[k].xhat = S.w[k].d->r;
            S.w[k].pad_own = sc->pad_own_buf + k * sc->padlen;
            S.w[k].pad_peer = sc->pad_peer_buf + k * sc->padlen;
        }
    }

    /* mu = H(tr || M', 64), M' = 0 || |ctx| || ctx || M */
    pre[0] = 0U;
    pre[1] = (uint8_t)ctxlen;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, P->tr, TPC_TR_BYTES);
    tpc_shake256_absorb(&st, pre, 2U);
    tpc_shake256_absorb(&st, ctx, ctxlen);
    tpc_shake256_absorb(&st, msg, msglen);
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, S.mu, TPC_MU_BYTES);
    tpc_shake256_release(&st);

    if (round1(&S) != 0) {
        cleanup_ctx(&S);
        tpc_party_retire(P);
        return TPC_ABORT;
    }
    for (k = 0U; k < K; k++) {
        nlive += (size_t)S.w[k].live;
    }
    if (nlive == 0U) {
        cleanup_ctx(&S);
        if (reject_rate_exceeded(p, P->passed_r2, P->rejected_after_r2) ||
            tpc_party_end_sign(P) != 0) {
            tpc_party_retire(P);
            return TPC_ABORT;
        }
        return TPC_REJECTED;
    }
    if (round2(&S, nlive) != 0) {
        cleanup_ctx(&S);
        tpc_party_retire(P);
        return TPC_ABORT;
    }
    rc = round3(&S, nlive, msg, msglen, ctx, ctxlen, sig, chosen);
    cleanup_ctx(&S);
    if (rc == TPC_ABORT ||
        reject_rate_exceeded(p, P->passed_r2, P->rejected_after_r2) ||
        tpc_party_end_sign(P) != 0) {
        if (sig != NULL) {
            zeroize(sig, p->sig_bytes);
        }
        tpc_party_retire(P);
        return TPC_ABORT;
    }
    return rc;
}
