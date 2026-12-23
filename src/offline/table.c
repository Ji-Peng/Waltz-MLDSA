/*
 * Table gates: from the authenticated wires alpha[0 .. n-2] and K of a
 * gate, the D strings sigma^i[x] of F[x] = K xor [x < alpha mod D].
 *
 * With alpha mod D = alpha_hi l + alpha_lo (alpha_hi in [16], l = 16 or
 * 32) and x = x_hi l + x_lo:
 *   E[i] = [i = alpha_hi], U[j] = [j = alpha_lo]      one-hot (ANDs)
 *   T_hi[i] = xor_{i' > i} E[i'], T[j] = xor_{j' > j} U[j']    (free)
 *   F[x] = K xor T_hi[x_hi] xor (E (x) T)[x_hi][x_lo].
 *
 * The outer product E (x) T of every gate comes from 27 row triples
 * c = a b (a one bit, b and c strings of l bits) per gate:
 *   1. random authenticated bits a, b_1..b_l, r_1..r_l per row;
 *   2. the cross terms of a b by oblivious transfer on the correlated OT
 *      of a (one l-bit message per row and direction);
 *   3. the product shares are authenticated by derandomising r (l bits
 *      per row and party);
 *   4.-6. a keyed check per row: with a public chi in F68^l,
 *      Z = sum_j chi_j s(c_j), Y = sum_j chi_j s(b_j), where s(.) is the
 *      Delta*-share truncated to bits 1..68, the parties obtain XOR-shares
 *      S^0, S^1 of (sum_j chi_j (c_j - a b_j)) trunc(Delta*) through a
 *      second transfer on the same correlated OT (68 bits per row and
 *      direction), hash all S of the batch to 256 bits and compare the
 *      hashes with an equality test inside the Boolean backend;
 *   7. a public random bijection assigns the rows to (gate, coordinate);
 *   8. per row the parties open e = T xor b and set V = c xor e a, so
 *      that V = a T;
 *   9. per gate and k in [16] they combine the 27 rows with row k of the
 *      generator matrix R of a [27, 16, 6] code, A_k = sum R[k][i] a_i,
 *      W_k = sum R[k][i] V_i, and open d_k = E[k] xor A_k;
 *  10. (E (x) T)[k][j] = d_k T[j] xor W_k[j].
 * The openings of 8 and 9 form one checked opening. Every check failure
 * is fatal. Only Delta*-shares (sigma) of the products are kept, which is
 * all the online phase needs.
 */

#include <stdlib.h>
#include <string.h>

#if defined(__AVX512F__) && defined(__AVX512BW__) && defined(__x86_64__)
#    include <immintrin.h>
#    define TPC_TBL_HAVE_AVX512 1
#elif defined(__AVX2__) && defined(__x86_64__)
#    include <immintrin.h>
#    define TPC_TBL_HAVE_AVX2 1
#elif defined(__SSE2__) && defined(__x86_64__)
#    include <emmintrin.h>
#elif defined(__aarch64__) && defined(__ARM_NEON)
#    include <arm_neon.h>
#    define TPC_TBL_HAVE_NEON 1
#endif

#include "internal.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif

#define CODE_N TPC_OFF_CODE_LEN
#define CODE_K TPC_OFF_CODE_DIM
#define HI_BITS 4U
#define F68_BYTES 9U
#define ROW_IN_LEN (1U + 32U + 4U + 4U + 1U + 16U)

/* Generator matrix of the [27, 16, 6] code: bit i of row k. */
static const uint32_t code_rows[CODE_K] = {
    0x00009bbU, 0x0001acdU, 0x0003c21U, 0x00071f9U, 0x000ea49U, 0x001dd29U,
    0x003b3e9U, 0x0076e69U, 0x00ed569U, 0x01da369U, 0x03b4f69U, 0x0769769U,
    0x0ed2769U, 0x1da4769U, 0x3b48769U, 0x7690769U};

static unsigned int popcount(unsigned int v)
{
    unsigned int c = 0U;
    while (v != 0U) {
        c += v & 1U;
        v >>= 1;
    }
    return c;
}

#if !defined(TPC_GF_HAVE_VPCLMUL) && !defined(TPC_GF_HAVE_PMULL)
/* Truncation to bits 1..68 of a 128-bit string. */
static tpc_gf_t trunc68(tpc_gf_t s)
{
    tpc_gf_t r;
    r.lo = (s.lo >> 1) | (s.hi << 63);
    r.hi = (s.hi >> 1) & TPC_F68_HI_MASK;
    return r;
}
#endif

#ifdef TPC_TBL_HAVE_NEON
static inline uint64x2_t tbl_load_gf_neon(const tpc_gf_t *p)
{
    uint64_t tmp[2];
    tmp[0] = p->lo;
    tmp[1] = p->hi;
    return vld1q_u64(tmp);
}

static inline void tbl_store_gf_neon(tpc_gf_t *p, uint64x2_t v)
{
    uint64_t tmp[2];
    vst1q_u64(tmp, v);
    p->lo = tmp[0];
    p->hi = tmp[1];
}

static inline void tbl_store_blk_neon(tpc_block128_t *p, uint64x2_t v)
{
    uint64_t tmp[2];
    vst1q_u64(tmp, v);
    p->lo = tmp[0];
    p->hi = tmp[1];
}

static inline int8x8_t tbl_mask8_neon(uint8_t bits)
{
    static const uint8_t bit_w[8] = {1U, 2U, 4U, 8U, 16U, 32U, 64U, 128U};
    return vreinterpret_s8_u8(vtst_u8(vdup_n_u8(bits), vld1_u8(bit_w)));
}
#endif

static void put_u32(uint8_t *o, uint32_t v)
{
    o[0] = (uint8_t)(v & 0xFFU);
    o[1] = (uint8_t)((v >> 8) & 0xFFU);
    o[2] = (uint8_t)((v >> 16) & 0xFFU);
    o[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void store_f68(uint8_t out[F68_BYTES], tpc_gf_t v)
{
    unsigned int i;
    for (i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((v.lo >> (8U * i)) & 0xFFU);
    }
    out[8] = (uint8_t)(v.hi & TPC_F68_HI_MASK);
}

static tpc_gf_t load_f68(const uint8_t in[F68_BYTES])
{
    tpc_gf_t v;
    unsigned int i;
    v.lo = 0U;
    for (i = 0U; i < 8U; i++) {
        v.lo |= (uint64_t)in[i] << (8U * i);
    }
    v.hi = (uint64_t)(in[8] & TPC_F68_HI_MASK);
    return v;
}

static inline void put_u64_le(uint8_t *o, uint64_t v)
{
    o[0] = (uint8_t)(v & 0xFFU);
    o[1] = (uint8_t)((v >> 8) & 0xFFU);
    o[2] = (uint8_t)((v >> 16) & 0xFFU);
    o[3] = (uint8_t)((v >> 24) & 0xFFU);
    o[4] = (uint8_t)((v >> 32) & 0xFFU);
    o[5] = (uint8_t)((v >> 40) & 0xFFU);
    o[6] = (uint8_t)((v >> 48) & 0xFFU);
    o[7] = (uint8_t)((v >> 56) & 0xFFU);
}

static inline uint64_t get_u64_le(const uint8_t *in)
{
    return (uint64_t)in[0] | ((uint64_t)in[1] << 8) |
           ((uint64_t)in[2] << 16) | ((uint64_t)in[3] << 24) |
           ((uint64_t)in[4] << 32) | ((uint64_t)in[5] << 40) |
           ((uint64_t)in[6] << 48) | ((uint64_t)in[7] << 56);
}

/* 68-bit fields, packed back to back (2 elements = 17 bytes). */
static void pack68(uint8_t *out, const tpc_gf_t *v, size_t cnt)
{
    size_t k = 0U;
    size_t pos = 0U;
    while (k + 2U <= cnt) {
        const tpc_gf_t a = v[k];
        const tpc_gf_t b = v[k + 1U];
        const uint64_t w1 = (b.lo >> 4) | ((b.hi & TPC_F68_HI_MASK) << 60);
        put_u64_le(out + pos, a.lo);
        out[pos + 8U] =
            (uint8_t)((a.hi & TPC_F68_HI_MASK) | ((b.lo & 0xFU) << 4));
        put_u64_le(out + pos + 9U, w1);
        k += 2U;
        pos += 17U;
    }
    if (k < cnt) {
        put_u64_le(out + pos, v[k].lo);
        out[pos + 8U] = (uint8_t)(v[k].hi & TPC_F68_HI_MASK);
    }
}

static void unpack68(tpc_gf_t *v, const uint8_t *in, size_t cnt)
{
    size_t k = 0U;
    size_t pos = 0U;
    while (k + 2U <= cnt) {
        const uint8_t mid = in[pos + 8U];
        const uint64_t w1 = get_u64_le(in + pos + 9U);
        v[k].lo = get_u64_le(in + pos);
        v[k].hi = (uint64_t)(mid & TPC_F68_HI_MASK);
        v[k + 1U].lo = ((uint64_t)(mid >> 4)) | (w1 << 4);
        v[k + 1U].hi = (w1 >> 60) & TPC_F68_HI_MASK;
        k += 2U;
        pos += 17U;
    }
    if (k < cnt) {
        v[k].lo = get_u64_le(in + pos);
        v[k].hi = (uint64_t)(in[pos + 8U] & TPC_F68_HI_MASK);
    }
}

/* Pack l (16 or 32) {0,1} bytes into a little-endian bitmask. */
static inline uint32_t pack_bits_l(const uint8_t *bits, unsigned int l)
{
#if defined(TPC_TBL_HAVE_AVX512) || defined(TPC_TBL_HAVE_AVX2)
    if (l == 16U) {
        __m128i v = _mm_loadu_si128((const __m128i *)(const void *)bits);
        return (uint32_t)_mm_movemask_epi8(_mm_slli_epi16(v, 7));
    }
    {
        __m256i v =
            _mm256_loadu_si256((const __m256i *)(const void *)bits);
        return (uint32_t)_mm256_movemask_epi8(_mm256_slli_epi16(v, 7));
    }
#elif defined(__SSE2__) && defined(__x86_64__)
    __m128i lo = _mm_loadu_si128((const __m128i *)(const void *)bits);
    uint32_t m0 = (uint32_t)_mm_movemask_epi8(_mm_slli_epi16(lo, 7));
    if (l == 16U) {
        return m0;
    }
    {
        __m128i hi =
            _mm_loadu_si128((const __m128i *)(const void *)(bits + 16U));
        uint32_t m1 = (uint32_t)_mm_movemask_epi8(_mm_slli_epi16(hi, 7));
        return m0 | (m1 << 16);
    }
#elif defined(TPC_TBL_HAVE_NEON) && defined(__AARCH64EL__)
    static const uint8_t bit_w[16] = {1U, 2U, 4U, 8U, 16U, 32U, 64U, 128U,
                                      1U, 2U, 4U, 8U, 16U, 32U, 64U, 128U};
    const uint8x16_t one = vdupq_n_u8(1U);
    const uint8x16_t w = vld1q_u8(bit_w);
    const uint8x16_t m0 = vandq_u8(vtstq_u8(vld1q_u8(bits), one), w);
    if (l == 16U) {
        const uint8x16_t p1 = vpaddq_u8(m0, m0);
        const uint8x16_t p2 = vpaddq_u8(p1, p1);
        const uint8x16_t p3 = vpaddq_u8(p2, p2);
        return (uint32_t)vgetq_lane_u16(vreinterpretq_u16_u8(p3), 0);
    }
    {
        const uint8x16_t m1 =
            vandq_u8(vtstq_u8(vld1q_u8(bits + 16U), one), w);
        const uint8x16_t p1 = vpaddq_u8(m0, m1);
        const uint8x16_t p2 = vpaddq_u8(p1, p1);
        const uint8x16_t p3 = vpaddq_u8(p2, p2);
        return vgetq_lane_u32(vreinterpretq_u32_u8(p3), 0);
    }
#else
    uint32_t res = 0U;
    unsigned int j;
    for (j = 0U; j < l; j++) {
        res |= (uint32_t)(bits[j] & 1U) << j;
    }
    return res;
#endif
}

static inline void store_le_l(uint8_t *dst, uint32_t v, unsigned int lB)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    if (lB == 4U) {
        dst[2] = (uint8_t)((v >> 16) & 0xFFU);
        dst[3] = (uint8_t)((v >> 24) & 0xFFU);
    }
}

#ifdef TPC_TBL_HAVE_AVX512
static const __mmask8 tbl_mask4to8[16] = {
    0x00U, 0x03U, 0x0CU, 0x0FU, 0x30U, 0x33U, 0x3CU, 0x3FU,
    0xC0U, 0xC3U, 0xCCU, 0xCFU, 0xF0U, 0xF3U, 0xFCU, 0xFFU};
#endif

static uint32_t le_bits(const uint8_t *b, unsigned int nbytes)
{
    uint32_t v = 0U;
    unsigned int i;
    for (i = 0U; i < nbytes; i++) {
        v |= (uint32_t)b[i] << (8U * i);
    }
    return v;
}

/* ------------------------------------------------- coin expansions -- */

typedef struct {
    tpc_shake256_t st;
    uint8_t buf[TPC_SHAKE256_RATE];
    size_t pos;
} stream_t;

static void stream_init(stream_t *s, const uint8_t seed[32],
                        const uint8_t lab[9])
{
    uint8_t tag = OFF_TAG_EXP;
    tpc_shake256_init(&s->st);
    tpc_shake256_absorb(&s->st, &tag, 1U);
    tpc_shake256_absorb(&s->st, seed, 32U);
    tpc_shake256_absorb(&s->st, lab, 9U);
    tpc_shake256_finalize(&s->st);
    s->pos = sizeof(s->buf);
}

static uint32_t stream_u32(stream_t *s)
{
    if (s->pos + 4U > sizeof(s->buf)) {
        tpc_shake256_squeeze(&s->st, s->buf, sizeof(s->buf));
        s->pos = 0U;
    }
    s->pos += 4U;
    return le_bits(s->buf + s->pos - 4U, 4U);
}

/* Fisher-Yates with rejection sampling on u32 words. */
static void bijection(uint32_t *pi, size_t M, const uint8_t seed[32],
                      const uint8_t lab[9])
{
    stream_t s;
    size_t i;
    for (i = 0U; i < M; i++) {
        pi[i] = (uint32_t)i;
    }
    stream_init(&s, seed, lab);
    for (i = M - 1U; i >= 1U; i--) {
        uint64_t range = (uint64_t)i + 1U;
        uint64_t lim = ((uint64_t)1 << 32) / range * range;
        uint64_t w;
        uint32_t tmp;
        size_t j;
        do {
            w = stream_u32(&s);
        } while (w >= lim);
        j = (size_t)(w % range);
        tmp = pi[i];
        pi[i] = pi[j];
        pi[j] = tmp;
    }
    tpc_shake256_release(&s.st);
}

/* ---------------------------------------------------------- one-hot -- */

/*
 * One-hot vectors of the low and high parts of alpha for g gates, with
 * one AND per monomial of two or more bits, layer by layer (a monomial of
 * s bits is the product of the monomials of its lower floor(s/2) and
 * upper ceil(s/2) bits).
 * Outputs: E (g x 16), T (g x l), T_hi (g x 16).
 */
typedef struct {
    uint8_t s;
    uint8_t lo;
    uint8_t hi;
} mono_op_t;

int off_tables_onehot(tpc_off_t *o, size_t g, const tpc_abits_t *alpha,
                      aw_t *E, aw_t *Tlo, aw_t *Thi, int do_check)
{
    const unsigned int n = o->p->n;
    const unsigned int l = o->p->table_lo;
    const unsigned int lb = n - 1U - HI_BITS;
    const unsigned int nsub[2] = {1U << lb, 1U << HI_BITS};
    const unsigned int width[2] = {lb, HI_BITS};
    const unsigned int base[2] = {0U, lb};
    /* monomials: per gate, the low vector then the high vector */
    const size_t per = (size_t)nsub[0] + nsub[1];
    mono_op_t ops[3][2][32];
    unsigned int nops[3][2];
    aw_t *mono = (aw_t *)calloc(g * per, sizeof(aw_t));
    aw_t *xs = NULL;
    aw_t *ys = NULL;
    aw_t *zs = NULL;
    size_t cap = g * per;
    unsigned int layer;
    unsigned int v;
    size_t j;
    int rc = -1;

    memset(nops, 0, sizeof(nops));
    for (v = 0U; v < 2U; v++) {
        unsigned int s;
        for (s = 0U; s < nsub[v]; s++) {
            unsigned int pc = popcount(s);
            unsigned int lyr;
            unsigned int lo = 0U;
            unsigned int k = 0U;
            unsigned int b;
            if (pc < 2U) {
                continue;
            }
            lyr = (pc <= 2U) ? 0U : (pc <= 4U ? 1U : 2U);
            for (b = 0U; b < width[v] && k < pc / 2U; b++) {
                if ((s >> b) & 1U) {
                    lo |= 1U << b;
                    k++;
                }
            }
            ops[lyr][v][nops[lyr][v]].s = (uint8_t)s;
            ops[lyr][v][nops[lyr][v]].lo = (uint8_t)lo;
            ops[lyr][v][nops[lyr][v]].hi = (uint8_t)(s ^ lo);
            nops[lyr][v]++;
        }
    }

    xs = (aw_t *)malloc(cap * sizeof(aw_t));
    ys = (aw_t *)malloc(cap * sizeof(aw_t));
    zs = (aw_t *)malloc(cap * sizeof(aw_t));
    if (mono == NULL || xs == NULL || ys == NULL || zs == NULL) {
        goto done;
    }
    for (j = 0U; j < g; j++) {
        for (v = 0U; v < 2U; v++) {
            aw_t *mv = mono + j * per + (v ? nsub[0] : 0U);
            unsigned int b;
            for (b = 0U; b < width[v]; b++) {
                mv[1U << b] = aw_get(alpha, j * (n - 1U) + base[v] + b);
            }
        }
    }
    for (layer = 0U; layer < 3U; layer++) {
        size_t cnt = 0U;
        size_t c;
        if (nops[layer][0] == 0U && nops[layer][1] == 0U) {
            continue;
        }
        for (j = 0U; j < g; j++) {
            for (v = 0U; v < 2U; v++) {
                const aw_t *mv = mono + j * per + (v ? nsub[0] : 0U);
                unsigned int oi;
                const unsigned int no = nops[layer][v];
                for (oi = 0U; oi < no; oi++) {
                    xs[cnt] = mv[ops[layer][v][oi].lo];
                    ys[cnt] = mv[ops[layer][v][oi].hi];
                    cnt++;
                }
            }
        }
        if (off_and(o, TPC_OFF_ONEHOT, cnt, xs, ys, zs) != 0) {
            goto done;
        }
        c = 0U;
        for (j = 0U; j < g; j++) {
            for (v = 0U; v < 2U; v++) {
                aw_t *mv = mono + j * per + (v ? nsub[0] : 0U);
                unsigned int oi;
                const unsigned int no = nops[layer][v];
                for (oi = 0U; oi < no; oi++) {
                    mv[ops[layer][v][oi].s] = zs[c++];
                }
            }
        }
    }
    /* Fast superset Mobius transform (empty monomial = const 1), suffixes.
     */
    {
        const aw_t one = aw_addc(o, aw_zero(), 1U);
        for (j = 0U; j < g; j++) {
            for (v = 0U; v < 2U; v++) {
                const aw_t *mv = mono + j * per + (v ? nsub[0] : 0U);
                aw_t *oh = v ? (E + j * 16U) : (Tlo + j * l);
                aw_t *suf = v ? (Thi + j * 16U) : (Tlo + j * l);
                const unsigned int nv = nsub[v];
                const unsigned int wv = width[v];
                aw_t run = aw_zero();
                unsigned int i;
                unsigned int bit;
                oh[0] = one;
                memcpy(oh + 1U, mv + 1U, (nv - 1U) * sizeof(aw_t));
                for (bit = 0U; bit < wv; bit++) {
                    const unsigned int step = 1U << bit;
                    unsigned int blk;
                    for (blk = 0U; blk < nv; blk += 2U * step) {
                        for (i = 0U; i < step; i++) {
                            oh[blk + i] =
                                aw_xor(oh[blk + i], oh[blk + i + step]);
                        }
                    }
                }
                /* suffix XOR: T[i] = xor_{i' > i} one-hot[i'] */
                for (i = nv; i-- > 0U;) {
                    aw_t cur = oh[i];
                    suf[i] = run;
                    run = aw_xor(run, cur);
                }
            }
        }
    }
    rc = do_check ? off_check(o, TPC_OFF_ONEHOT) : 0;
done:
    free(mono);
    free(xs);
    free(ys);
    free(zs);
    return rc;
}

/* -------------------------------------------------------- the batch -- */

#ifdef TPC_GF_HAVE_VPCLMUL
static inline __m512i trunc68_zmm(__m512i x)
{
    const __m512i sr = _mm512_srli_epi64(x, 1);
    const __m512i carry = _mm512_slli_epi64(_mm512_bsrli_epi128(x, 8), 63);
    const __m512i mask =
        _mm512_set_epi64(0xF, -1LL, 0xF, -1LL, 0xF, -1LL, 0xF, -1LL);
    return _mm512_and_si512(_mm512_or_si512(sr, carry), mask);
}

static inline tpc_gf_t f68_finish_zmm(__m512i slo, __m512i shi,
                                      __m512i ssum)
{
    const __m512i smid =
        _mm512_xor_si512(ssum, _mm512_xor_si512(slo, shi));
    const __m512i sL = _mm512_xor_si512(slo, _mm512_bslli_epi128(smid, 8));
    const __m512i sH = _mm512_xor_si512(shi, _mm512_bsrli_epi128(smid, 8));
    const __m256i l256 = _mm256_xor_si256(
        _mm512_castsi512_si256(sL), _mm512_extracti64x4_epi64(sL, 1));
    const __m256i h256 = _mm256_xor_si256(
        _mm512_castsi512_si256(sH), _mm512_extracti64x4_epi64(sH, 1));
    const __m128i l128 = _mm_xor_si128(_mm256_castsi256_si128(l256),
                                       _mm256_extracti128_si256(l256, 1));
    const __m128i h128 = _mm_xor_si128(_mm256_castsi256_si128(h256),
                                       _mm256_extracti128_si256(h256, 1));
    tpc_f68_acc_t acc;
    acc.w0 = (uint64_t)_mm_cvtsi128_si64(l128);
    acc.w1 = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(l128, 8));
    acc.w2 = (uint64_t)_mm_cvtsi128_si64(h128);
    return tpc_f68_reduce(&acc);
}
#elif defined(TPC_GF_HAVE_PMULL)
static inline uint64x2_t trunc68_neon(uint64x2_t x)
{
    const uint64x2_t z = vdupq_n_u64(0ULL);
    const uint64x2_t mask =
        vcombine_u64(vcreate_u64(~0ULL), vcreate_u64(TPC_F68_HI_MASK));
    const uint64x2_t sr = vshrq_n_u64(x, 1);
    const uint64x2_t shifted = vsliq_n_u64(sr, vextq_u64(x, z, 1), 63);
    return vandq_u64(shifted, mask);
}

static inline tpc_gf_t f68_finish_neon(uint64x2_t slo, uint64x2_t shi,
                                       uint64x2_t ssum)
{
    const uint64x2_t z = vdupq_n_u64(0ULL);
    const uint64x2_t smid = veorq_u64(ssum, veorq_u64(slo, shi));
    const uint64x2_t sL = veorq_u64(slo, vextq_u64(z, smid, 1));
    const uint64x2_t sH = veorq_u64(shi, vextq_u64(smid, z, 1));
    tpc_f68_acc_t acc;
    acc.w0 = vgetq_lane_u64(sL, 0);
    acc.w1 = vgetq_lane_u64(sL, 1);
    acc.w2 = vgetq_lane_u64(sH, 0);
    return tpc_f68_reduce(&acc);
}
#endif

#ifdef TPC_USE_ASM
typedef struct {
    const tpc_gf_t *delta;
    const tpc_gf_t *chi;
    const tpc_gf_t *sc;
    const uint8_t *bits;
    const tpc_gf128_t *macs;
    const tpc_gf128_t *keys;
    tpc_gf_t *S;
    tpc_gf_t *Y;
    tpc_gf_t *qpad;
    size_t M;
    unsigned int l;
} tpc_f68_row_dot_args_t;

#    if defined(TPC_GF_HAVE_VPCLMUL) && defined(__AVX512VL__)
extern void tpc_f68_row_checks_dot_vpclmul_asm(
    const tpc_f68_row_dot_args_t *args);
#    elif defined(TPC_GF_HAVE_CLMUL) && defined(__AVX__) && \
        !defined(TPC_GF_HAVE_VPCLMUL)
extern void tpc_f68_row_checks_dot_pclmul_asm(
    const tpc_f68_row_dot_args_t *args);
#    elif defined(TPC_GF_HAVE_PMULL)
extern void tpc_f68_row_checks_dot_pmull_asm(
    const tpc_f68_row_dot_args_t *args);
#    endif
#endif

static void row_checks_dot_all(const tpc_off_t *o, size_t M,
                               unsigned int l, const tpc_gf_t chi[32],
                               const tpc_gf_t *sc,
                               const tpc_abits_t *row_b, tpc_gf_t *S,
                               tpc_gf_t *Y, tpc_gf_t *qpad)
{
    size_t rho;
#if defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_VPCLMUL) && \
    defined(__AVX512VL__)
    if (l == 16U || l == 32U) {
        tpc_f68_row_dot_args_t args;
        args.delta = &o->delta;
        args.chi = chi;
        args.sc = sc;
        args.bits = row_b->bit;
        args.macs = row_b->mac;
        args.keys = row_b->key;
        args.S = S;
        args.Y = Y;
        args.qpad = qpad;
        args.M = M;
        args.l = l;
        tpc_f68_row_checks_dot_vpclmul_asm(&args);
        return;
    }
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_CLMUL) && \
    defined(__AVX__) && !defined(TPC_GF_HAVE_VPCLMUL)
    if (l > 0U && l <= 32U) {
        tpc_f68_row_dot_args_t args;
        args.delta = &o->delta;
        args.chi = chi;
        args.sc = sc;
        args.bits = row_b->bit;
        args.macs = row_b->mac;
        args.keys = row_b->key;
        args.S = S;
        args.Y = Y;
        args.qpad = qpad;
        args.M = M;
        args.l = l;
        tpc_f68_row_checks_dot_pclmul_asm(&args);
        return;
    }
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_PMULL)
    if (l > 0U && l <= 32U && (l & 1U) == 0U) {
        tpc_f68_row_dot_args_t args;
        args.delta = &o->delta;
        args.chi = chi;
        args.sc = sc;
        args.bits = row_b->bit;
        args.macs = row_b->mac;
        args.keys = row_b->key;
        args.S = S;
        args.Y = Y;
        args.qpad = qpad;
        args.M = M;
        args.l = l;
        tpc_f68_row_checks_dot_pmull_asm(&args);
        return;
    }
#endif
#ifdef TPC_GF_HAVE_VPCLMUL
    const unsigned int nvec = l / 4U;
    __m512i cv[8];
    __m512i cx[8];
    const __m128i d128 =
        _mm_set_epi64x((long long)o->delta.hi, (long long)o->delta.lo);
    const __m512i d4 = _mm512_broadcast_i32x4(d128);
    unsigned int vi;
    for (vi = 0U; vi < nvec; vi++) {
        cv[vi] = _mm512_loadu_si512((const void *)(chi + 4U * vi));
        cx[vi] = _mm512_xor_si512(cv[vi], _mm512_bsrli_epi128(cv[vi], 8));
    }
    for (rho = 0U; rho < M; rho++) {
        const size_t bbase = rho * l;
        const tpc_gf_t *scp = sc + bbase;
        const uint8_t *bp = row_b->bit + bbase;
        const tpc_gf128_t *mp = row_b->mac + bbase;
        const tpc_gf128_t *kp = row_b->key + bbase;
        const uint32_t bmask = pack_bits_l(bp, l);
        __m512i zlo = _mm512_setzero_si512();
        __m512i zhi = _mm512_setzero_si512();
        __m512i zsum = _mm512_setzero_si512();
        __m512i ylo = _mm512_setzero_si512();
        __m512i yhi = _mm512_setzero_si512();
        __m512i ysum = _mm512_setzero_si512();
        for (vi = 0U; vi < nvec; vi++) {
            const size_t off = (size_t)vi * 4U;
            const __m512i scv =
                trunc68_zmm(_mm512_loadu_si512((const void *)(scp + off)));
            const __m512i scx =
                _mm512_xor_si512(scv, _mm512_bsrli_epi128(scv, 8));
            const __m512i mk = _mm512_xor_si512(
                _mm512_loadu_si512((const void *)(mp + off)),
                _mm512_loadu_si512((const void *)(kp + off)));
            const __mmask8 bm = tbl_mask4to8[(bmask >> off) & 0xFU];
            const __m512i sbv =
                trunc68_zmm(_mm512_mask_xor_epi64(mk, bm, mk, d4));
            const __m512i sbx =
                _mm512_xor_si512(sbv, _mm512_bsrli_epi128(sbv, 8));
            zlo = _mm512_xor_si512(
                zlo, _mm512_clmulepi64_epi128(cv[vi], scv, 0x00));
            zhi = _mm512_xor_si512(
                zhi, _mm512_clmulepi64_epi128(cv[vi], scv, 0x11));
            zsum = _mm512_xor_si512(
                zsum, _mm512_clmulepi64_epi128(cx[vi], scx, 0x00));
            ylo = _mm512_xor_si512(
                ylo, _mm512_clmulepi64_epi128(cv[vi], sbv, 0x00));
            yhi = _mm512_xor_si512(
                yhi, _mm512_clmulepi64_epi128(cv[vi], sbv, 0x11));
            ysum = _mm512_xor_si512(
                ysum, _mm512_clmulepi64_epi128(cx[vi], sbx, 0x00));
        }
        S[rho] = f68_finish_zmm(zlo, zhi, zsum);
        Y[rho] = f68_finish_zmm(ylo, yhi, ysum);
        qpad[rho] = tpc_gf_xor(qpad[rho], Y[rho]);
    }
#elif defined(TPC_GF_HAVE_CLMUL)
    __m128i cv[32];
    __m128i cx[32];
    unsigned int j;
    for (j = 0U; j < l; j++) {
        cv[j] = _mm_set_epi64x((long long)chi[j].hi, (long long)chi[j].lo);
        cx[j] = _mm_xor_si128(cv[j], _mm_srli_si128(cv[j], 8));
    }
    for (rho = 0U; rho < M; rho++) {
        __m128i zlo = _mm_setzero_si128();
        __m128i zhi = _mm_setzero_si128();
        __m128i zsum = _mm_setzero_si128();
        __m128i ylo = _mm_setzero_si128();
        __m128i yhi = _mm_setzero_si128();
        __m128i ysum = _mm_setzero_si128();
        for (j = 0U; j < l; j++) {
            tpc_gf_t tz = trunc68(sc[rho * l + j]);
            tpc_gf_t ty = trunc68(aw_sigma(o, aw_get(row_b, rho * l + j)));
            __m128i vz =
                _mm_set_epi64x((long long)tz.hi, (long long)tz.lo);
            __m128i vy =
                _mm_set_epi64x((long long)ty.hi, (long long)ty.lo);
            __m128i vzx = _mm_xor_si128(vz, _mm_srli_si128(vz, 8));
            __m128i vyx = _mm_xor_si128(vy, _mm_srli_si128(vy, 8));
            zlo =
                _mm_xor_si128(zlo, _mm_clmulepi64_si128(cv[j], vz, 0x00));
            zhi =
                _mm_xor_si128(zhi, _mm_clmulepi64_si128(cv[j], vz, 0x11));
            zsum = _mm_xor_si128(zsum,
                                 _mm_clmulepi64_si128(cx[j], vzx, 0x00));
            ylo =
                _mm_xor_si128(ylo, _mm_clmulepi64_si128(cv[j], vy, 0x00));
            yhi =
                _mm_xor_si128(yhi, _mm_clmulepi64_si128(cv[j], vy, 0x11));
            ysum = _mm_xor_si128(ysum,
                                 _mm_clmulepi64_si128(cx[j], vyx, 0x00));
        }
        {
            __m128i zm = _mm_xor_si128(zsum, _mm_xor_si128(zlo, zhi));
            __m128i zL = _mm_xor_si128(zlo, _mm_slli_si128(zm, 8));
            __m128i zH = _mm_xor_si128(zhi, _mm_srli_si128(zm, 8));
            __m128i ym = _mm_xor_si128(ysum, _mm_xor_si128(ylo, yhi));
            __m128i yL = _mm_xor_si128(ylo, _mm_slli_si128(ym, 8));
            __m128i yH = _mm_xor_si128(yhi, _mm_srli_si128(ym, 8));
            tpc_f68_acc_t az;
            tpc_f68_acc_t ay;
            az.w0 = (uint64_t)_mm_cvtsi128_si64(zL);
            az.w1 = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(zL, 8));
            az.w2 = (uint64_t)_mm_cvtsi128_si64(zH);
            ay.w0 = (uint64_t)_mm_cvtsi128_si64(yL);
            ay.w1 = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(yL, 8));
            ay.w2 = (uint64_t)_mm_cvtsi128_si64(yH);
            S[rho] = tpc_f68_reduce(&az);
            Y[rho] = tpc_f68_reduce(&ay);
            qpad[rho] = tpc_gf_xor(qpad[rho], Y[rho]);
        }
    }
#elif defined(TPC_GF_HAVE_PMULL)
    {
        poly64x2_t cv[32];
        poly64x2_t cx[32];
        const uint64x2_t d_vec = tpc_gf_to_neon(o->delta);
        const uint8x8_t one8 = vdup_n_u8(1U);
        unsigned int j;
        for (j = 0U; j < l; j++) {
            const uint64x2_t v = tbl_load_gf_neon(&chi[j]);
            cv[j] = vreinterpretq_p64_u64(v);
            cx[j] =
                vreinterpretq_p64_u64(veorq_u64(v, vextq_u64(v, v, 1)));
        }
        for (rho = 0U; rho < M; rho++) {
            const size_t bbase = rho * l;
            const tpc_gf_t *scp = sc + bbase;
            const uint8_t *bp = row_b->bit + bbase;
            const tpc_gf128_t *mp = row_b->mac + bbase;
            const tpc_gf128_t *kp = row_b->key + bbase;
            uint64x2_t zlo = vdupq_n_u64(0ULL);
            uint64x2_t zhi = vdupq_n_u64(0ULL);
            uint64x2_t zsum = vdupq_n_u64(0ULL);
            uint64x2_t ylo = vdupq_n_u64(0ULL);
            uint64x2_t yhi = vdupq_n_u64(0ULL);
            uint64x2_t ysum = vdupq_n_u64(0ULL);
            for (j = 0U; j < l; j += 8U) {
                const int8x8_t bm8 = vneg_s8(
                    vreinterpret_s8_u8(vand_u8(vld1_u8(bp + j), one8)));
#    define TBL_DOT_LANE(k)                                            \
        do {                                                           \
            const unsigned int idx = j + (k);                          \
            const uint64x2_t scv =                                     \
                trunc68_neon(tbl_load_gf_neon(&scp[idx]));             \
            const poly64x2_t psc = vreinterpretq_p64_u64(scv);         \
            const poly64x2_t scx = vreinterpretq_p64_u64(              \
                veorq_u64(scv, vextq_u64(scv, scv, 1)));               \
            const uint64x2_t mk =                                      \
                veorq_u64(vld1q_u64(mp[idx].w), vld1q_u64(kp[idx].w)); \
            const uint64x2_t bm =                                      \
                vreinterpretq_u64_s8(vdupq_lane_s8(bm8, (k)));         \
            const uint64x2_t sbv =                                     \
                trunc68_neon(veorq_u64(mk, vandq_u64(bm, d_vec)));     \
            const poly64x2_t psb = vreinterpretq_p64_u64(sbv);         \
            const poly64x2_t sbx = vreinterpretq_p64_u64(              \
                veorq_u64(sbv, vextq_u64(sbv, sbv, 1)));               \
            zlo = veorq_u64(zlo, vreinterpretq_u64_p128(vmull_p64(     \
                                     vgetq_lane_p64(cv[idx], 0),       \
                                     vgetq_lane_p64(psc, 0))));        \
            zhi = veorq_u64(zhi, vreinterpretq_u64_p128(               \
                                     vmull_high_p64(cv[idx], psc)));   \
            zsum = veorq_u64(zsum, vreinterpretq_u64_p128(vmull_p64(   \
                                       vgetq_lane_p64(cx[idx], 0),     \
                                       vgetq_lane_p64(scx, 0))));      \
            ylo = veorq_u64(ylo, vreinterpretq_u64_p128(vmull_p64(     \
                                     vgetq_lane_p64(cv[idx], 0),       \
                                     vgetq_lane_p64(psb, 0))));        \
            yhi = veorq_u64(yhi, vreinterpretq_u64_p128(               \
                                     vmull_high_p64(cv[idx], psb)));   \
            ysum = veorq_u64(ysum, vreinterpretq_u64_p128(vmull_p64(   \
                                       vgetq_lane_p64(cx[idx], 0),     \
                                       vgetq_lane_p64(sbx, 0))));      \
        } while (0)
                TBL_DOT_LANE(0);
                TBL_DOT_LANE(1);
                TBL_DOT_LANE(2);
                TBL_DOT_LANE(3);
                TBL_DOT_LANE(4);
                TBL_DOT_LANE(5);
                TBL_DOT_LANE(6);
                TBL_DOT_LANE(7);
#    undef TBL_DOT_LANE
            }
            S[rho] = f68_finish_neon(zlo, zhi, zsum);
            Y[rho] = f68_finish_neon(ylo, yhi, ysum);
            qpad[rho] = tpc_gf_xor(qpad[rho], Y[rho]);
        }
    }
#else
    for (rho = 0U; rho < M; rho++) {
        tpc_f68_acc_t az;
        tpc_f68_acc_t ay;
        unsigned int j;
        tpc_f68_acc_zero(&az);
        tpc_f68_acc_zero(&ay);
        for (j = 0U; j < l; j++) {
            tpc_f68_mul_acc(&az, chi[j], trunc68(sc[rho * l + j]));
            tpc_f68_mul_acc(
                &ay, chi[j],
                trunc68(aw_sigma(o, aw_get(row_b, rho * l + j))));
        }
        S[rho] = tpc_f68_reduce(&az);
        Y[rho] = tpc_f68_reduce(&ay);
        qpad[rho] = tpc_gf_xor(qpad[rho], Y[rho]);
    }
#endif
}

/*
 * Streamed checked opening of e (M * l bits) and d (g * CODE_K bits)
 * without materializing the intermediate aw_t or MAC arrays.
 * Outputs: e_open[M] (l-bit masks), d_open[g] (16-bit masks).
 */
static int streaming_row_open(tpc_off_t *o, const uint8_t ctx[OFF_CTX_LEN],
                              size_t g, unsigned int l, unsigned int lB,
                              const uint32_t *pi, const aw_t *Tlo,
                              const aw_t *E, const tpc_abits_t *row_a,
                              const tpc_abits_t *row_b, uint32_t *e_open,
                              uint16_t *d_open)
{
    const size_t M = g * CODE_N;
    const size_t n_open = M * l + g * CODE_K;
    const size_t nb = (n_open + 7U) / 8U;
    uint8_t *sbuf = (uint8_t *)malloc(nb + 32U);
    uint8_t *rbuf = (uint8_t *)malloc(nb + 32U);
    uint8_t hdr[1 + OFF_CTX_LEN + 1];
    uint8_t hbuf[256 * 16];
    uint8_t h[32];
    tpc_shake256_t st;
    size_t hcnt = 0U;
    size_t gi;
#ifdef TPC_TESTING
    size_t fi;
#endif
    int rc = -1;

    if (sbuf == NULL || rbuf == NULL) {
        goto done;
    }

    /* Send pass: pack bits and hash MACs directly from Tlo, E, row_a/b. */
    hdr[0] = OFF_TAG_OPEN;
    memcpy(hdr + 1, ctx, OFF_CTX_LEN);
    hdr[1 + OFF_CTX_LEN] = o->id;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, hdr, sizeof(hdr));

    for (gi = 0U; gi < g; gi++) {
        tpc_gf_t tmac[32];
        uint32_t tbit = 0U;
        unsigned int it;
        unsigned int j;
        for (j = 0U; j < l; j++) {
            tbit |= (uint32_t)(Tlo[gi * l + j].bit & 1U) << j;
            tmac[j] = Tlo[gi * l + j].mac;
        }
        for (it = 0U; it < CODE_N; it++) {
            const size_t ridx = gi * CODE_N + it;
            const size_t rw = pi[ridx];
            const size_t bbase = rw * l;
            uint32_t ebits;
#if defined(__GNUC__) || defined(__clang__)
            if (it + 2U < CODE_N) {
                const size_t pbase = (size_t)pi[ridx + 2U] * l;
                __builtin_prefetch(row_b->bit + pbase, 0, 0);
                __builtin_prefetch(row_b->mac + pbase, 0, 0);
            }
#endif
            ebits = tbit ^ pack_bits_l(row_b->bit + bbase, l);
            e_open[ridx] = ebits;
            store_le_l(sbuf + ridx * lB, ebits, lB);
#ifdef TPC_TBL_HAVE_AVX512
            for (j = 0U; j < l; j += 4U) {
                __m512i v = _mm512_xor_si512(
                    _mm512_loadu_si512((const void *)(tmac + j)),
                    _mm512_loadu_si512(
                        (const void *)(row_b->mac + bbase + j)));
                _mm512_storeu_si512((void *)(hbuf + (hcnt + j) * 16U), v);
            }
            hcnt += l;
#elif defined(TPC_TBL_HAVE_AVX2)
            for (j = 0U; j < l; j += 2U) {
                __m256i v = _mm256_xor_si256(
                    _mm256_loadu_si256(
                        (const __m256i *)(const void *)(tmac + j)),
                    _mm256_loadu_si256(
                        (const __m256i *)(const void *)(row_b->mac +
                                                        bbase + j)));
                _mm256_storeu_si256(
                    (__m256i *)(void *)(hbuf + (hcnt + j) * 16U), v);
            }
            hcnt += l;
#elif defined(TPC_TBL_HAVE_NEON) && defined(__AARCH64EL__)
            for (j = 0U; j < l; j += 4U) {
                const uint64x2_t v0 =
                    veorq_u64(tbl_load_gf_neon(&tmac[j + 0U]),
                              vld1q_u64(row_b->mac[bbase + j + 0U].w));
                const uint64x2_t v1 =
                    veorq_u64(tbl_load_gf_neon(&tmac[j + 1U]),
                              vld1q_u64(row_b->mac[bbase + j + 1U].w));
                const uint64x2_t v2 =
                    veorq_u64(tbl_load_gf_neon(&tmac[j + 2U]),
                              vld1q_u64(row_b->mac[bbase + j + 2U].w));
                const uint64x2_t v3 =
                    veorq_u64(tbl_load_gf_neon(&tmac[j + 3U]),
                              vld1q_u64(row_b->mac[bbase + j + 3U].w));
                vst1q_u8(hbuf + (hcnt + j + 0U) * 16U,
                         vreinterpretq_u8_u64(v0));
                vst1q_u8(hbuf + (hcnt + j + 1U) * 16U,
                         vreinterpretq_u8_u64(v1));
                vst1q_u8(hbuf + (hcnt + j + 2U) * 16U,
                         vreinterpretq_u8_u64(v2));
                vst1q_u8(hbuf + (hcnt + j + 3U) * 16U,
                         vreinterpretq_u8_u64(v3));
            }
            hcnt += l;
#else
            for (j = 0U; j < l; j++) {
                tpc_gf_t mv =
                    tpc_gf_xor(tmac[j], gf_load(&row_b->mac[bbase + j]));
                tpc_block128_store_le(hbuf + (hcnt + j) * 16U,
                                      tpc_block128_from_u64(mv.lo, mv.hi));
            }
            hcnt += l;
#endif
            if (hcnt == 256U) {
                tpc_shake256_absorb(&st, hbuf, sizeof(hbuf));
                hcnt = 0U;
            }
        }
    }
    for (gi = 0U; gi < g; gi++) {
        uint8_t abit[CODE_N];
        tpc_gf_t amac[CODE_N];
        uint16_t dbits = 0U;
        unsigned int it;
        unsigned int k;
        for (it = 0U; it < CODE_N; it++) {
            size_t rw = pi[gi * CODE_N + it];
            abit[it] = row_a->bit[rw];
            amac[it] = gf_load(&row_a->mac[rw]);
        }
        for (k = 0U; k < CODE_K; k++) {
            uint8_t b = E[gi * 16U + k].bit;
            tpc_gf_t mv = E[gi * 16U + k].mac;
            uint32_t mask = code_rows[k];
            for (it = 0U; it < CODE_N; it++) {
                if ((mask >> it) & 1U) {
                    b = (uint8_t)(b ^ abit[it]);
                    mv = tpc_gf_xor(mv, amac[it]);
                }
            }
            dbits = (uint16_t)(dbits | (uint16_t)((b & 1U) << k));
            tpc_block128_store_le(hbuf + (hcnt + k) * 16U,
                                  tpc_block128_from_u64(mv.lo, mv.hi));
        }
        d_open[gi] = dbits;
        sbuf[M * lB + gi * 2U] = (uint8_t)(dbits & 0xFFU);
        sbuf[M * lB + gi * 2U + 1U] = (uint8_t)(dbits >> 8);
        hcnt += CODE_K;
        if (hcnt == 256U) {
            tpc_shake256_absorb(&st, hbuf, sizeof(hbuf));
            hcnt = 0U;
        }
    }
    if (hcnt > 0U) {
        tpc_shake256_absorb(&st, hbuf, hcnt * 16U);
        hcnt = 0U;
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, sbuf + nb, 32U);
    tpc_shake256_release(&st);

#ifdef TPC_TESTING
    if (off_fault(o, TPC_OFF_FAULT_ROW_OPEN, &fi) && n_open > 0U) {
        fi %= n_open;
        sbuf[fi >> 3] = (uint8_t)(sbuf[fi >> 3] ^ (1U << (fi & 7U)));
    }
#endif
    if (off_exchange(o, sbuf, nb + 32U, rbuf, nb + 32U) != 0) {
        goto done;
    }

    /* Receive pass: open e, d and hash expected peer MACs. */
    hdr[1 + OFF_CTX_LEN] = (uint8_t)(1U - o->id);
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, hdr, sizeof(hdr));
    {
#ifdef TPC_TBL_HAVE_AVX512
        const __m128i d128 =
            _mm_set_epi64x((long long)o->delta.hi, (long long)o->delta.lo);
        const __m512i d4 = _mm512_broadcast_i32x4(d128);
#elif defined(TPC_TBL_HAVE_NEON) && defined(__AARCH64EL__)
        const uint64x2_t d_vec = tbl_load_gf_neon(&o->delta);
#endif
        for (gi = 0U; gi < g; gi++) {
            tpc_gf_t tkey[32];
            unsigned int it;
            unsigned int j;
            for (j = 0U; j < l; j++) {
                tkey[j] = Tlo[gi * l + j].key;
            }
            for (it = 0U; it < CODE_N; it++) {
                const size_t ridx = gi * CODE_N + it;
                const size_t rw = pi[ridx];
                const size_t bbase = rw * l;
                const uint32_t pb = le_bits(rbuf + ridx * lB, lB);
#if defined(__GNUC__) || defined(__clang__)
                if (it + 2U < CODE_N) {
                    const size_t pbase = (size_t)pi[ridx + 2U] * l;
                    __builtin_prefetch(row_b->key + pbase, 0, 0);
                }
#endif
                e_open[ridx] ^= pb;
#ifdef TPC_TBL_HAVE_AVX512
                for (j = 0U; j < l; j += 4U) {
                    const __m512i kv = _mm512_xor_si512(
                        _mm512_loadu_si512((const void *)(tkey + j)),
                        _mm512_loadu_si512(
                            (const void *)(row_b->key + bbase + j)));
                    const __mmask8 pm = tbl_mask4to8[(pb >> j) & 0xFU];
                    const __m512i mv =
                        _mm512_mask_xor_epi64(kv, pm, kv, d4);
                    _mm512_storeu_si512((void *)(hbuf + (hcnt + j) * 16U),
                                        mv);
                }
                hcnt += l;
#elif defined(TPC_TBL_HAVE_NEON) && defined(__AARCH64EL__)
                for (j = 0U; j < l; j += 8U) {
                    const int8x8_t m8 =
                        tbl_mask8_neon((uint8_t)((pb >> j) & 0xFFU));
#    define TBL_OPEN_LANE(k)                                           \
        do {                                                           \
            const uint64x2_t kv =                                      \
                veorq_u64(tbl_load_gf_neon(&tkey[j + (k)]),            \
                          vld1q_u64(row_b->key[bbase + j + (k)].w));   \
            const uint64x2_t pm =                                      \
                vreinterpretq_u64_s8(vdupq_lane_s8(m8, (k)));          \
            const uint64x2_t mv = veorq_u64(kv, vandq_u64(pm, d_vec)); \
            vst1q_u8(hbuf + (hcnt + j + (k)) * 16U,                    \
                     vreinterpretq_u8_u64(mv));                        \
        } while (0)
                    TBL_OPEN_LANE(0);
                    TBL_OPEN_LANE(1);
                    TBL_OPEN_LANE(2);
                    TBL_OPEN_LANE(3);
                    TBL_OPEN_LANE(4);
                    TBL_OPEN_LANE(5);
                    TBL_OPEN_LANE(6);
                    TBL_OPEN_LANE(7);
#    undef TBL_OPEN_LANE
                }
                hcnt += l;
#else
                for (j = 0U; j < l; j++) {
                    tpc_gf_t kv = tpc_gf_xor(
                        tkey[j], gf_load(&row_b->key[bbase + j]));
                    tpc_gf_t mv = tpc_gf_xor(
                        kv, tpc_gf_sel((pb >> j) & 1U, o->delta));
                    tpc_block128_store_le(
                        hbuf + (hcnt + j) * 16U,
                        tpc_block128_from_u64(mv.lo, mv.hi));
                }
                hcnt += l;
#endif
                if (hcnt == 256U) {
                    tpc_shake256_absorb(&st, hbuf, sizeof(hbuf));
                    hcnt = 0U;
                }
            }
        }
    }
    for (gi = 0U; gi < g; gi++) {
        tpc_gf_t akey[CODE_N];
        const uint16_t pb = (uint16_t)le_bits(rbuf + M * lB + gi * 2U, 2U);
        unsigned int it;
        unsigned int k;
        d_open[gi] = (uint16_t)(d_open[gi] ^ pb);
        for (it = 0U; it < CODE_N; it++) {
            akey[it] = gf_load(&row_a->key[pi[gi * CODE_N + it]]);
        }
        for (k = 0U; k < CODE_K; k++) {
            tpc_gf_t kv = E[gi * 16U + k].key;
            uint32_t mask = code_rows[k];
            for (it = 0U; it < CODE_N; it++) {
                if ((mask >> it) & 1U) {
                    kv = tpc_gf_xor(kv, akey[it]);
                }
            }
            kv = tpc_gf_xor(kv, tpc_gf_sel((pb >> k) & 1U, o->delta));
            tpc_block128_store_le(hbuf + (hcnt + k) * 16U,
                                  tpc_block128_from_u64(kv.lo, kv.hi));
        }
        hcnt += CODE_K;
        if (hcnt == 256U) {
            tpc_shake256_absorb(&st, hbuf, sizeof(hbuf));
            hcnt = 0U;
        }
    }
    if (hcnt > 0U) {
        tpc_shake256_absorb(&st, hbuf, hcnt * 16U);
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, h, 32U);
    tpc_shake256_release(&st);
    if (memcmp(h, rbuf + nb, 32U) != 0) {
        goto done;
    }
    rc = 0;
done:
    free(sbuf);
    free(rbuf);
    return rc;
}

static void assemble_tables(const tpc_off_t *o, size_t g, unsigned int l,
                            size_t D, const uint32_t *pi,
                            const tpc_abits_t *row_a, const tpc_gf_t *sc,
                            const aw_t *Tlo, const aw_t *Thi,
                            const tpc_abits_t *kbit,
                            const uint32_t *e_open, const uint16_t *d_open,
                            tpc_block128_t *out, tpc_attempt_data_t **ad,
                            size_t G)
{
    size_t gi;
    tpc_gf_t sw[CODE_K][32];
    tpc_gf_t sv[CODE_N][32];
    tpc_gf_t st[32];
    tpc_gf_t sth[16];
    for (gi = 0U; gi < g; gi++) {
        const uint32_t *e = e_open + gi * CODE_N;
        const uint16_t dm = d_open[gi];
        tpc_gf_t sk = aw_sigma(o, aw_get(kbit, gi));
        tpc_block128_t *tab = (ad != NULL)
                                  ? (ad[gi / G]->table + (gi % G) * D)
                                  : (out + gi * D);
        unsigned int it;
        unsigned int k;
        unsigned int j;
        unsigned int xh;
        for (it = 0U; it < CODE_N; it++) {
            const size_t rw = pi[gi * CODE_N + it];
            const tpc_gf_t sa = aw_sigma(o, aw_get(row_a, rw));
            const uint32_t em = e[it];
#ifdef TPC_TBL_HAVE_AVX512
            const __m128i sa128 =
                _mm_set_epi64x((long long)sa.hi, (long long)sa.lo);
            const __m512i sa4 = _mm512_broadcast_i32x4(sa128);
            for (j = 0U; j < l; j += 4U) {
                const __m512i scv =
                    _mm512_loadu_si512((const void *)(sc + rw * l + j));
                const __mmask8 pm = tbl_mask4to8[(em >> j) & 0xFU];
                _mm512_storeu_si512(
                    (void *)(sv[it] + j),
                    _mm512_mask_xor_epi64(scv, pm, scv, sa4));
            }
#elif defined(TPC_TBL_HAVE_NEON)
            const uint64x2_t sa_vec = tbl_load_gf_neon(&sa);
            for (j = 0U; j < l; j += 8U) {
                const int8x8_t m8 =
                    tbl_mask8_neon((uint8_t)((em >> j) & 0xFFU));
#    define TBL_SV_LANE(k)                                            \
        do {                                                          \
            const uint64x2_t scv =                                    \
                tbl_load_gf_neon(&sc[rw * l + j + (k)]);              \
            const uint64x2_t pm =                                     \
                vreinterpretq_u64_s8(vdupq_lane_s8(m8, (k)));         \
            tbl_store_gf_neon(&sv[it][j + (k)],                       \
                              veorq_u64(scv, vandq_u64(pm, sa_vec))); \
        } while (0)
                TBL_SV_LANE(0);
                TBL_SV_LANE(1);
                TBL_SV_LANE(2);
                TBL_SV_LANE(3);
                TBL_SV_LANE(4);
                TBL_SV_LANE(5);
                TBL_SV_LANE(6);
                TBL_SV_LANE(7);
#    undef TBL_SV_LANE
            }
#else
            for (j = 0U; j < l; j++) {
                sv[it][j] = tpc_gf_xor(sc[rw * l + j],
                                       tpc_gf_sel((em >> j) & 1U, sa));
            }
#endif
        }
        for (k = 0U; k < CODE_K; k++) {
            uint32_t mask = code_rows[k];
#ifdef TPC_TBL_HAVE_AVX512
            __m512i acc[8];
            const unsigned int nvec = l / 4U;
            unsigned int vi;
            for (vi = 0U; vi < nvec; vi++) {
                acc[vi] = _mm512_setzero_si512();
            }
            for (it = 0U; it < CODE_N; it++) {
                if ((mask >> it) & 1U) {
                    for (vi = 0U; vi < nvec; vi++) {
                        acc[vi] = _mm512_xor_si512(
                            acc[vi], _mm512_loadu_si512((
                                         const void *)(sv[it] + 4U * vi)));
                    }
                }
            }
            for (vi = 0U; vi < nvec; vi++) {
                _mm512_storeu_si512((void *)(sw[k] + 4U * vi), acc[vi]);
            }
#elif defined(TPC_TBL_HAVE_AVX2)
            __m256i acc[16];
            const unsigned int nvec = l / 2U;
            unsigned int vi;
            for (vi = 0U; vi < nvec; vi++) {
                acc[vi] = _mm256_setzero_si256();
            }
            for (it = 0U; it < CODE_N; it++) {
                if ((mask >> it) & 1U) {
                    for (vi = 0U; vi < nvec; vi++) {
                        acc[vi] = _mm256_xor_si256(
                            acc[vi],
                            _mm256_loadu_si256(
                                (const __m256i *)(const void *)(sv[it] +
                                                                2U * vi)));
                    }
                }
            }
            for (vi = 0U; vi < nvec; vi++) {
                _mm256_storeu_si256((__m256i *)(void *)(sw[k] + 2U * vi),
                                    acc[vi]);
            }
#elif defined(TPC_TBL_HAVE_NEON)
            for (j = 0U; j < l; j += 8U) {
                uint64x2_t a0 = vdupq_n_u64(0ULL);
                uint64x2_t a1 = vdupq_n_u64(0ULL);
                uint64x2_t a2 = vdupq_n_u64(0ULL);
                uint64x2_t a3 = vdupq_n_u64(0ULL);
                uint64x2_t a4 = vdupq_n_u64(0ULL);
                uint64x2_t a5 = vdupq_n_u64(0ULL);
                uint64x2_t a6 = vdupq_n_u64(0ULL);
                uint64x2_t a7 = vdupq_n_u64(0ULL);
                for (it = 0U; it < CODE_N; it++) {
                    if ((mask >> it) & 1U) {
                        a0 = veorq_u64(a0,
                                       tbl_load_gf_neon(&sv[it][j + 0U]));
                        a1 = veorq_u64(a1,
                                       tbl_load_gf_neon(&sv[it][j + 1U]));
                        a2 = veorq_u64(a2,
                                       tbl_load_gf_neon(&sv[it][j + 2U]));
                        a3 = veorq_u64(a3,
                                       tbl_load_gf_neon(&sv[it][j + 3U]));
                        a4 = veorq_u64(a4,
                                       tbl_load_gf_neon(&sv[it][j + 4U]));
                        a5 = veorq_u64(a5,
                                       tbl_load_gf_neon(&sv[it][j + 5U]));
                        a6 = veorq_u64(a6,
                                       tbl_load_gf_neon(&sv[it][j + 6U]));
                        a7 = veorq_u64(a7,
                                       tbl_load_gf_neon(&sv[it][j + 7U]));
                    }
                }
                tbl_store_gf_neon(&sw[k][j + 0U], a0);
                tbl_store_gf_neon(&sw[k][j + 1U], a1);
                tbl_store_gf_neon(&sw[k][j + 2U], a2);
                tbl_store_gf_neon(&sw[k][j + 3U], a3);
                tbl_store_gf_neon(&sw[k][j + 4U], a4);
                tbl_store_gf_neon(&sw[k][j + 5U], a5);
                tbl_store_gf_neon(&sw[k][j + 6U], a6);
                tbl_store_gf_neon(&sw[k][j + 7U], a7);
            }
#else
            for (j = 0U; j < l; j++) {
                sw[k][j].lo = sw[k][j].hi = 0U;
            }
            for (it = 0U; it < CODE_N; it++) {
                if ((mask >> it) & 1U) {
                    for (j = 0U; j < l; j++) {
                        sw[k][j] = tpc_gf_xor(sw[k][j], sv[it][j]);
                    }
                }
            }
#endif
        }
        for (j = 0U; j < l; j++) {
            st[j] = aw_sigma(o, Tlo[gi * l + j]);
        }
        for (k = 0U; k < 16U; k++) {
            sth[k] = tpc_gf_xor(sk, aw_sigma(o, Thi[gi * 16U + k]));
        }
        for (xh = 0U; xh < 16U; xh++) {
            const unsigned int dx = (dm >> xh) & 1U;
#ifdef TPC_TBL_HAVE_AVX512
            const __m128i sh128 = _mm_set_epi64x((long long)sth[xh].hi,
                                                 (long long)sth[xh].lo);
            const __m512i sh4 = _mm512_broadcast_i32x4(sh128);
            const __mmask8 dmask = dx ? 0xFFU : 0x00U;
            for (j = 0U; j < l; j += 4U) {
                const __m512i v0 = _mm512_xor_si512(
                    sh4, _mm512_loadu_si512((const void *)(sw[xh] + j)));
                const __m512i v = _mm512_mask_xor_epi64(
                    v0, dmask, v0,
                    _mm512_loadu_si512((const void *)(st + j)));
                _mm512_storeu_si512((void *)(tab + xh * l + j), v);
            }
#elif defined(TPC_TBL_HAVE_NEON)
            const uint64x2_t sh = tbl_load_gf_neon(&sth[xh]);
            const uint64x2_t dmask = vdupq_n_u64(0ULL - (uint64_t)dx);
            for (j = 0U; j < l; j += 4U) {
                const uint64x2_t v0 = veorq_u64(
                    veorq_u64(sh, tbl_load_gf_neon(&sw[xh][j + 0U])),
                    vandq_u64(dmask, tbl_load_gf_neon(&st[j + 0U])));
                const uint64x2_t v1 = veorq_u64(
                    veorq_u64(sh, tbl_load_gf_neon(&sw[xh][j + 1U])),
                    vandq_u64(dmask, tbl_load_gf_neon(&st[j + 1U])));
                const uint64x2_t v2 = veorq_u64(
                    veorq_u64(sh, tbl_load_gf_neon(&sw[xh][j + 2U])),
                    vandq_u64(dmask, tbl_load_gf_neon(&st[j + 2U])));
                const uint64x2_t v3 = veorq_u64(
                    veorq_u64(sh, tbl_load_gf_neon(&sw[xh][j + 3U])),
                    vandq_u64(dmask, tbl_load_gf_neon(&st[j + 3U])));
                tbl_store_blk_neon(&tab[xh * l + j + 0U], v0);
                tbl_store_blk_neon(&tab[xh * l + j + 1U], v1);
                tbl_store_blk_neon(&tab[xh * l + j + 2U], v2);
                tbl_store_blk_neon(&tab[xh * l + j + 3U], v3);
            }
#else
            for (j = 0U; j < l; j++) {
                tpc_gf_t v = tpc_gf_xor(tpc_gf_xor(sth[xh], sw[xh][j]),
                                        tpc_gf_sel(dx, st[j]));
                tab[xh * l + j] = tpc_block128_from_u64(v.lo, v.hi);
            }
#endif
        }
    }
}

static void auth_row_products_inplace(const tpc_off_t *o, size_t M,
                                      unsigned int l, unsigned int lB,
                                      const uint8_t *rbuf,
                                      const uint32_t *cme, tpc_gf_t *sc)
{
    size_t rho;
    unsigned int j;
#ifdef TPC_TBL_HAVE_AVX512
    const __m128i d128 =
        _mm_set_epi64x((long long)o->delta.hi, (long long)o->delta.lo);
    const __m512i d4 = _mm512_broadcast_i32x4(d128);
    for (rho = 0U; rho < M; rho++) {
        const uint32_t mask = le_bits(rbuf + rho * lB, lB) ^ cme[rho];
        tpc_gf_t *dst = sc + rho * l;
        for (j = 0U; j < l; j += 4U) {
            const __m512i mk = _mm512_loadu_si512((const void *)(dst + j));
            const __mmask8 pm = tbl_mask4to8[(mask >> j) & 0xFU];
            _mm512_storeu_si512((void *)(dst + j),
                                _mm512_mask_xor_epi64(mk, pm, mk, d4));
        }
    }
#elif defined(TPC_TBL_HAVE_NEON)
    const uint64x2_t d_vec = tbl_load_gf_neon(&o->delta);
    for (rho = 0U; rho < M; rho++) {
        const uint32_t mask = le_bits(rbuf + rho * lB, lB) ^ cme[rho];
        tpc_gf_t *dst = sc + rho * l;
        for (j = 0U; j < l; j += 8U) {
            const int8x8_t m8 =
                tbl_mask8_neon((uint8_t)((mask >> j) & 0xFFU));
#    define TBL_AUTH_IP_LANE(k)                                     \
        do {                                                        \
            const uint64x2_t mk = tbl_load_gf_neon(&dst[j + (k)]);  \
            const uint64x2_t pm =                                   \
                vreinterpretq_u64_s8(vdupq_lane_s8(m8, (k)));       \
            tbl_store_gf_neon(&dst[j + (k)],                        \
                              veorq_u64(mk, vandq_u64(pm, d_vec))); \
        } while (0)
            TBL_AUTH_IP_LANE(0);
            TBL_AUTH_IP_LANE(1);
            TBL_AUTH_IP_LANE(2);
            TBL_AUTH_IP_LANE(3);
            TBL_AUTH_IP_LANE(4);
            TBL_AUTH_IP_LANE(5);
            TBL_AUTH_IP_LANE(6);
            TBL_AUTH_IP_LANE(7);
#    undef TBL_AUTH_IP_LANE
        }
    }
#else
    for (rho = 0U; rho < M; rho++) {
        uint32_t mask = le_bits(rbuf + rho * lB, lB) ^ cme[rho];
        for (j = 0U; j < l; j++) {
            sc[rho * l + j] = tpc_gf_xor(
                sc[rho * l + j], tpc_gf_sel((mask >> j) & 1U, o->delta));
        }
    }
#endif
}

typedef struct {
    size_t M;
    unsigned int l;
    tpc_abits_t *row_a;
    tpc_abits_t *row_b;
    tpc_gf_t *sc;
    uint32_t *rme;
} row_cot_sink_ctx_t;

/*
 * Partition the streamed COT stream [0, M * (2*l + 1)) into row_a [0, M),
 * row_b [M, M + M*l), and fold the derandomisation masks r [M + M*l, end)
 * directly into sc = r.mac XOR r.key and packed bitmasks rme[rho].
 */
static void row_cot_sink(void *vctx, int is_mac, size_t off,
                         const tpc_gf128_t *blocks, size_t len)
{
    row_cot_sink_ctx_t *c = (row_cot_sink_ctx_t *)vctx;
    const size_t M = c->M;
    const unsigned int l = c->l;
    const size_t Ml = M * (size_t)l;
    const size_t seg_b_end = M + Ml;
    size_t pos = 0U;

    while (pos < len) {
        const size_t gidx = off + pos;
        if (gidx < M) {
            size_t take = M - gidx;
            if (take > len - pos) {
                take = len - pos;
            }
            if (is_mac) {
                size_t i;
                memcpy(c->row_a->mac + gidx, blocks + pos,
                       take * sizeof(tpc_gf128_t));
                for (i = 0U; i < take; i++) {
                    c->row_a->bit[gidx + i] =
                        (uint8_t)(blocks[pos + i].w[0] & 1U);
                }
            } else {
                memcpy(c->row_a->key + gidx, blocks + pos,
                       take * sizeof(tpc_gf128_t));
            }
            pos += take;
        } else if (gidx < seg_b_end) {
            const size_t bidx = gidx - M;
            size_t take = seg_b_end - gidx;
            if (take > len - pos) {
                take = len - pos;
            }
            if (is_mac) {
                size_t i;
                memcpy(c->row_b->mac + bidx, blocks + pos,
                       take * sizeof(tpc_gf128_t));
                for (i = 0U; i < take; i++) {
                    c->row_b->bit[bidx + i] =
                        (uint8_t)(blocks[pos + i].w[0] & 1U);
                }
            } else {
                memcpy(c->row_b->key + bidx, blocks + pos,
                       take * sizeof(tpc_gf128_t));
            }
            pos += take;
        } else {
            const size_t ridx = gidx - seg_b_end;
            const size_t take = len - pos;
            size_t i;
            if (is_mac) {
                size_t rho = ridx / (size_t)l;
                unsigned int j = (unsigned int)(ridx % (size_t)l);
                for (i = 0U; i < take; i++) {
                    const uint64_t lo = blocks[pos + i].w[0];
                    const uint64_t hi = blocks[pos + i].w[1];
                    c->sc[ridx + i].lo ^= lo;
                    c->sc[ridx + i].hi ^= hi;
                    if (lo & 1U) {
                        c->rme[rho] |= (uint32_t)1U << j;
                    }
                    if (++j == l) {
                        j = 0U;
                        rho++;
                    }
                }
            } else {
                for (i = 0U; i < take; i++) {
                    c->sc[ridx + i].lo ^= blocks[pos + i].w[0];
                    c->sc[ridx + i].hi ^= blocks[pos + i].w[1];
                }
            }
            pos += take;
        }
    }
}

#ifdef TPC_SIMD_TEST_HARNESS
static void auth_row_products(const tpc_off_t *o, size_t M, unsigned int l,
                              unsigned int lB, const uint8_t *rbuf,
                              const uint32_t *cme, const tpc_abits_t *rows,
                              tpc_gf_t *sc)
{
    size_t rho;
    unsigned int j;
#    ifdef TPC_TBL_HAVE_AVX512
    const __m128i d128 =
        _mm_set_epi64x((long long)o->delta.hi, (long long)o->delta.lo);
    const __m512i d4 = _mm512_broadcast_i32x4(d128);
    for (rho = 0U; rho < M; rho++) {
        const uint32_t mask = le_bits(rbuf + rho * lB, lB) ^ cme[rho];
        const size_t rbase = M + (M + rho) * l;
        tpc_gf_t *dst = sc + rho * l;
        for (j = 0U; j < l; j += 4U) {
            const __m512i mk = _mm512_xor_si512(
                _mm512_loadu_si512((const void *)(rows->mac + rbase + j)),
                _mm512_loadu_si512((const void *)(rows->key + rbase + j)));
            const __mmask8 pm = tbl_mask4to8[(mask >> j) & 0xFU];
            _mm512_storeu_si512((void *)(dst + j),
                                _mm512_mask_xor_epi64(mk, pm, mk, d4));
        }
    }
#    elif defined(TPC_TBL_HAVE_NEON)
    const uint64x2_t d_vec = tbl_load_gf_neon(&o->delta);
    for (rho = 0U; rho < M; rho++) {
        const uint32_t mask = le_bits(rbuf + rho * lB, lB) ^ cme[rho];
        const size_t rbase = M + (M + rho) * l;
        tpc_gf_t *dst = sc + rho * l;
        for (j = 0U; j < l; j += 8U) {
            const int8x8_t m8 =
                tbl_mask8_neon((uint8_t)((mask >> j) & 0xFFU));
#        define TBL_AUTH_LANE(k)                                        \
            do {                                                        \
                const uint64x2_t mk =                                   \
                    veorq_u64(vld1q_u64(rows->mac[rbase + j + (k)].w),  \
                              vld1q_u64(rows->key[rbase + j + (k)].w)); \
                const uint64x2_t pm =                                   \
                    vreinterpretq_u64_s8(vdupq_lane_s8(m8, (k)));       \
                tbl_store_gf_neon(&dst[j + (k)],                        \
                                  veorq_u64(mk, vandq_u64(pm, d_vec))); \
            } while (0)
            TBL_AUTH_LANE(0);
            TBL_AUTH_LANE(1);
            TBL_AUTH_LANE(2);
            TBL_AUTH_LANE(3);
            TBL_AUTH_LANE(4);
            TBL_AUTH_LANE(5);
            TBL_AUTH_LANE(6);
            TBL_AUTH_LANE(7);
#        undef TBL_AUTH_LANE
        }
    }
#    else
    for (rho = 0U; rho < M; rho++) {
        uint32_t mask = le_bits(rbuf + rho * lB, lB) ^ cme[rho];
        const size_t rbase = M + (M + rho) * l;
        for (j = 0U; j < l; j++) {
            tpc_gf_t mk = tpc_gf_xor(gf_load(&rows->mac[rbase + j]),
                                     gf_load(&rows->key[rbase + j]));
            sc[rho * l + j] =
                tpc_gf_xor(mk, tpc_gf_sel((mask >> j) & 1U, o->delta));
        }
    }
#    endif
}
#endif /* TPC_SIMD_TEST_HARNESS */

static inline void row_fill_hdr(uint8_t in[ROW_IN_LEN], uint8_t tag,
                                const uint8_t pid[32], uint32_t bat,
                                uint8_t party)
{
    in[0] = tag;
    memcpy(in + 1, pid, 32U);
    put_u32(in + 33, bat);
    in[41] = party;
}

static inline void row_fill_entry(uint8_t in[ROW_IN_LEN], uint32_t row,
                                  tpc_gf_t val)
{
    put_u32(in + 37, row);
    tpc_block128_store_le(in + 42, tpc_block128_from_u64(val.lo, val.hi));
}

static void eq_in_hash(uint8_t out[32], const uint8_t pid[32],
                       uint32_t bat, const tpc_gf_t *S, size_t M)
{
    tpc_shake256_t st;
    uint8_t hdr[1 + 32 + 4];
    uint8_t ebuf[450U * F68_BYTES];
    size_t pos = 0U;
    size_t rho;

    hdr[0] = OFF_TAG_EQ_IN;
    memcpy(hdr + 1, pid, 32U);
    put_u32(hdr + 33, bat);
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, hdr, sizeof(hdr));
    for (rho = 0U; rho < M; rho++) {
        store_f68(ebuf + pos, S[rho]);
        pos += F68_BYTES;
        if (pos == sizeof(ebuf)) {
            tpc_shake256_absorb(&st, ebuf, pos);
            pos = 0U;
        }
    }
    if (pos > 0U) {
        tpc_shake256_absorb(&st, ebuf, pos);
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, 32U);
    tpc_shake256_release(&st);
}

#ifdef TPC_TESTING
void tpc_test_off_row_hash(uint8_t *out, size_t outlen, uint8_t tag,
                           const uint8_t pid[32], uint32_t bat,
                           uint32_t row, uint8_t party,
                           const uint8_t blk_le[16])
{
    uint8_t in[ROW_IN_LEN];
    tpc_block128_t b = tpc_block128_load_le(blk_le);
    tpc_gf_t v;
    v.lo = b.lo;
    v.hi = b.hi;
    row_fill_hdr(in, tag, pid, bat, party);
    row_fill_entry(in, row, v);
    tpc_shake256(out, outlen, in, sizeof(in));
}

void tpc_test_off_eq_in_hash(uint8_t out[32], const uint8_t pid[32],
                             uint32_t bat, const uint8_t *s_f68, size_t M)
{
    tpc_gf_t *S = (tpc_gf_t *)malloc((M > 0U ? M : 1U) * sizeof(tpc_gf_t));
    size_t i;
    if (S == NULL) {
        return;
    }
    for (i = 0U; i < M; i++) {
        S[i] = load_f68(s_f68 + i * F68_BYTES);
    }
    eq_in_hash(out, pid, bat, S, M);
    free(S);
}
#endif /* TPC_TESTING */

void off_tables_pre_release(off_tables_pre_t *st)
{
    if (st == NULL) {
        return;
    }
    tpc_abits_release(&st->row_a);
    tpc_abits_release(&st->row_b);
    off_large_free(st->sc, st->sc_bytes);
    free(st->rme);
    free(st->pi);
    memset(st, 0, sizeof(*st));
}

int off_tables_step1_cots(tpc_off_t *o, size_t g, off_tables_pre_t *st)
{
    const tpc_params_t *p = o->p;
    const unsigned int l = p->table_lo;
    const unsigned int lB = l / 8U;
    const size_t M = g * CODE_N;
    const size_t sc_bytes = M * (size_t)l * sizeof(tpc_gf_t);
    int rc = -1;

    memset(st, 0, sizeof(*st));
    if (o->dead) {
        return -1;
    }
    st->bat = ++o->bat;
    st->g = g;
    st->M = M;
    st->l = l;
    st->lB = lB;
    st->sc_bytes = sc_bytes;

    /*
     * 1. Stream random authenticated bits: a (M), b (M l), r (M l).
     * Fold r.mac XOR r.key directly into sc and r.bit into rme so r is
     * never materialised as a full tpc_abits_t array.
     */
    off_meter_begin(o, TPC_OFF_ROW_COT);
    st->sc = (tpc_gf_t *)off_large_alloc(sc_bytes);
    st->rme = (uint32_t *)calloc(M, sizeof(uint32_t));
    if (st->sc == NULL || st->rme == NULL ||
        tpc_abits_alloc(&st->row_a, M) != 0 ||
        tpc_abits_alloc(&st->row_b, M * l) != 0) {
        goto done;
    }
    {
        row_cot_sink_ctx_t sctx;
        sctx.M = M;
        sctx.l = l;
        sctx.row_a = &st->row_a;
        sctx.row_b = &st->row_b;
        sctx.sc = st->sc;
        sctx.rme = st->rme;
        if (tpc_tinyot_cots_stream_halves(o->bo, M * (2U * l + 1U),
                                          row_cot_sink, &sctx) != 0) {
            goto done;
        }
    }
    off_meter_end(o);
    rc = 0;
done:
    if (rc != 0) {
        off_fail(o);
        off_tables_pre_release(st);
    }
    return rc;
}

int off_tables_steps2to7(tpc_off_t *o, off_tables_pre_t *st,
                         const tpc_abits_t *eq_abits)
{
    const unsigned int l = st->l;
    const unsigned int lB = st->lB;
    const size_t M = st->M;
    const uint32_t bat = st->bat;
    const uint8_t me = o->id;
    const uint8_t pe = (uint8_t)(1U - o->id);
    const uint32_t lmask = (l == 32U) ? 0xFFFFFFFFU : ((1U << l) - 1U);
    uint32_t *vs = NULL;
    uint32_t *hr = NULL;
    uint32_t *cme = NULL;
    tpc_gf_t *qpad = NULL;
    tpc_gf_t *vsc = NULL;
    tpc_gf_t *hcr = NULL;
    tpc_gf_t *S = NULL;
    tpc_gf_t *Y = NULL;
    uint8_t *sbuf = NULL;
    uint8_t *rbuf = NULL;
    tpc_gf_t chi[32];
    uint8_t seed[32];
    uint8_t lab[9];
#ifdef TPC_TESTING
    size_t fi;
#endif
    size_t rho;
    size_t j;
    int rc = -1;

    if (o->dead || st->rme == NULL || st->sc == NULL) {
        return -1;
    }

    /* 2. cross terms (8-row tiles, 8-way SHAKE256) */
    off_meter_begin(o, TPC_OFF_ROW_PROD);
    vs = (uint32_t *)malloc(M * sizeof(uint32_t));
    hr = (uint32_t *)malloc(M * sizeof(uint32_t));
    cme = (uint32_t *)calloc(M, sizeof(uint32_t));
    qpad = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
    vsc = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
    hcr = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
    sbuf = (uint8_t *)malloc(M * F68_BYTES + 64U);
    rbuf = (uint8_t *)malloc(M * F68_BYTES + 64U);
    if (vs == NULL || hr == NULL || cme == NULL || qpad == NULL ||
        vsc == NULL || hcr == NULL || sbuf == NULL || rbuf == NULL) {
        goto done;
    }
    {
        uint8_t in_b[24][ROW_IN_LEN];
        uint8_t in_c[24][ROW_IN_LEN];
        const uint8_t *in_bp[24];
        const uint8_t *in_cp[24];
        uint8_t out_b[24][4];
        uint8_t out_c[24][F68_BYTES];
        uint8_t *out_bp[24];
        uint8_t *out_cp[24];
        unsigned int t;
        for (t = 0U; t < 24U; t++) {
            uint8_t party_byte = (t % 3U == 2U) ? me : pe;
            row_fill_hdr(in_b[t], OFF_TAG_ROW_BIT, o->pid, bat,
                         party_byte);
            row_fill_hdr(in_c[t], OFF_TAG_ROW_CHK, o->pid, bat,
                         party_byte);
            in_bp[t] = in_b[t];
            in_cp[t] = in_c[t];
            out_bp[t] = out_b[t];
            out_cp[t] = out_c[t];
        }
        for (rho = 0U; rho < M; rho += 8U) {
            size_t cnt = (M - rho < 8U) ? (M - rho) : 8U;
            size_t k;
            for (k = 0U; k < cnt; k++) {
                size_t r = rho + k;
                tpc_gf_t kd = gf_load(&st->row_a.key[r]);
                tpc_gf_t kd1 = tpc_gf_xor(kd, o->delta);
                tpc_gf_t ma = gf_load(&st->row_a.mac[r]);
                unsigned int base = (unsigned int)(k * 3U);
                row_fill_entry(in_b[base + 0U], (uint32_t)r, kd);
                row_fill_entry(in_b[base + 1U], (uint32_t)r, kd1);
                row_fill_entry(in_b[base + 2U], (uint32_t)r, ma);
                memcpy(in_c[base + 0U] + 37, in_b[base + 0U] + 37, 21U);
                memcpy(in_c[base + 1U] + 37, in_b[base + 1U] + 37, 21U);
                memcpy(in_c[base + 2U] + 37, in_b[base + 2U] + 37, 21U);
            }
            for (k = cnt; k < 8U; k++) {
                unsigned int base = (unsigned int)(k * 3U);
                memcpy(in_b[base + 0U], in_b[0], ROW_IN_LEN);
                memcpy(in_b[base + 1U], in_b[0], ROW_IN_LEN);
                memcpy(in_b[base + 2U], in_b[0], ROW_IN_LEN);
                memcpy(in_c[base + 0U], in_c[0], ROW_IN_LEN);
                memcpy(in_c[base + 1U], in_c[0], ROW_IN_LEN);
                memcpy(in_c[base + 2U], in_c[0], ROW_IN_LEN);
            }
            tpc_shake256x8(out_bp, lB, in_bp, ROW_IN_LEN);
            tpc_shake256x8(out_bp + 8, lB, in_bp + 8, ROW_IN_LEN);
            tpc_shake256x8(out_bp + 16, lB, in_bp + 16, ROW_IN_LEN);
            tpc_shake256x8(out_cp, F68_BYTES, in_cp, ROW_IN_LEN);
            tpc_shake256x8(out_cp + 8, F68_BYTES, in_cp + 8, ROW_IN_LEN);
            tpc_shake256x8(out_cp + 16, F68_BYTES, in_cp + 16, ROW_IN_LEN);
            for (k = 0U; k < cnt; k++) {
                size_t r = rho + k;
                unsigned int base = (unsigned int)(k * 3U);
                uint32_t h0 = le_bits(out_b[base + 0U], lB) & lmask;
                uint32_t h1 = le_bits(out_b[base + 1U], lB) & lmask;
                uint32_t bme = pack_bits_l(st->row_b.bit + r * l, l);
                tpc_gf_t c0 = load_f68(out_c[base + 0U]);
                vs[r] = h0;
                hr[r] = le_bits(out_b[base + 2U], lB) & lmask;
                store_le_l(sbuf + r * lB, h0 ^ h1 ^ bme, lB);
                vsc[r] = c0;
                qpad[r] = tpc_gf_xor(c0, load_f68(out_c[base + 1U]));
                hcr[r] = load_f68(out_c[base + 2U]);
            }
        }
    }
    if (off_exchange(o, sbuf, M * lB, rbuf, M * lB) != 0) {
        goto done;
    }
    for (rho = 0U; rho < M; rho++) {
        uint32_t G = le_bits(rbuf + rho * lB, lB);
        uint32_t ame = st->row_a.bit[rho];
        uint32_t bme = pack_bits_l(st->row_b.bit + rho * l, l);
        uint32_t u = hr[rho] ^ ((0U - ame) & G);
        cme[rho] = ((0U - ame) & bme) ^ u ^ vs[rho];
    }
#ifdef TPC_TESTING
    if (off_fault(o, TPC_OFF_FAULT_ROW_PRODUCT, &fi)) {
        cme[fi % M] ^= 1U;
    }
#endif

    /* 3. authenticate the products: t = c xor r */
    for (rho = 0U; rho < M; rho++) {
        store_le_l(sbuf + rho * lB, cme[rho] ^ st->rme[rho], lB);
    }
    if (off_exchange(o, sbuf, M * lB, rbuf, M * lB) != 0) {
        goto done;
    }
    auth_row_products_inplace(o, M, l, lB, rbuf, cme, st->sc);
    free(vs);
    vs = NULL;
    free(hr);
    hr = NULL;
    free(cme);
    cme = NULL;
    free(st->rme);
    st->rme = NULL;
    off_meter_end(o);

    /* 4. coin chi, after all products are fixed */
    if (off_coin(o, seed) != 0) {
        goto done;
    }
    {
        uint8_t cb[32U * F68_BYTES];
        off_label(lab, OFF_CTX_ROWS, bat, 1U);
        off_exp(seed, lab, sizeof(lab), cb, l * F68_BYTES);
        for (j = 0U; j < l; j++) {
            chi[j] = load_f68(cb + j * F68_BYTES);
        }
    }

    /* 5. keyed check: Y, Z per row; transfer of Y; shares S */
    off_meter_begin(o, TPC_OFF_ROW_CHECK);
    S = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
    Y = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
    if (S == NULL || Y == NULL) {
        goto done;
    }
    row_checks_dot_all(o, M, l, chi, st->sc, &st->row_b, S, Y, qpad);
#ifdef TPC_TESTING
    if (off_fault(o, TPC_OFF_FAULT_ROW_CHECK, &fi)) {
        /* an error in the message of a row matters only if the
         * receiver's share of a is 1, so it is made in every row */
        for (rho = 0U; rho < M; rho++) {
            qpad[rho].lo ^= 1U << (fi % 64U);
        }
    }
#endif
    pack68(sbuf, qpad, M);
    if (off_exchange(o, sbuf, (M * 68U + 7U) / 8U, rbuf,
                     (M * 68U + 7U) / 8U) != 0) {
        goto done;
    }
    unpack68(qpad, rbuf, M);
    for (rho = 0U; rho < M; rho++) {
        unsigned int ame = st->row_a.bit[rho];
        tpc_gf_t U = tpc_gf_xor(hcr[rho], tpc_gf_sel(ame, qpad[rho]));
        S[rho] = tpc_gf_xor(tpc_gf_xor(S[rho], tpc_gf_sel(ame, Y[rho])),
                            tpc_gf_xor(U, vsc[rho]));
    }
    off_meter_end(o);

    /* 6. hash of all check values, compared by the equality test */
    off_meter_begin(o, TPC_OFF_EQ);
    {
        uint8_t X[32];
        int equal = 0;
        eq_in_hash(X, o->pid, bat, S, M);
#ifdef TPC_TESTING
        if (off_fault(o, TPC_OFF_FAULT_EQ_VALUE, &fi)) {
            X[fi % 32U] ^= 1U;
        }
#endif
        if (off_equal_with_abits(o, X, eq_abits, &equal) != 0 || !equal) {
            goto done;
        }
    }
    off_meter_end(o);

    /* 7. bijection of the rows, after the test returned "equal" */
    st->pi = (uint32_t *)malloc(M * sizeof(uint32_t));
    if (st->pi == NULL || off_coin(o, seed) != 0) {
        goto done;
    }
    off_label(lab, OFF_CTX_ROWS, bat, 2U);
    bijection(st->pi, M, seed, lab);
    rc = 0;
done:
    if (rc != 0) {
        off_fail(o);
        off_tables_pre_release(st);
    }
    free(vs);
    free(hr);
    free(cme);
    free(qpad);
    free(vsc);
    free(hcr);
    free(S);
    free(Y);
    free(sbuf);
    free(rbuf);
    off_trim_heap();
    return rc;
}

int off_tables_pre(tpc_off_t *o, size_t g, off_tables_pre_t *st)
{
    if (off_tables_step1_cots(o, g, st) != 0) {
        return -1;
    }
    return off_tables_steps2to7(o, st, NULL);
}

int off_tables_post(tpc_off_t *o, size_t g, aw_t *E, aw_t *Tlo, aw_t *Thi,
                    const tpc_abits_t *kbit, off_tables_pre_t *st,
                    tpc_block128_t *out, tpc_attempt_data_t **ad, size_t A)
{
    const tpc_params_t *p = o->p;
    const unsigned int l = st->l;
    const unsigned int lB = st->lB;
    const size_t D = p->D;
    const size_t M = st->M;
    uint32_t *e_open = NULL;
    uint16_t *d_open = NULL;
    uint8_t ctx[OFF_CTX_LEN];
    int rc = -1;

    if (o->dead) {
        goto done;
    }

    /* 8, 9, 11. streamed checked opening of e (M l bits) and d (16 g bits)
     */
    off_meter_begin(o, TPC_OFF_ROW_OPEN);
    e_open = (uint32_t *)malloc(M * sizeof(uint32_t));
    d_open = (uint16_t *)malloc(g * sizeof(uint16_t));
    if (e_open == NULL || d_open == NULL) {
        goto done;
    }
    off_ctx(o, ctx, OFF_CTX_ROWS, st->bat, 0U);
    if (streaming_row_open(o, ctx, g, l, lB, st->pi, Tlo, E, &st->row_a,
                           &st->row_b, e_open, d_open) != 0) {
        goto done;
    }
    off_meter_end(o);

    /* row_b is not needed for table assembly; release before output. */
    tpc_abits_release(&st->row_b);

    /* 10. table strings from the Delta*-shares */
    if (ad != NULL) {
        size_t a;
        for (a = 0U; a < A; a++) {
            ad[a] = tpc_attempt_alloc(p);
            if (ad[a] == NULL) {
                goto done;
            }
        }
    }
    assemble_tables(o, g, l, D, st->pi, &st->row_a, st->sc, Tlo, Thi, kbit,
                    e_open, d_open, out, ad, p->gates);
    rc = 0;
done:
    if (rc != 0) {
        off_fail(o);
    }
    off_tables_pre_release(st);
    free(e_open);
    free(d_open);
    off_trim_heap();
    return rc;
}

int off_tables(tpc_off_t *o, size_t g, const tpc_abits_t *alpha,
               const tpc_abits_t *kbit, tpc_block128_t *out,
               tpc_attempt_data_t **ad, size_t A)
{
    const unsigned int l = o->p->table_lo;
    aw_t *E = NULL;
    aw_t *Tlo = NULL;
    aw_t *Thi = NULL;
    off_tables_pre_t st;
    int rc = -1;

    memset(&st, 0, sizeof(st));
    if (o->dead) {
        return -1;
    }

    /* 0. one-hot vectors */
    off_meter_begin(o, TPC_OFF_ONEHOT);
    E = (aw_t *)malloc(g * 16U * sizeof(aw_t));
    Thi = (aw_t *)malloc(g * 16U * sizeof(aw_t));
    Tlo = (aw_t *)malloc(g * l * sizeof(aw_t));
    if (E == NULL || Thi == NULL || Tlo == NULL ||
        off_tables_onehot(o, g, alpha, E, Tlo, Thi, 1) != 0) {
        off_fail(o);
        goto done;
    }
    off_meter_end(o);

    if (off_tables_pre(o, g, &st) != 0) {
        goto done;
    }
    rc = off_tables_post(o, g, E, Tlo, Thi, kbit, &st, out, ad, A);
done:
    free(E);
    free(Tlo);
    free(Thi);
    off_tables_pre_release(&st);
    return rc;
}

#ifdef TPC_SIMD_TEST_HARNESS
uint32_t tpc_test_tbl_pack_bits_l(const uint8_t *bits, unsigned int l)
{
    return pack_bits_l(bits, l);
}

void tpc_test_tbl_row_checks_dot_all(const tpc_off_t *o, size_t M,
                                     unsigned int l,
                                     const tpc_gf_t chi[32],
                                     const tpc_gf_t *sc,
                                     const tpc_abits_t *rows, tpc_gf_t *S,
                                     tpc_gf_t *Y, tpc_gf_t *qpad)
{
    tpc_abits_t row_b;
    row_b.n = M * (size_t)l;
    row_b.bit = rows->bit + M;
    row_b.mac = rows->mac + M;
    row_b.key = rows->key + M;
    row_checks_dot_all(o, M, l, chi, sc, &row_b, S, Y, qpad);
}

int tpc_test_tbl_streaming_row_open(
    tpc_off_t *o, const uint8_t ctx[OFF_CTX_LEN], size_t g, unsigned int l,
    unsigned int lB, const uint32_t *pi, const aw_t *Tlo, const aw_t *E,
    const tpc_abits_t *rows, uint32_t *e_open, uint16_t *d_open)
{
    const size_t M = g * CODE_N;
    tpc_abits_t row_b;
    row_b.n = M * (size_t)l;
    row_b.bit = rows->bit + M;
    row_b.mac = rows->mac + M;
    row_b.key = rows->key + M;
    return streaming_row_open(o, ctx, g, l, lB, pi, Tlo, E, rows, &row_b,
                              e_open, d_open);
}

void tpc_test_tbl_assemble_tables(
    const tpc_off_t *o, size_t g, unsigned int l, size_t D,
    const uint32_t *pi, const tpc_abits_t *rows, const tpc_gf_t *sc,
    const aw_t *Tlo, const aw_t *Thi, const tpc_abits_t *kbit,
    const uint32_t *e_open, const uint16_t *d_open, tpc_block128_t *out)
{
    assemble_tables(o, g, l, D, pi, rows, sc, Tlo, Thi, kbit, e_open,
                    d_open, out, NULL, 0U);
}

void tpc_test_tbl_auth_row_products(const tpc_off_t *o, size_t M,
                                    unsigned int l, unsigned int lB,
                                    const uint8_t *rbuf,
                                    const uint32_t *cme,
                                    const tpc_abits_t *rows, tpc_gf_t *sc)
{
    auth_row_products(o, M, l, lB, rbuf, cme, rows, sc);
}
#endif
