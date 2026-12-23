/*
 * Consistency of commitments and circuit bits.
 *
 * Prover P_i holds m values x_j modulo 2^n twice: as Galois-ring
 * commitments [x_j] (used online) and as authenticated bits known to P_i
 * (used by the Boolean circuit). One run, for both provers at once:
 *   1. P_i samples 68 masks rho_k, inputs their bits and commits to them.
 *   2. Public coin, drawn after all commitments of the run: subsets
 *      S_1 .. S_68 of [m] per prover.
 *   3. P_i opens X_k = sum_{j in S_k} x_j + rho_k from the commitments
 *      (values and one hash of the MACs).
 *   4. P_i proves in zero knowledge, on the authenticated bits, that the
 *      ripple-carry sum rho_k + x_{j_1} + x_{j_2} + .. (n - 1 ANDs per
 *      addition) equals X_k bit by bit.
 *
 * The proof treats a wire known to the prover as a commitment under the
 * verifier's global key: the prover holds (v, M), the verifier
 * K' = M xor v Delta. Each AND output is committed with a fresh correlated
 * OT and one correction bit; all AND relations are checked at once over
 * F128: with B = K'_x K'_y + K'_z Delta = A0 + A1 Delta for a correct
 * gate (A0 = M_x M_y, A1 = v_x M_y + v_y M_x + M_z), the prover sends
 * U = sum r^g A0_g + M*, V = sum r^g A1_g + A* for a public random r and a
 * random committed mask (A*, M*), and the verifier checks
 * sum r^g B_g + K* = U + V Delta. The final sums are opened as zero by a
 * hash of their MACs.
 */

#include <stdlib.h>
#include <string.h>

#if defined(__SSE2__) && defined(__x86_64__)
#    include <emmintrin.h>
#elif defined(__aarch64__) && defined(__ARM_NEON)
#    include <arm_neon.h>
#    define TPC_LINK_HAVE_NEON 1
#endif

#include "internal.h"
#include "oracle.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif

#define T_LINK TPC_OFF_LINK_CHECKS

/* A committed bit in the proof: the prover holds (v, MAC), the verifier
 * (0, key). */
typedef struct {
    tpc_gf_t t;
    uint8_t v;
} cw_t;

typedef struct {
    tpc_off_t *o;
    int prover;
    size_t next;
    size_t limit;
    const tpc_abits_t *cot;
    /* packed corrections */
    uint8_t *corr;
    /* prover: A0, A1 per gate; verifier: B per gate */
    tpc_gf_t *a0;
    tpc_gf_t *a1;
#ifdef TPC_TESTING
    size_t fault;
#endif
} zk_t;

static cw_t cw_xor(cw_t a, cw_t b)
{
    cw_t r;
    r.t = tpc_gf_xor(a.t, b.t);
    r.v = (uint8_t)(a.v ^ b.v);
    return r;
}

#ifdef TPC_TESTING
/* Add a public bit. */
static cw_t cw_addc(const zk_t *z, cw_t a, unsigned int c)
{
    if (z->prover) {
        a.v = (uint8_t)(a.v ^ (c & 1U));
    } else {
        a.t = tpc_gf_xor(a.t, tpc_gf_sel(c, z->o->delta));
    }
    return a;
}

static cw_t zk_and(zk_t *z, cw_t x, cw_t y)
{
    size_t k = z->next++;
    cw_t r;
    if (z->prover) {
        uint8_t v = (uint8_t)(x.v & y.v);
        uint8_t rb = z->cot->bit[k];
        tpc_gf_t mr = gf_load(&z->cot->mac[k]);
        if (k == z->fault) {
            v ^= 1U;
        }
        z->corr[k >> 3] =
            (uint8_t)(z->corr[k >> 3] | (uint8_t)((v ^ rb) << (k & 7U)));
        z->a0[k] = tpc_f128_mul(x.t, y.t);
        z->a1[k] = tpc_gf_xor(
            tpc_gf_xor(tpc_gf_sel(x.v, y.t), tpc_gf_sel(y.v, x.t)), mr);
        r.v = v;
        r.t = mr;
    } else {
        uint8_t d = off_getbit(z->corr, k);
        tpc_gf_t kz = tpc_gf_xor(gf_load(&z->cot->key[k]),
                                 tpc_gf_sel(d, z->o->delta));
        z->a0[k] = tpc_f128_mul_add(x.t, y.t, kz, z->o->delta);
        r.v = 0U;
        r.t = kz;
    }
    return r;
}

/* acc = acc + x modulo 2^n, n - 1 ANDs. */
static void zk_add(zk_t *z, cw_t *acc, const cw_t *x, unsigned int n)
{
    cw_t c;
    unsigned int b;
    int have_c = 0;
    memset(&c, 0, sizeof(c));
    for (b = 0U; b < n; b++) {
        cw_t s = cw_xor(acc[b], x[b]);
        cw_t nc;
        if (have_c) {
            s = cw_xor(s, c);
        }
        if (b + 1U < n) {
            if (have_c) {
                nc = cw_xor(zk_and(z, cw_xor(acc[b], c), cw_xor(x[b], c)),
                            c);
            } else {
                nc = zk_and(z, acc[b], x[b]);
            }
            c = nc;
            have_c = 1;
        }
        acc[b] = s;
    }
}

/* The committed bits of value j of prover p as seen by this party. */
static void load_value(const tpc_off_t *o, int prover,
                       const tpc_abits_t *bits, size_t j, uint16_t value,
                       unsigned int n, cw_t *out)
{
    unsigned int b;
    for (b = 0U; b < n; b++) {
        size_t w = j * n + b;
        if (prover) {
            out[b].v = (uint8_t)((value >> b) & 1U);
            out[b].t = gf_load(&bits->mac[w]);
        } else {
            out[b].v = 0U;
            out[b].t = tpc_gf_xor(gf_load(&bits->key[w]),
                                  tpc_gf_sel(bits->bit[w], o->delta));
        }
    }
}

static int in_subset(const uint8_t *sub, size_t m, size_t k, size_t j)
{
    size_t bb = (m + 7U) / 8U;
    return (sub[k * bb + (j >> 3)] >> (j & 7U)) & 1U;
}

/*
 * Evaluate the T sums of prover p: acc_k = rho_k + sum x_j, then
 * acc_k xor X_k (which must be zero); zero[k n + b] receives the tag of
 * that bit.
 */
static void zk_eval(zk_t *z, size_t m, const uint8_t *sub,
                    const tpc_abits_t *xb, const uint16_t *xv,
                    const tpc_abits_t *rb, const uint16_t *rv,
                    const uint16_t *X, tpc_gf_t *zero)
{
    const unsigned int n = z->o->p->n;
    cw_t acc[16];
    cw_t xin[16];
    size_t k;
    size_t j;
    unsigned int b;
    for (k = 0U; k < T_LINK; k++) {
        load_value(z->o, z->prover, rb, k, rv != NULL ? rv[k] : 0U, n,
                   acc);
        for (j = 0U; j < m; j++) {
            if (in_subset(sub, m, k, j)) {
                load_value(z->o, z->prover, xb, j, xv != NULL ? xv[j] : 0U,
                           n, xin);
                zk_add(z, acc, xin, n);
            }
        }
        for (b = 0U; b < n; b++) {
            zero[k * n + b] = cw_addc(z, acc[b], (X[k] >> b) & 1U).t;
        }
    }
}
#endif /* TPC_TESTING */

#ifdef TPC_TESTING
/* sum_g r^(g+1) v_g by Horner's rule. */
static tpc_gf_t horner(const tpc_gf_t *v, size_t cnt, tpc_gf_t r)
{
    return tpc_f128_horner(v, cnt, r);
}
#endif

static size_t extract_subset(uint32_t *idx, const uint8_t *sub, size_t m,
                             size_t k)
{
    const size_t bb = (m + 7U) / 8U;
    const uint8_t *row = sub + k * bb;
    size_t cnt = 0U;
    size_t byte_i = 0U;
#if defined(__GNUC__) || defined(__clang__)
    while (byte_i + 8U <= bb) {
        uint64_t w;
        memcpy(&w, row + byte_i, 8U);
        while (w != 0U) {
            unsigned int tz = (unsigned int)__builtin_ctzll(w);
            size_t j = byte_i * 8U + tz;
            if (j < m) {
                idx[cnt++] = (uint32_t)j;
            }
            w &= w - 1U;
        }
        byte_i += 8U;
    }
#endif
    while (byte_i < bb) {
        uint8_t b = row[byte_i];
        while (b != 0U) {
            unsigned int bit;
            for (bit = 0U; bit < 8U; bit++) {
                if ((b >> bit) & 1U) {
                    size_t j = byte_i * 8U + bit;
                    if (j < m) {
                        idx[cnt++] = (uint32_t)j;
                    }
                    b = (uint8_t)(b & (uint8_t) ~(1U << bit));
                    break;
                }
            }
        }
        byte_i++;
    }
    return cnt;
}

/* Precompute verifier tags key ^ sel(bit, delta) for count wires. */
static void precompute_vtags(tpc_gf_t *dst, const tpc_off_t *o,
                             const tpc_abits_t *bits, size_t count)
{
    const tpc_gf_t delta = o->delta;
    size_t w = 0U;
#ifdef TPC_LINK_HAVE_NEON
    const uint64x2_t d_vec =
        vcombine_u64(vcreate_u64(delta.lo), vcreate_u64(delta.hi));
    const uint8x8_t one8 = vdup_n_u8(1U);
    for (; w + 8U <= count; w += 8U) {
        const int8x8_t m8 = vneg_s8(
            vreinterpret_s8_u8(vand_u8(vld1_u8(bits->bit + w), one8)));
#    define LINK_VTAG_LANE(l)                                         \
        do {                                                          \
            const uint64x2_t kv = vld1q_u64(bits->key[w + (l)].w);    \
            const uint64x2_t bm =                                     \
                vreinterpretq_u64_s8(vdupq_lane_s8(m8, (l)));         \
            const uint64x2_t v = veorq_u64(kv, vandq_u64(bm, d_vec)); \
            uint64_t tmp[2];                                          \
            vst1q_u64(tmp, v);                                        \
            dst[w + (l)].lo = tmp[0];                                 \
            dst[w + (l)].hi = tmp[1];                                 \
        } while (0)
        LINK_VTAG_LANE(0);
        LINK_VTAG_LANE(1);
        LINK_VTAG_LANE(2);
        LINK_VTAG_LANE(3);
        LINK_VTAG_LANE(4);
        LINK_VTAG_LANE(5);
        LINK_VTAG_LANE(6);
        LINK_VTAG_LANE(7);
#    undef LINK_VTAG_LANE
    }
#endif
    for (; w < count; w++) {
        dst[w] = tpc_gf_xor(gf_load(&bits->key[w]),
                            tpc_gf_sel(bits->bit[w], delta));
    }
}

#ifndef TPC_GF_HAVE_PMULL
#    ifdef TPC_SIMD_TEST_HARNESS
/* Prover single-check ripple-carry addition starting at gate index *pos.
 */
static void zk_add_prover_1(const tpc_abits_t *cot, uint8_t *corr,
                            tpc_gf_t *a0, tpc_gf_t *a1, size_t *pos,
                            cw_t *acc, const tpc_gf128_t *xmac,
                            uint16_t xval, unsigned int n)
{
    cw_t c;
    unsigned int b;
    size_t k = *pos;
    for (b = 0U; b < n; b++) {
        cw_t xb;
        cw_t s;
        xb.v = (uint8_t)((xval >> b) & 1U);
        xb.t = gf_load(&xmac[b]);
        s = cw_xor(acc[b], xb);
        if (b > 0U) {
            s = cw_xor(s, c);
        }
        if (b + 1U < n) {
            cw_t px = (b > 0U) ? cw_xor(acc[b], c) : acc[b];
            cw_t py = (b > 0U) ? cw_xor(xb, c) : xb;
            uint8_t v = (uint8_t)(px.v & py.v);
            uint8_t rb = cot->bit[k];
            tpc_gf_t mr = gf_load(&cot->mac[k]);
            corr[k >> 3] =
                (uint8_t)(corr[k >> 3] | (uint8_t)((v ^ rb) << (k & 7U)));
            a0[k] = tpc_f128_mul(px.t, py.t);
            a1[k] = tpc_gf_xor(
                tpc_gf_xor(tpc_gf_sel(px.v, py.t), tpc_gf_sel(py.v, px.t)),
                mr);
            k++;
            if (b > 0U) {
                c.v = (uint8_t)(v ^ c.v);
                c.t = tpc_gf_xor(mr, c.t);
            } else {
                c.v = v;
                c.t = mr;
            }
        }
        acc[b] = s;
    }
    *pos = k;
}
#    endif /* TPC_SIMD_TEST_HARNESS */

/* Prover single-check ripple-carry addition writing A0, A1 into local
 * scratch buffers without modifying corr. */
static void zk_add_prover_1_stream(const tpc_abits_t *cot,
                                   tpc_gf_t *a0_out, tpc_gf_t *a1_out,
                                   size_t *gpos, size_t *opos, cw_t *acc,
                                   const tpc_gf128_t *xmac, uint16_t xval,
                                   unsigned int n)
{
    cw_t c;
    unsigned int b;
    size_t k = *gpos;
    size_t o = *opos;
    c.v = 0U;
    c.t.lo = c.t.hi = 0U;
    for (b = 0U; b < n; b++) {
        cw_t xb;
        cw_t s;
        xb.v = (uint8_t)((xval >> b) & 1U);
        xb.t = gf_load(&xmac[b]);
        s = cw_xor(acc[b], xb);
        if (b > 0U) {
            s = cw_xor(s, c);
        }
        if (b + 1U < n) {
            cw_t px = (b > 0U) ? cw_xor(acc[b], c) : acc[b];
            cw_t py = (b > 0U) ? cw_xor(xb, c) : xb;
            uint8_t v = (uint8_t)(px.v & py.v);
            tpc_gf_t mr = gf_load(&cot->mac[k]);
            a0_out[o] = tpc_f128_mul(px.t, py.t);
            a1_out[o] = tpc_gf_xor(
                tpc_gf_xor(tpc_gf_sel(px.v, py.t), tpc_gf_sel(py.v, px.t)),
                mr);
            k++;
            o++;
            if (b > 0U) {
                c.v = (uint8_t)(v ^ c.v);
                c.t = tpc_gf_xor(mr, c.t);
            } else {
                c.v = v;
                c.t = mr;
            }
        }
        acc[b] = s;
    }
    *gpos = k;
    *opos = o;
}

/* Verifier single-check ripple-carry addition writing B into b_out. */
static void zk_add_verifier_1(tpc_gf_t delta, const tpc_abits_t *cot,
                              const uint8_t *corr, tpc_gf_t *b_out,
                              size_t *gpos, size_t *opos, tpc_gf_t *acc,
                              const tpc_gf_t *xtag, unsigned int n)
{
    tpc_gf_t c;
    unsigned int b;
    size_t k = *gpos;
    size_t o = *opos;
    c.lo = c.hi = 0U;
    for (b = 0U; b < n; b++) {
        tpc_gf_t xt = xtag[b];
        tpc_gf_t s = tpc_gf_xor(acc[b], xt);
        if (b > 0U) {
            s = tpc_gf_xor(s, c);
        }
        if (b + 1U < n) {
            tpc_gf_t px = (b > 0U) ? tpc_gf_xor(acc[b], c) : acc[b];
            tpc_gf_t py = (b > 0U) ? tpc_gf_xor(xt, c) : xt;
            uint8_t d = off_getbit(corr, k);
            tpc_gf_t kz =
                tpc_gf_xor(gf_load(&cot->key[k]), tpc_gf_sel(d, delta));
            b_out[o++] = tpc_f128_mul_add(px, py, kz, delta);
            k++;
            c = (b > 0U) ? tpc_gf_xor(kz, c) : kz;
        }
        acc[b] = s;
    }
    *gpos = k;
    *opos = o;
}
#endif /* !TPC_GF_HAVE_PMULL */

#ifdef TPC_GF_HAVE_PMULL
static inline void link_store_gf_neon(tpc_gf_t *p, uint64x2_t v)
{
    uint64_t tmp[2];
    vst1q_u64(tmp, v);
    p->lo = tmp[0];
    p->hi = tmp[1];
}

static inline uint64x2_t f128_mul_add_delta_neon(uint64x2_t va,
                                                 uint64x2_t vb,
                                                 uint64x2_t vc,
                                                 poly64x2_t pd,
                                                 poly64x2_t dx)
{
    const uint64x2_t z = vdupq_n_u64(0ULL);
    const poly64x2_t pa = vreinterpretq_p64_u64(va);
    const poly64x2_t pb = vreinterpretq_p64_u64(vb);
    const poly64x2_t pc = vreinterpretq_p64_u64(vc);
    const uint64x2_t lo =
        veorq_u64(vreinterpretq_u64_p128(vmull_p64(vgetq_lane_p64(pa, 0),
                                                   vgetq_lane_p64(pb, 0))),
                  vreinterpretq_u64_p128(vmull_p64(
                      vgetq_lane_p64(pc, 0), vgetq_lane_p64(pd, 0))));
    const uint64x2_t hi =
        veorq_u64(vreinterpretq_u64_p128(vmull_high_p64(pa, pb)),
                  vreinterpretq_u64_p128(vmull_high_p64(pc, pd)));
    const poly64x2_t ax =
        vreinterpretq_p64_u64(veorq_u64(va, vextq_u64(va, va, 1)));
    const poly64x2_t bx =
        vreinterpretq_p64_u64(veorq_u64(vb, vextq_u64(vb, vb, 1)));
    const poly64x2_t cx =
        vreinterpretq_p64_u64(veorq_u64(vc, vextq_u64(vc, vc, 1)));
    const uint64x2_t mid = veorq_u64(
        veorq_u64(vreinterpretq_u64_p128(vmull_p64(vgetq_lane_p64(ax, 0),
                                                   vgetq_lane_p64(bx, 0))),
                  vreinterpretq_u64_p128(vmull_p64(
                      vgetq_lane_p64(cx, 0), vgetq_lane_p64(dx, 0)))),
        veorq_u64(lo, hi));
    return tpc_f128_reduce_neon(veorq_u64(lo, vextq_u64(z, mid, 1)),
                                veorq_u64(hi, vextq_u64(mid, z, 1)));
}
#endif /* TPC_GF_HAVE_PMULL */

#ifdef TPC_GF_HAVE_VPCLMUL

static const __mmask8 mask4to8[16] = {
    0x00U, 0x03U, 0x0CU, 0x0FU, 0x30U, 0x33U, 0x3CU, 0x3FU,
    0xC0U, 0xC3U, 0xCCU, 0xCFU, 0xF0U, 0xF3U, 0xFCU, 0xFFU};

static inline __m512i zmm_pack4(const void *p0, const void *p1,
                                const void *p2, const void *p3)
{
    __m128i a0 = _mm_loadu_si128((const __m128i *)p0);
    __m128i a1 = _mm_loadu_si128((const __m128i *)p1);
    __m128i a2 = _mm_loadu_si128((const __m128i *)p2);
    __m128i a3 = _mm_loadu_si128((const __m128i *)p3);
    __m256i lo =
        _mm256_inserti128_si256(_mm256_castsi128_si256(a0), a1, 1);
    __m256i hi =
        _mm256_inserti128_si256(_mm256_castsi128_si256(a2), a3, 1);
    return _mm512_inserti64x4(_mm512_castsi256_si512(lo), hi, 1);
}

static inline void zmm_scatter4(__m512i v, void *p0, void *p1, void *p2,
                                void *p3)
{
    __m256i lo = _mm512_castsi512_si256(v);
    __m256i hi = _mm512_extracti64x4_epi64(v, 1);
    _mm_storeu_si128((__m128i *)p0, _mm256_castsi256_si128(lo));
    _mm_storeu_si128((__m128i *)p1, _mm256_extracti128_si256(lo, 1));
    _mm_storeu_si128((__m128i *)p2, _mm256_castsi256_si128(hi));
    _mm_storeu_si128((__m128i *)p3, _mm256_extracti128_si256(hi, 1));
}

static inline __m512i f128_reduce_zmm(__m512i L, __m512i H)
{
    const __m512i poly =
        _mm512_set_epi64(0, 0x87, 0, 0x87, 0, 0x87, 0, 0x87);
    const __m512i t1 = _mm512_clmulepi64_epi128(H, poly, 0x01);
    const __m512i L1 = _mm512_xor_si512(L, _mm512_bslli_epi128(t1, 8));
    const __m512i H1 = _mm512_xor_si512(H, _mm512_bsrli_epi128(t1, 8));
    return _mm512_xor_si512(L1, _mm512_clmulepi64_epi128(H1, poly, 0x00));
}

static inline __m512i f128_mul_zmm(__m512i va, __m512i vb)
{
    const __m512i lo = _mm512_clmulepi64_epi128(va, vb, 0x00);
    const __m512i hi = _mm512_clmulepi64_epi128(va, vb, 0x11);
    const __m512i ax = _mm512_xor_si512(va, _mm512_bsrli_epi128(va, 8));
    const __m512i bx = _mm512_xor_si512(vb, _mm512_bsrli_epi128(vb, 8));
    const __m512i mid = _mm512_xor_si512(
        _mm512_clmulepi64_epi128(ax, bx, 0x00), _mm512_xor_si512(lo, hi));
    return f128_reduce_zmm(
        _mm512_xor_si512(lo, _mm512_bslli_epi128(mid, 8)),
        _mm512_xor_si512(hi, _mm512_bsrli_epi128(mid, 8)));
}

static inline __m512i f128_mul_add_delta_zmm(__m512i va, __m512i vb,
                                             __m512i vc, __m512i d4,
                                             __m512i dx4)
{
    const __m512i lo =
        _mm512_xor_si512(_mm512_clmulepi64_epi128(va, vb, 0x00),
                         _mm512_clmulepi64_epi128(vc, d4, 0x00));
    const __m512i hi =
        _mm512_xor_si512(_mm512_clmulepi64_epi128(va, vb, 0x11),
                         _mm512_clmulepi64_epi128(vc, d4, 0x11));
    const __m512i ax = _mm512_xor_si512(va, _mm512_bsrli_epi128(va, 8));
    const __m512i bx = _mm512_xor_si512(vb, _mm512_bsrli_epi128(vb, 8));
    const __m512i cx = _mm512_xor_si512(vc, _mm512_bsrli_epi128(vc, 8));
    const __m512i mid = _mm512_xor_si512(
        _mm512_xor_si512(_mm512_clmulepi64_epi128(ax, bx, 0x00),
                         _mm512_clmulepi64_epi128(cx, dx4, 0x00)),
        _mm512_xor_si512(lo, hi));
    return f128_reduce_zmm(
        _mm512_xor_si512(lo, _mm512_bslli_epi128(mid, 8)),
        _mm512_xor_si512(hi, _mm512_bsrli_epi128(mid, 8)));
}

#endif /* TPC_GF_HAVE_VPCLMUL */

#ifdef TPC_SIMD_TEST_HARNESS
/*
 * Fast prover evaluation using pre-extracted subset indices.
 * Uses 4-way AVX-512 VPCLMULQDQ when available, otherwise scalar/XMM.
 */
static void zk_eval_prover_fast(zk_t *z, const uint32_t *all_idx,
                                const size_t idx_off[T_LINK + 1U],
                                const tpc_abits_t *xb, const uint16_t *xv,
                                const tpc_abits_t *rb, const uint16_t *rv,
                                const uint16_t *X, tpc_gf_t *zero)
{
    const unsigned int n = z->o->p->n;
    const tpc_abits_t *cot = z->cot;
    uint8_t *corr = z->corr;
    tpc_gf_t *a0 = z->a0;
    tpc_gf_t *a1 = z->a1;
    size_t gate_base[T_LINK];
    size_t k;
    size_t gacc = 0U;

    for (k = 0U; k < T_LINK; k++) {
        gate_base[k] = gacc;
        gacc += (idx_off[k + 1U] - idx_off[k]) * (size_t)(n - 1U);
    }

#    ifdef TPC_GF_HAVE_VPCLMUL
    for (k = 0U; k < T_LINK; k += 4U) {
        size_t cnt[4];
        size_t pos[4];
        size_t cmin;
        size_t c;
        unsigned int b;
        unsigned int l;
        __m512i acc_t[16];
        uint8_t acc_v[16];
        const uint32_t *ix[4];

        for (l = 0U; l < 4U; l++) {
            ix[l] = all_idx + idx_off[k + l];
            cnt[l] = idx_off[k + l + 1U] - idx_off[k + l];
            pos[l] = gate_base[k + l];
        }
        cmin = cnt[0];
        for (l = 1U; l < 4U; l++) {
            if (cnt[l] < cmin) {
                cmin = cnt[l];
            }
        }
        for (b = 0U; b < n; b++) {
            acc_t[b] = zmm_pack4(
                &rb->mac[(k + 0U) * n + b], &rb->mac[(k + 1U) * n + b],
                &rb->mac[(k + 2U) * n + b], &rb->mac[(k + 3U) * n + b]);
            acc_v[b] = (uint8_t)((((rv[k + 0U] >> b) & 1U) << 0) |
                                 (((rv[k + 1U] >> b) & 1U) << 1) |
                                 (((rv[k + 2U] >> b) & 1U) << 2) |
                                 (((rv[k + 3U] >> b) & 1U) << 3));
        }
        for (c = 0U; c < cmin; c++) {
            const size_t j0 = (size_t)ix[0][c] * n;
            const size_t j1 = (size_t)ix[1][c] * n;
            const size_t j2 = (size_t)ix[2][c] * n;
            const size_t j3 = (size_t)ix[3][c] * n;
            const uint16_t v0 = xv[ix[0][c]];
            const uint16_t v1 = xv[ix[1][c]];
            const uint16_t v2 = xv[ix[2][c]];
            const uint16_t v3 = xv[ix[3][c]];
            __m512i ct = _mm512_setzero_si512();
            uint8_t cv = 0U;
            for (b = 0U; b < n; b++) {
                const __m512i xt =
                    zmm_pack4(&xb->mac[j0 + b], &xb->mac[j1 + b],
                              &xb->mac[j2 + b], &xb->mac[j3 + b]);
                const uint8_t xvb = (uint8_t)((((v0 >> b) & 1U) << 0) |
                                              (((v1 >> b) & 1U) << 1) |
                                              (((v2 >> b) & 1U) << 2) |
                                              (((v3 >> b) & 1U) << 3));
                __m512i st = _mm512_xor_si512(acc_t[b], xt);
                uint8_t sv = (uint8_t)(acc_v[b] ^ xvb);
                if (b > 0U) {
                    st = _mm512_xor_si512(st, ct);
                    sv = (uint8_t)(sv ^ cv);
                }
                if (b + 1U < n) {
                    const __m512i pxt =
                        (b > 0U) ? _mm512_xor_si512(acc_t[b], ct)
                                 : acc_t[b];
                    const __m512i pyt =
                        (b > 0U) ? _mm512_xor_si512(xt, ct) : xt;
                    const uint8_t pxv =
                        (b > 0U) ? (uint8_t)(acc_v[b] ^ cv) : acc_v[b];
                    const uint8_t pyv =
                        (b > 0U) ? (uint8_t)(xvb ^ cv) : xvb;
                    const uint8_t ov = (uint8_t)(pxv & pyv);
                    const uint8_t rb4 = (uint8_t)((cot->bit[pos[0]] << 0) |
                                                  (cot->bit[pos[1]] << 1) |
                                                  (cot->bit[pos[2]] << 2) |
                                                  (cot->bit[pos[3]] << 3));
                    const uint8_t d4 = (uint8_t)(ov ^ rb4);
                    const __m512i mr =
                        zmm_pack4(&cot->mac[pos[0]], &cot->mac[pos[1]],
                                  &cot->mac[pos[2]], &cot->mac[pos[3]]);
                    const __m512i pa0 = f128_mul_zmm(pxt, pyt);
                    const __m512i pa1 = _mm512_xor_si512(
                        _mm512_xor_si512(
                            _mm512_maskz_mov_epi64(mask4to8[pxv], pyt),
                            _mm512_maskz_mov_epi64(mask4to8[pyv], pxt)),
                        mr);
                    zmm_scatter4(pa0, &a0[pos[0]], &a0[pos[1]],
                                 &a0[pos[2]], &a0[pos[3]]);
                    zmm_scatter4(pa1, &a1[pos[0]], &a1[pos[1]],
                                 &a1[pos[2]], &a1[pos[3]]);
                    corr[pos[0] >> 3] =
                        (uint8_t)(corr[pos[0] >> 3] |
                                  (uint8_t)(((d4 >> 0) & 1U)
                                            << (pos[0] & 7U)));
                    corr[pos[1] >> 3] =
                        (uint8_t)(corr[pos[1] >> 3] |
                                  (uint8_t)(((d4 >> 1) & 1U)
                                            << (pos[1] & 7U)));
                    corr[pos[2] >> 3] =
                        (uint8_t)(corr[pos[2] >> 3] |
                                  (uint8_t)(((d4 >> 2) & 1U)
                                            << (pos[2] & 7U)));
                    corr[pos[3] >> 3] =
                        (uint8_t)(corr[pos[3] >> 3] |
                                  (uint8_t)(((d4 >> 3) & 1U)
                                            << (pos[3] & 7U)));
                    pos[0]++;
                    pos[1]++;
                    pos[2]++;
                    pos[3]++;
                    if (b > 0U) {
                        ct = _mm512_xor_si512(mr, ct);
                        cv = (uint8_t)(ov ^ cv);
                    } else {
                        ct = mr;
                        cv = ov;
                    }
                }
                acc_t[b] = st;
                acc_v[b] = sv;
            }
        }
        for (l = 0U; l < 4U; l++) {
            cw_t acc[16];
            for (b = 0U; b < n; b++) {
                tpc_gf_t lanes[4];
                _mm512_storeu_si512(lanes, acc_t[b]);
                acc[b].t = lanes[l];
                acc[b].v = (uint8_t)((acc_v[b] >> l) & 1U);
            }
            for (c = cmin; c < cnt[l]; c++) {
                size_t j = ix[l][c];
                zk_add_prover_1(cot, corr, a0, a1, &pos[l], acc,
                                xb->mac + j * n, xv[j], n);
            }
            for (b = 0U; b < n; b++) {
                zero[(k + l) * n + b] = acc[b].t;
            }
        }
    }
#    elif defined(TPC_GF_HAVE_PMULL)
    for (k = 0U; k < T_LINK; k++) {
        uint64x2_t acc_t[16];
        uint8_t acc_v[16];
        const uint32_t *ix = all_idx + idx_off[k];
        const size_t cnt = idx_off[k + 1U] - idx_off[k];
        size_t pos = gate_base[k];
        size_t c;
        unsigned int b;
        for (b = 0U; b < n; b++) {
            acc_v[b] = (uint8_t)((rv[k] >> b) & 1U);
            acc_t[b] = vld1q_u64(rb->mac[k * n + b].w);
        }
        for (c = 0U; c < cnt; c++) {
            const size_t j = (size_t)ix[c];
            const tpc_gf128_t *xmac = xb->mac + j * n;
            const uint16_t xval = xv[j];
            uint64x2_t ct = vdupq_n_u64(0ULL);
            uint8_t cv = 0U;
            for (b = 0U; b < n; b++) {
                const uint64x2_t xt = vld1q_u64(xmac[b].w);
                const uint8_t xvb = (uint8_t)((xval >> b) & 1U);
                uint64x2_t st = veorq_u64(acc_t[b], xt);
                uint8_t sv = (uint8_t)(acc_v[b] ^ xvb);
                if (b > 0U) {
                    st = veorq_u64(st, ct);
                    sv = (uint8_t)(sv ^ cv);
                }
                if (b + 1U < n) {
                    const uint64x2_t pxt =
                        (b > 0U) ? veorq_u64(acc_t[b], ct) : acc_t[b];
                    const uint64x2_t pyt =
                        (b > 0U) ? veorq_u64(xt, ct) : xt;
                    const uint8_t pxv =
                        (b > 0U) ? (uint8_t)(acc_v[b] ^ cv) : acc_v[b];
                    const uint8_t pyv =
                        (b > 0U) ? (uint8_t)(xvb ^ cv) : xvb;
                    const uint8_t ov = (uint8_t)(pxv & pyv);
                    const uint8_t rb0 = cot->bit[pos];
                    const uint64x2_t mr = vld1q_u64(cot->mac[pos].w);
                    const uint64x2_t mpx =
                        vdupq_n_u64(0ULL - (uint64_t)pxv);
                    const uint64x2_t mpy =
                        vdupq_n_u64(0ULL - (uint64_t)pyv);
                    const uint64x2_t pa0 = tpc_f128_mul_neon(pxt, pyt);
                    const uint64x2_t pa1 =
                        veorq_u64(veorq_u64(vandq_u64(mpx, pyt),
                                            vandq_u64(mpy, pxt)),
                                  mr);
                    corr[pos >> 3] =
                        (uint8_t)(corr[pos >> 3] |
                                  (uint8_t)((ov ^ rb0) << (pos & 7U)));
                    link_store_gf_neon(&a0[pos], pa0);
                    link_store_gf_neon(&a1[pos], pa1);
                    pos++;
                    if (b > 0U) {
                        ct = veorq_u64(mr, ct);
                        cv = (uint8_t)(ov ^ cv);
                    } else {
                        ct = mr;
                        cv = ov;
                    }
                }
                acc_t[b] = st;
                acc_v[b] = sv;
            }
        }
        for (b = 0U; b < n; b++) {
            link_store_gf_neon(&zero[k * n + b], acc_t[b]);
        }
    }
#    else
    for (k = 0U; k < T_LINK; k++) {
        cw_t acc[16];
        const uint32_t *ix = all_idx + idx_off[k];
        const size_t cnt = idx_off[k + 1U] - idx_off[k];
        size_t pos = gate_base[k];
        size_t c;
        unsigned int b;
        for (b = 0U; b < n; b++) {
            acc[b].v = (uint8_t)((rv[k] >> b) & 1U);
            acc[b].t = gf_load(&rb->mac[k * n + b]);
        }
        for (c = 0U; c < cnt; c++) {
            size_t j = ix[c];
            zk_add_prover_1(cot, corr, a0, a1, &pos, acc, xb->mac + j * n,
                            xv[j], n);
        }
        for (b = 0U; b < n; b++) {
            zero[k * n + b] = acc[b].t;
        }
    }
#    endif
    z->next = gacc;
    (void)X;
}
#endif /* TPC_SIMD_TEST_HARNESS */

/*
 * Prover pass 1: compute packed AND correction bits using cleartext bits
 * only, without materialising A0/A1 arrays.
 */
static void zk_prover_corr_only(const tpc_off_t *o, const tpc_abits_t *cot,
                                uint8_t *corr, const uint32_t *all_idx,
                                const size_t idx_off[T_LINK + 1U],
                                const uint16_t *xv, const uint16_t *rv)
{
    const unsigned int n = o->p->n;
    const uint32_t nm = (1U << n) - 1U;
    size_t pos = 0U;
    size_t k;

    for (k = 0U; k < T_LINK; k++) {
        const uint32_t *ix = all_idx + idx_off[k];
        const size_t cnt = idx_off[k + 1U] - idx_off[k];
        uint32_t acc = rv[k];
        size_t c;
        for (c = 0U; c < cnt; c++) {
            const uint32_t xval = xv[ix[c]];
            uint32_t carry = 0U;
            unsigned int b;
            for (b = 0U; b + 1U < n; b++) {
                const uint32_t ab = (acc >> b) & 1U;
                const uint32_t xb = (xval >> b) & 1U;
                const uint32_t ov = (ab ^ carry) & (xb ^ carry);
                const uint8_t d = (uint8_t)(ov ^ cot->bit[pos]);
                corr[pos >> 3] =
                    (uint8_t)(corr[pos >> 3] | (uint8_t)(d << (pos & 7U)));
                pos++;
                carry = ov ^ carry;
            }
            acc = (acc + xval) & nm;
        }
    }
}

/*
 * Prover pass 2: evaluate A0, A1 and fold Horner sums check-by-check in
 * L2-sized scratch buffers, eliminating full-batch a0/a1 allocations.
 */
static int zk_eval_prover_stream(const tpc_off_t *o,
                                 const uint32_t *all_idx,
                                 const size_t idx_off[T_LINK + 1U],
                                 const tpc_abits_t *xb, const uint16_t *xv,
                                 const tpc_abits_t *rb, const uint16_t *rv,
                                 const tpc_abits_t *cot, tpc_gf_t r,
                                 tpc_gf_t *zero, tpc_gf_t *u_sum_out,
                                 tpc_gf_t *v_sum_out)
{
    const unsigned int n = o->p->n;
    size_t gate_base[T_LINK];
    size_t max_gates = 1U;
    size_t gacc = 0U;
    size_t k;
    tpc_gf_t *a0_buf = NULL;
    tpc_gf_t *a1_buf = NULL;
    tpc_gf_t u_sum;
    tpc_gf_t v_sum;

    u_sum.lo = u_sum.hi = v_sum.lo = v_sum.hi = 0U;
    for (k = 0U; k < T_LINK; k++) {
        size_t gl = (idx_off[k + 1U] - idx_off[k]) * (size_t)(n - 1U);
        gate_base[k] = gacc;
        gacc += gl;
        if (gl > max_gates) {
            max_gates = gl;
        }
    }
#ifdef TPC_GF_HAVE_VPCLMUL
    a0_buf = (tpc_gf_t *)malloc(4U * max_gates * sizeof(tpc_gf_t));
    a1_buf = (tpc_gf_t *)malloc(4U * max_gates * sizeof(tpc_gf_t));
#else
    a0_buf = (tpc_gf_t *)malloc(max_gates * sizeof(tpc_gf_t));
    a1_buf = (tpc_gf_t *)malloc(max_gates * sizeof(tpc_gf_t));
#endif
    if (a0_buf == NULL || a1_buf == NULL) {
        free(a0_buf);
        free(a1_buf);
        return -1;
    }

#ifdef TPC_GF_HAVE_VPCLMUL
    for (k = 0U; k < T_LINK; k += 4U) {
        size_t cnt[4];
        size_t gpos[4];
        size_t opos[4];
        size_t cmin;
        size_t c;
        unsigned int b;
        unsigned int l;
        __m512i acc_t[16];
        uint8_t acc_v[16];
        const uint32_t *ix[4];

        for (l = 0U; l < 4U; l++) {
            ix[l] = all_idx + idx_off[k + l];
            cnt[l] = idx_off[k + l + 1U] - idx_off[k + l];
            gpos[l] = gate_base[k + l];
            opos[l] = 0U;
        }
        cmin = cnt[0];
        for (l = 1U; l < 4U; l++) {
            if (cnt[l] < cmin) {
                cmin = cnt[l];
            }
        }
        for (b = 0U; b < n; b++) {
            acc_t[b] = zmm_pack4(
                &rb->mac[(k + 0U) * n + b], &rb->mac[(k + 1U) * n + b],
                &rb->mac[(k + 2U) * n + b], &rb->mac[(k + 3U) * n + b]);
            acc_v[b] = (uint8_t)((((rv[k + 0U] >> b) & 1U) << 0) |
                                 (((rv[k + 1U] >> b) & 1U) << 1) |
                                 (((rv[k + 2U] >> b) & 1U) << 2) |
                                 (((rv[k + 3U] >> b) & 1U) << 3));
        }
        for (c = 0U; c < cmin; c++) {
            const size_t j0 = (size_t)ix[0][c] * n;
            const size_t j1 = (size_t)ix[1][c] * n;
            const size_t j2 = (size_t)ix[2][c] * n;
            const size_t j3 = (size_t)ix[3][c] * n;
            const uint16_t v0 = xv[ix[0][c]];
            const uint16_t v1 = xv[ix[1][c]];
            const uint16_t v2 = xv[ix[2][c]];
            const uint16_t v3 = xv[ix[3][c]];
            __m512i ct = _mm512_setzero_si512();
            uint8_t cv = 0U;
            for (b = 0U; b < n; b++) {
                const __m512i xt =
                    zmm_pack4(&xb->mac[j0 + b], &xb->mac[j1 + b],
                              &xb->mac[j2 + b], &xb->mac[j3 + b]);
                const uint8_t xvb = (uint8_t)((((v0 >> b) & 1U) << 0) |
                                              (((v1 >> b) & 1U) << 1) |
                                              (((v2 >> b) & 1U) << 2) |
                                              (((v3 >> b) & 1U) << 3));
                __m512i st = _mm512_xor_si512(acc_t[b], xt);
                uint8_t sv = (uint8_t)(acc_v[b] ^ xvb);
                if (b > 0U) {
                    st = _mm512_xor_si512(st, ct);
                    sv = (uint8_t)(sv ^ cv);
                }
                if (b + 1U < n) {
                    const __m512i pxt =
                        (b > 0U) ? _mm512_xor_si512(acc_t[b], ct)
                                 : acc_t[b];
                    const __m512i pyt =
                        (b > 0U) ? _mm512_xor_si512(xt, ct) : xt;
                    const uint8_t pxv =
                        (b > 0U) ? (uint8_t)(acc_v[b] ^ cv) : acc_v[b];
                    const uint8_t pyv =
                        (b > 0U) ? (uint8_t)(xvb ^ cv) : xvb;
                    const uint8_t ov = (uint8_t)(pxv & pyv);
                    const __m512i mr =
                        zmm_pack4(&cot->mac[gpos[0]], &cot->mac[gpos[1]],
                                  &cot->mac[gpos[2]], &cot->mac[gpos[3]]);
                    const __m512i pa0 = f128_mul_zmm(pxt, pyt);
                    const __m512i pa1 = _mm512_xor_si512(
                        _mm512_xor_si512(
                            _mm512_maskz_mov_epi64(mask4to8[pxv], pyt),
                            _mm512_maskz_mov_epi64(mask4to8[pyv], pxt)),
                        mr);
                    zmm_scatter4(pa0, &a0_buf[0U * max_gates + opos[0]],
                                 &a0_buf[1U * max_gates + opos[1]],
                                 &a0_buf[2U * max_gates + opos[2]],
                                 &a0_buf[3U * max_gates + opos[3]]);
                    zmm_scatter4(pa1, &a1_buf[0U * max_gates + opos[0]],
                                 &a1_buf[1U * max_gates + opos[1]],
                                 &a1_buf[2U * max_gates + opos[2]],
                                 &a1_buf[3U * max_gates + opos[3]]);
                    gpos[0]++;
                    gpos[1]++;
                    gpos[2]++;
                    gpos[3]++;
                    opos[0]++;
                    opos[1]++;
                    opos[2]++;
                    opos[3]++;
                    if (b > 0U) {
                        ct = _mm512_xor_si512(mr, ct);
                        cv = (uint8_t)(ov ^ cv);
                    } else {
                        ct = mr;
                        cv = ov;
                    }
                }
                acc_t[b] = st;
                acc_v[b] = sv;
            }
        }
        for (l = 0U; l < 4U; l++) {
            cw_t acc[16];
            tpc_gf_t *la0 = a0_buf + (size_t)l * max_gates;
            tpc_gf_t *la1 = a1_buf + (size_t)l * max_gates;
            for (b = 0U; b < n; b++) {
                tpc_gf_t lanes[4];
                _mm512_storeu_si512(lanes, acc_t[b]);
                acc[b].t = lanes[l];
                acc[b].v = (uint8_t)((acc_v[b] >> l) & 1U);
            }
            for (c = cmin; c < cnt[l]; c++) {
                size_t j = ix[l][c];
                zk_add_prover_1_stream(cot, la0, la1, &gpos[l], &opos[l],
                                       acc, xb->mac + j * n, xv[j], n);
            }
            for (b = 0U; b < n; b++) {
                zero[(k + l) * n + b] = acc[b].t;
            }
            if (opos[l] > 0U) {
                tpc_gf_t sc = tpc_f128_pow(r, gate_base[k + l]);
                u_sum = tpc_gf_xor(
                    u_sum,
                    tpc_f128_mul(tpc_f128_horner(la0, opos[l], r), sc));
                v_sum = tpc_gf_xor(
                    v_sum,
                    tpc_f128_mul(tpc_f128_horner(la1, opos[l], r), sc));
            }
        }
    }
#elif defined(TPC_GF_HAVE_PMULL)
    for (k = 0U; k < T_LINK; k++) {
        uint64x2_t acc_t[16];
        uint8_t acc_v[16];
        const uint32_t *ix = all_idx + idx_off[k];
        const size_t cnt = idx_off[k + 1U] - idx_off[k];
        size_t gpos = gate_base[k];
        size_t opos = 0U;
        size_t c;
        unsigned int b;
        for (b = 0U; b < n; b++) {
            acc_v[b] = (uint8_t)((rv[k] >> b) & 1U);
            acc_t[b] = vld1q_u64(rb->mac[k * n + b].w);
        }
        for (c = 0U; c < cnt; c++) {
            const size_t j = (size_t)ix[c];
            const tpc_gf128_t *xmac = xb->mac + j * n;
            const uint16_t xval = xv[j];
            uint64x2_t ct = vdupq_n_u64(0ULL);
            uint8_t cv = 0U;
            for (b = 0U; b < n; b++) {
                const uint64x2_t xt = vld1q_u64(xmac[b].w);
                const uint8_t xvb = (uint8_t)((xval >> b) & 1U);
                uint64x2_t st = veorq_u64(acc_t[b], xt);
                uint8_t sv = (uint8_t)(acc_v[b] ^ xvb);
                if (b > 0U) {
                    st = veorq_u64(st, ct);
                    sv = (uint8_t)(sv ^ cv);
                }
                if (b + 1U < n) {
                    const uint64x2_t pxt =
                        (b > 0U) ? veorq_u64(acc_t[b], ct) : acc_t[b];
                    const uint64x2_t pyt =
                        (b > 0U) ? veorq_u64(xt, ct) : xt;
                    const uint8_t pxv =
                        (b > 0U) ? (uint8_t)(acc_v[b] ^ cv) : acc_v[b];
                    const uint8_t pyv =
                        (b > 0U) ? (uint8_t)(xvb ^ cv) : xvb;
                    const uint8_t ov = (uint8_t)(pxv & pyv);
                    const uint64x2_t mr = vld1q_u64(cot->mac[gpos].w);
                    const uint64x2_t mpx =
                        vdupq_n_u64(0ULL - (uint64_t)pxv);
                    const uint64x2_t mpy =
                        vdupq_n_u64(0ULL - (uint64_t)pyv);
                    const uint64x2_t pa0 = tpc_f128_mul_neon(pxt, pyt);
                    const uint64x2_t pa1 =
                        veorq_u64(veorq_u64(vandq_u64(mpx, pyt),
                                            vandq_u64(mpy, pxt)),
                                  mr);
                    link_store_gf_neon(&a0_buf[opos], pa0);
                    link_store_gf_neon(&a1_buf[opos], pa1);
                    gpos++;
                    opos++;
                    if (b > 0U) {
                        ct = veorq_u64(mr, ct);
                        cv = (uint8_t)(ov ^ cv);
                    } else {
                        ct = mr;
                        cv = ov;
                    }
                }
                acc_t[b] = st;
                acc_v[b] = sv;
            }
        }
        for (b = 0U; b < n; b++) {
            link_store_gf_neon(&zero[k * n + b], acc_t[b]);
        }
        if (opos > 0U) {
            tpc_gf_t sc = tpc_f128_pow(r, gate_base[k]);
            u_sum = tpc_gf_xor(
                u_sum, tpc_f128_mul(tpc_f128_horner(a0_buf, opos, r), sc));
            v_sum = tpc_gf_xor(
                v_sum, tpc_f128_mul(tpc_f128_horner(a1_buf, opos, r), sc));
        }
    }
#else
    for (k = 0U; k < T_LINK; k++) {
        cw_t acc[16];
        const uint32_t *ix = all_idx + idx_off[k];
        const size_t cnt = idx_off[k + 1U] - idx_off[k];
        size_t gpos = gate_base[k];
        size_t opos = 0U;
        size_t c;
        unsigned int b;
        for (b = 0U; b < n; b++) {
            acc[b].v = (uint8_t)((rv[k] >> b) & 1U);
            acc[b].t = gf_load(&rb->mac[k * n + b]);
        }
        for (c = 0U; c < cnt; c++) {
            size_t j = ix[c];
            zk_add_prover_1_stream(cot, a0_buf, a1_buf, &gpos, &opos, acc,
                                   xb->mac + j * n, xv[j], n);
        }
        for (b = 0U; b < n; b++) {
            zero[k * n + b] = acc[b].t;
        }
        if (opos > 0U) {
            tpc_gf_t sc = tpc_f128_pow(r, gate_base[k]);
            u_sum = tpc_gf_xor(
                u_sum, tpc_f128_mul(tpc_f128_horner(a0_buf, opos, r), sc));
            v_sum = tpc_gf_xor(
                v_sum, tpc_f128_mul(tpc_f128_horner(a1_buf, opos, r), sc));
        }
    }
#endif

    {
#ifdef TPC_GF_HAVE_VPCLMUL
        size_t abytes = 4U * max_gates * sizeof(tpc_gf_t);
#else
        size_t abytes = max_gates * sizeof(tpc_gf_t);
#endif
        off_zeroize(a0_buf, abytes);
        off_zeroize(a1_buf, abytes);
    }
    free(a0_buf);
    free(a1_buf);
    *u_sum_out = u_sum;
    *v_sum_out = v_sum;
    return 0;
}

/*
 * Fast verifier evaluation fused with Horner evaluation in an L2-sized
 * scratch buffer, avoiding a full-size nand-element heap array.
 */
static int zk_eval_verifier_fast(
    const tpc_off_t *o, size_t m, const uint32_t *all_idx,
    const size_t idx_off[T_LINK + 1U], const tpc_abits_t *xb,
    const tpc_abits_t *rb, const tpc_abits_t *cot, const uint8_t *corr,
    const uint16_t *X, tpc_gf_t r, tpc_gf_t *zero, tpc_gf_t *w_sum_out)
{
    const unsigned int n = o->p->n;
    const tpc_gf_t delta = o->delta;
    size_t gate_base[T_LINK];
    size_t max_gates = 1U;
    size_t gacc = 0U;
    size_t k;
    tpc_gf_t *xtags = NULL;
    tpc_gf_t *rtags = NULL;
    tpc_gf_t *vbuf = NULL;
    tpc_gf_t w_sum;

    w_sum.lo = w_sum.hi = 0U;
    for (k = 0U; k < T_LINK; k++) {
        size_t gl = (idx_off[k + 1U] - idx_off[k]) * (size_t)(n - 1U);
        gate_base[k] = gacc;
        gacc += gl;
        if (gl > max_gates) {
            max_gates = gl;
        }
    }
    xtags = (tpc_gf_t *)malloc((m * n + 1U) * sizeof(tpc_gf_t));
    rtags = (tpc_gf_t *)malloc(T_LINK * n * sizeof(tpc_gf_t));
#ifdef TPC_GF_HAVE_VPCLMUL
    vbuf = (tpc_gf_t *)malloc(4U * max_gates * sizeof(tpc_gf_t));
#else
    vbuf = (tpc_gf_t *)malloc(max_gates * sizeof(tpc_gf_t));
#endif
    if (xtags == NULL || rtags == NULL || vbuf == NULL) {
        free(xtags);
        free(rtags);
        free(vbuf);
        return -1;
    }
    precompute_vtags(xtags, o, xb, m * n);
    precompute_vtags(rtags, o, rb, T_LINK * n);

#ifdef TPC_GF_HAVE_VPCLMUL
    {
        const __m128i d128 =
            _mm_set_epi64x((long long)delta.hi, (long long)delta.lo);
        const __m512i d4 = _mm512_broadcast_i32x4(d128);
        const __m512i dx4 =
            _mm512_xor_si512(d4, _mm512_bsrli_epi128(d4, 8));
        for (k = 0U; k < T_LINK; k += 4U) {
            const uint32_t *ix[4];
            size_t cnt[4];
            size_t gpos[4];
            size_t opos[4];
            size_t cmin;
            size_t c;
            unsigned int b;
            unsigned int l;
            __m512i acc_t[16];
            for (l = 0U; l < 4U; l++) {
                ix[l] = all_idx + idx_off[k + l];
                cnt[l] = idx_off[k + l + 1U] - idx_off[k + l];
                gpos[l] = gate_base[k + l];
                opos[l] = 0U;
            }
            cmin = cnt[0];
            for (l = 1U; l < 4U; l++) {
                if (cnt[l] < cmin) {
                    cmin = cnt[l];
                }
            }
            for (b = 0U; b < n; b++) {
                acc_t[b] = zmm_pack4(
                    &rtags[(k + 0U) * n + b], &rtags[(k + 1U) * n + b],
                    &rtags[(k + 2U) * n + b], &rtags[(k + 3U) * n + b]);
            }
            for (c = 0U; c < cmin; c++) {
                const size_t j0 = (size_t)ix[0][c] * n;
                const size_t j1 = (size_t)ix[1][c] * n;
                const size_t j2 = (size_t)ix[2][c] * n;
                const size_t j3 = (size_t)ix[3][c] * n;
                __m512i ct = _mm512_setzero_si512();
                for (b = 0U; b < n; b++) {
                    const __m512i xt =
                        zmm_pack4(&xtags[j0 + b], &xtags[j1 + b],
                                  &xtags[j2 + b], &xtags[j3 + b]);
                    __m512i st = _mm512_xor_si512(acc_t[b], xt);
                    if (b > 0U) {
                        st = _mm512_xor_si512(st, ct);
                    }
                    if (b + 1U < n) {
                        const __m512i pxt =
                            (b > 0U) ? _mm512_xor_si512(acc_t[b], ct)
                                     : acc_t[b];
                        const __m512i pyt =
                            (b > 0U) ? _mm512_xor_si512(xt, ct) : xt;
                        const uint8_t dmask =
                            (uint8_t)((off_getbit(corr, gpos[0]) << 0) |
                                      (off_getbit(corr, gpos[1]) << 1) |
                                      (off_getbit(corr, gpos[2]) << 2) |
                                      (off_getbit(corr, gpos[3]) << 3));
                        const __m512i kc = zmm_pack4(
                            &cot->key[gpos[0]], &cot->key[gpos[1]],
                            &cot->key[gpos[2]], &cot->key[gpos[3]]);
                        const __m512i kz = _mm512_mask_xor_epi64(
                            kc, mask4to8[dmask], kc, d4);
                        const __m512i pb =
                            f128_mul_add_delta_zmm(pxt, pyt, kz, d4, dx4);
                        zmm_scatter4(pb, &vbuf[0U * max_gates + opos[0]],
                                     &vbuf[1U * max_gates + opos[1]],
                                     &vbuf[2U * max_gates + opos[2]],
                                     &vbuf[3U * max_gates + opos[3]]);
                        gpos[0]++;
                        gpos[1]++;
                        gpos[2]++;
                        gpos[3]++;
                        opos[0]++;
                        opos[1]++;
                        opos[2]++;
                        opos[3]++;
                        ct = (b > 0U) ? _mm512_xor_si512(kz, ct) : kz;
                    }
                    acc_t[b] = st;
                }
            }
            for (l = 0U; l < 4U; l++) {
                tpc_gf_t acc[16];
                tpc_gf_t *lb = vbuf + (size_t)l * max_gates;
                for (b = 0U; b < n; b++) {
                    tpc_gf_t lanes[4];
                    _mm512_storeu_si512(lanes, acc_t[b]);
                    acc[b] = lanes[l];
                }
                for (c = cmin; c < cnt[l]; c++) {
                    size_t j = ix[l][c];
                    zk_add_verifier_1(delta, cot, corr, lb, &gpos[l],
                                      &opos[l], acc, xtags + j * n, n);
                }
                for (b = 0U; b < n; b++) {
                    zero[(k + l) * n + b] = tpc_gf_xor(
                        acc[b], tpc_gf_sel((X[k + l] >> b) & 1U, delta));
                }
                if (opos[l] > 0U) {
                    tpc_gf_t part = tpc_f128_horner(lb, opos[l], r);
                    tpc_gf_t sc = tpc_f128_pow(r, gate_base[k + l]);
                    w_sum = tpc_gf_xor(w_sum, tpc_f128_mul(part, sc));
                }
            }
        }
    }
#elif defined(TPC_GF_HAVE_PMULL)
    {
        const uint64x2_t d_vec = tpc_gf_to_neon(delta);
        const poly64x2_t pd = vreinterpretq_p64_u64(d_vec);
        const poly64x2_t dx = vreinterpretq_p64_u64(
            veorq_u64(d_vec, vextq_u64(d_vec, d_vec, 1)));
        for (k = 0U; k < T_LINK; k++) {
            uint64x2_t acc_t[16];
            const uint32_t *ix = all_idx + idx_off[k];
            const size_t cnt = idx_off[k + 1U] - idx_off[k];
            size_t gpos = gate_base[k];
            size_t opos = 0U;
            size_t c;
            unsigned int b;
            for (b = 0U; b < n; b++) {
                acc_t[b] = tpc_gf_load_neon(&rtags[k * n + b]);
            }
            for (c = 0U; c < cnt; c++) {
                const tpc_gf_t *xtag = xtags + (size_t)ix[c] * n;
                uint64x2_t ct = vdupq_n_u64(0ULL);
                for (b = 0U; b < n; b++) {
                    const uint64x2_t xt = tpc_gf_load_neon(&xtag[b]);
                    uint64x2_t st = veorq_u64(acc_t[b], xt);
                    if (b > 0U) {
                        st = veorq_u64(st, ct);
                    }
                    if (b + 1U < n) {
                        const uint64x2_t pxt =
                            (b > 0U) ? veorq_u64(acc_t[b], ct) : acc_t[b];
                        const uint64x2_t pyt =
                            (b > 0U) ? veorq_u64(xt, ct) : xt;
                        const uint8_t d = off_getbit(corr, gpos);
                        const uint64x2_t dm =
                            vdupq_n_u64(0ULL - (uint64_t)d);
                        const uint64x2_t kz =
                            veorq_u64(vld1q_u64(cot->key[gpos].w),
                                      vandq_u64(dm, d_vec));
                        const uint64x2_t pb =
                            f128_mul_add_delta_neon(pxt, pyt, kz, pd, dx);
                        link_store_gf_neon(&vbuf[opos++], pb);
                        gpos++;
                        ct = (b > 0U) ? veorq_u64(kz, ct) : kz;
                    }
                    acc_t[b] = st;
                }
            }
            for (b = 0U; b < n; b++) {
                const uint64x2_t xm =
                    vdupq_n_u64(0ULL - (uint64_t)((X[k] >> b) & 1U));
                link_store_gf_neon(
                    &zero[k * n + b],
                    veorq_u64(acc_t[b], vandq_u64(xm, d_vec)));
            }
            if (opos > 0U) {
                tpc_gf_t part = tpc_f128_horner(vbuf, opos, r);
                tpc_gf_t sc = tpc_f128_pow(r, gate_base[k]);
                w_sum = tpc_gf_xor(w_sum, tpc_f128_mul(part, sc));
            }
        }
    }
#else
    for (k = 0U; k < T_LINK; k++) {
        tpc_gf_t acc[16];
        const uint32_t *ix = all_idx + idx_off[k];
        const size_t cnt = idx_off[k + 1U] - idx_off[k];
        size_t gpos = gate_base[k];
        size_t opos = 0U;
        size_t c;
        unsigned int b;
        for (b = 0U; b < n; b++) {
            acc[b] = rtags[k * n + b];
        }
        for (c = 0U; c < cnt; c++) {
            size_t j = ix[c];
            zk_add_verifier_1(delta, cot, corr, vbuf, &gpos, &opos, acc,
                              xtags + j * n, n);
        }
        for (b = 0U; b < n; b++) {
            zero[k * n + b] =
                tpc_gf_xor(acc[b], tpc_gf_sel((X[k] >> b) & 1U, delta));
        }
        if (opos > 0U) {
            tpc_gf_t part = tpc_f128_horner(vbuf, opos, r);
            tpc_gf_t sc = tpc_f128_pow(r, gate_base[k]);
            w_sum = tpc_gf_xor(w_sum, tpc_f128_mul(part, sc));
        }
    }
#endif

    free(xtags);
    free(rtags);
    free(vbuf);
    *w_sum_out = w_sum;
    return 0;
}

static void zero_hash(uint8_t out[32], const tpc_off_t *o,
                      const uint8_t ctx[OFF_CTX_LEN], uint8_t prover,
                      const tpc_gf_t *t, size_t cnt)
{
    tpc_shake256_t st;
    uint8_t hdr[1 + 32 + OFF_CTX_LEN + 1];
    uint8_t buf[256 * 16];
    size_t i;
    hdr[0] = OFF_TAG_ZK;
    memcpy(hdr + 1, o->pid, 32U);
    memcpy(hdr + 33, ctx, OFF_CTX_LEN);
    hdr[33 + OFF_CTX_LEN] = prover;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, hdr, sizeof(hdr));
    while (cnt > 0U) {
        size_t c = cnt < 256U ? cnt : 256U;
        for (i = 0U; i < c; i++) {
            tpc_block128_store_le(buf + 16U * i,
                                  tpc_block128_from_u64(t[i].lo, t[i].hi));
        }
        tpc_shake256_absorb(&st, buf, 16U * c);
        t += c;
        cnt -= c;
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, 32U);
    tpc_shake256_release(&st);
}

static void store_gf(uint8_t *o, tpc_gf_t v)
{
    tpc_block128_store_le(o, tpc_block128_from_u64(v.lo, v.hi));
}

static tpc_gf_t load_gf(const uint8_t *in)
{
    tpc_block128_t b = tpc_block128_load_le(in);
    tpc_gf_t r;
    r.lo = b.lo;
    r.hi = b.hi;
    return r;
}

/* Combination sum_{j in idx[0..cnt)} vals[j] + msk of GR elements (8 u16).
 */
static void combine_idx(uint16_t *out, const uint16_t *vals,
                        const uint16_t *msk, const uint32_t *idx,
                        size_t cnt, uint16_t nm)
{
    size_t c = 0U;
#if defined(__SSE2__) && defined(__x86_64__)
    __m128i a0 = _mm_loadu_si128((const __m128i *)(const void *)msk);
    __m128i a1 = _mm_setzero_si128();
    __m128i a2 = _mm_setzero_si128();
    __m128i a3 = _mm_setzero_si128();
    for (; c + 4U <= cnt; c += 4U) {
        a0 = _mm_add_epi16(
            a0,
            _mm_loadu_si128((
                const __m128i *)(const void *)(vals + (size_t)idx[c + 0U] *
                                                          TPC_GR_DEG)));
        a1 = _mm_add_epi16(
            a1,
            _mm_loadu_si128((
                const __m128i *)(const void *)(vals + (size_t)idx[c + 1U] *
                                                          TPC_GR_DEG)));
        a2 = _mm_add_epi16(
            a2,
            _mm_loadu_si128((
                const __m128i *)(const void *)(vals + (size_t)idx[c + 2U] *
                                                          TPC_GR_DEG)));
        a3 = _mm_add_epi16(
            a3,
            _mm_loadu_si128((
                const __m128i *)(const void *)(vals + (size_t)idx[c + 3U] *
                                                          TPC_GR_DEG)));
    }
    a0 = _mm_add_epi16(_mm_add_epi16(a0, a1), _mm_add_epi16(a2, a3));
    for (; c < cnt; c++) {
        a0 = _mm_add_epi16(
            a0,
            _mm_loadu_si128(
                (const __m128i *)(const void *)(vals + (size_t)idx[c] *
                                                           TPC_GR_DEG)));
    }
    a0 = _mm_and_si128(a0, _mm_set1_epi16((short)nm));
    _mm_storeu_si128((__m128i *)(void *)out, a0);
#elif defined(TPC_LINK_HAVE_NEON)
    uint16x8_t a0 = vld1q_u16(msk);
    uint16x8_t a1 = vdupq_n_u16(0U);
    uint16x8_t a2 = vdupq_n_u16(0U);
    uint16x8_t a3 = vdupq_n_u16(0U);
    for (; c + 4U <= cnt; c += 4U) {
        a0 = vaddq_u16(a0,
                       vld1q_u16(vals + (size_t)idx[c + 0U] * TPC_GR_DEG));
        a1 = vaddq_u16(a1,
                       vld1q_u16(vals + (size_t)idx[c + 1U] * TPC_GR_DEG));
        a2 = vaddq_u16(a2,
                       vld1q_u16(vals + (size_t)idx[c + 2U] * TPC_GR_DEG));
        a3 = vaddq_u16(a3,
                       vld1q_u16(vals + (size_t)idx[c + 3U] * TPC_GR_DEG));
    }
    a0 = vaddq_u16(vaddq_u16(a0, a1), vaddq_u16(a2, a3));
    for (; c < cnt; c++) {
        a0 = vaddq_u16(a0, vld1q_u16(vals + (size_t)idx[c] * TPC_GR_DEG));
    }
    vst1q_u16(out, vandq_u16(a0, vdupq_n_u16(nm)));
#else
    unsigned int i;
    for (i = 0U; i < TPC_GR_DEG; i++) {
        out[i] = msk[i];
    }
    for (; c < cnt; c++) {
        const uint16_t *v = vals + (size_t)idx[c] * TPC_GR_DEG;
        for (i = 0U; i < TPC_GR_DEG; i++) {
            out[i] = (uint16_t)(out[i] + v[i]);
        }
    }
    for (i = 0U; i < TPC_GR_DEG; i++) {
        out[i] = (uint16_t)(out[i] & nm);
    }
#endif
}

static void link_zk_chal(uint8_t out[16], const uint8_t pid[32],
                         const uint8_t seed[32], uint32_t run)
{
    uint8_t cin[1 + 32 + 32 + 4];
    unsigned int k;
    cin[0] = OFF_TAG_ZK_CHAL;
    memcpy(cin + 1, pid, 32U);
    memcpy(cin + 33, seed, 32U);
    for (k = 0U; k < 4U; k++) {
        cin[65 + k] = (uint8_t)((run >> (8U * k)) & 0xFFU);
    }
    tpc_shake256(out, 16U, cin, sizeof(cin));
}

int off_link(tpc_off_t *o, size_t m, const uint16_t *x,
             const uint16_t *mac, const uint16_t *key,
             const tpc_abits_t bits[2])
{
    const unsigned int n = o->p->n;
    const uint16_t nm = (uint16_t)((1U << n) - 1U);
    const unsigned int me = o->id;
    const unsigned int pe = 1U - o->id;
    const size_t bb = (m + 7U) / 8U;
    uint16_t rho[T_LINK];
    uint8_t rbits[T_LINK * 16U];
    tpc_abits_t rw[2];
    uint16_t *rmac = NULL;
    uint16_t *rkey = NULL;
    uint8_t *sub[2] = {NULL, NULL};
    uint32_t *all_idx[2] = {NULL, NULL};
    size_t idx_off[2][T_LINK + 1U];
    uint16_t Xme[T_LINK];
    uint16_t Xpe[T_LINK];
    uint16_t *nbuf = NULL;
    uint8_t ctx[OFF_CTX_LEN];
    uint8_t seed[32];
    uint8_t lab[9];
    uint8_t sb[T_LINK * 2U + 32U];
    uint8_t rb[T_LINK * 2U + 32U];
    size_t xlen = (T_LINK * n + 7U) / 8U;
    size_t nand[2];
    size_t nmax;
    tpc_abits_t cot;
    zk_t zp;
    tpc_gf_t *zero_p = NULL;
    tpc_gf_t *zero_v = NULL;
    uint8_t *pcorr = NULL;
    size_t clen;
    size_t k;
    size_t t;
#ifdef TPC_TESTING
    size_t fi;
#endif
    unsigned int b;
    int rc = -1;

    memset(rw, 0, sizeof(rw));
    memset(&cot, 0, sizeof(cot));
    memset(&zp, 0, sizeof(zp));
    if (o->dead) {
        return -1;
    }
    o->run++;
    off_ctx(o, ctx, OFF_CTX_LINK, o->run, 0U);

    /* 1. masks: bits as inputs, values as commitments */
    off_meter_begin(o, TPC_OFF_LINK_MASK);
    rmac = (uint16_t *)malloc(TPC_MAC_REPS * T_LINK * TPC_GR_DEG *
                              sizeof(uint16_t));
    rkey = (uint16_t *)malloc(TPC_MAC_REPS * T_LINK * TPC_GR_DEG *
                              sizeof(uint16_t));
    if (rmac == NULL || rkey == NULL) {
        goto done;
    }
    for (k = 0U; k < T_LINK; k++) {
        rho[k] = (uint16_t)(tpc_prg_u32(&o->prg) & nm);
        for (b = 0U; b < n; b++) {
            rbits[k * n + b] = (uint8_t)((rho[k] >> b) & 1U);
        }
    }
    if (tpc_off_input(o, T_LINK * n, rbits, rw) != 0 ||
        off_gr_commit(o, T_LINK, rho, rmac, rkey) != 0) {
        goto done;
    }
    off_meter_end(o);

    /* 2. subsets from a coin drawn after all commitments */
    if (off_coin(o, seed) != 0) {
        goto done;
    }
    for (b = 0U; b < 2U; b++) {
        size_t pos = 0U;
        sub[b] = (uint8_t *)malloc(T_LINK * bb);
        all_idx[b] =
            (uint32_t *)malloc((T_LINK * m + 1U) * sizeof(uint32_t));
        if (sub[b] == NULL || all_idx[b] == NULL) {
            goto done;
        }
        off_label(lab, OFF_CTX_LINK, o->run, b);
        off_exp(seed, lab, sizeof(lab), sub[b], T_LINK * bb);
        if (m % 8U != 0U) {
            for (k = 0U; k < T_LINK; k++) {
                sub[b][k * bb + bb - 1U] &=
                    (uint8_t)((1U << (m % 8U)) - 1U);
            }
        }
        idx_off[b][0] = 0U;
        for (k = 0U; k < T_LINK; k++) {
            pos += extract_subset(all_idx[b] + pos, sub[b], m, k);
            idx_off[b][k + 1U] = pos;
        }
    }

    /* 3. open the masked subset sums */
    off_meter_begin(o, TPC_OFF_LINK_OPEN);
    nbuf = (uint16_t *)malloc(TPC_MAC_REPS * T_LINK * TPC_GR_DEG *
                              sizeof(uint16_t));
    if (nbuf == NULL) {
        goto done;
    }
    for (k = 0U; k < T_LINK; k++) {
        const uint32_t *ix = all_idx[me] + idx_off[me][k];
        const size_t cnt = idx_off[me][k + 1U] - idx_off[me][k];
        uint32_t s = rho[k];
        size_t c;
        for (c = 0U; c < cnt; c++) {
            s += x[ix[c]];
        }
        Xme[k] = (uint16_t)(s & nm);
        for (t = 0U; t < TPC_MAC_REPS; t++) {
            combine_idx(nbuf + (t * T_LINK + k) * TPC_GR_DEG,
                        mac + t * m * TPC_GR_DEG,
                        rmac + (t * T_LINK + k) * TPC_GR_DEG, ix, cnt, nm);
        }
    }
#ifdef TPC_TESTING
    if (off_fault(o, TPC_OFF_FAULT_LINK_OPEN, &fi)) {
        Xme[fi % T_LINK] = (uint16_t)((Xme[fi % T_LINK] + 1U) & nm);
    }
#endif
    {
        uint32_t tmp[T_LINK];
        for (k = 0U; k < T_LINK; k++) {
            tmp[k] = Xme[k];
        }
        tpc_pack_bits(sb, tmp, T_LINK, n);
    }
    tpc_oracle_mac(sb + xlen, ctx, OFF_CTX_LEN, (uint8_t)me, nbuf,
                   TPC_MAC_REPS * T_LINK);
    if (off_exchange(o, sb, xlen + 32U, rb, xlen + 32U) != 0) {
        goto done;
    }
    {
        uint32_t tmp[T_LINK];
        uint8_t hv[32];
        tpc_unpack_bits(tmp, rb, T_LINK, n);
        for (k = 0U; k < T_LINK; k++) {
            Xpe[k] = (uint16_t)tmp[k];
        }
        for (t = 0U; t < TPC_MAC_REPS; t++) {
            unsigned int lam = o->lambda[t];
            for (k = 0U; k < T_LINK; k++) {
                const uint32_t *ix = all_idx[pe] + idx_off[pe][k];
                const size_t cnt = idx_off[pe][k + 1U] - idx_off[pe][k];
                uint16_t *nk = nbuf + (t * T_LINK + k) * TPC_GR_DEG;
                combine_idx(nk, key + t * m * TPC_GR_DEG,
                            rkey + (t * T_LINK + k) * TPC_GR_DEG, ix, cnt,
                            nm);
                for (b = 0U; b < TPC_GR_DEG; b++) {
                    uint16_t li = (uint16_t)((lam >> b) & 1U);
                    nk[b] = (uint16_t)((nk[b] - li * Xpe[k]) & nm);
                }
            }
        }
        tpc_oracle_mac(hv, ctx, OFF_CTX_LEN, (uint8_t)pe, nbuf,
                       TPC_MAC_REPS * T_LINK);
        if (memcmp(hv, rb + xlen, 32U) != 0) {
            goto done;
        }
    }
    off_meter_end(o);

    /* 4. proofs of both provers */
    off_meter_begin(o, TPC_OFF_LINK_PROOF);
    nand[0] = idx_off[0][T_LINK] * (size_t)(n - 1U);
    nand[1] = idx_off[1][T_LINK] * (size_t)(n - 1U);
    nmax = nand[0] > nand[1] ? nand[0] : nand[1];
    off_meter_ands(o, TPC_OFF_LINK_PROOF, nand[me]);
    if (tpc_tinyot_abits(o->bo, nmax + 128U, &cot) != 0) {
        goto done;
    }
    clen = (nmax + 7U) / 8U;
    zp.o = o;
    zp.prover = 1;
    zp.cot = &cot;
#ifdef TPC_TESTING
    zp.fault = (size_t)-1;
    if (off_fault(o, TPC_OFF_FAULT_LINK_PROOF, &fi)) {
        zp.fault = fi % (nand[me] ? nand[me] : 1U);
    }
#endif
    zp.corr = (uint8_t *)calloc(clen + 1U, 1U);
    pcorr = (uint8_t *)calloc(clen + 1U, 1U);
    zero_p = (tpc_gf_t *)malloc(T_LINK * n * sizeof(tpc_gf_t));
    zero_v = (tpc_gf_t *)malloc(T_LINK * n * sizeof(tpc_gf_t));
    if (zp.corr == NULL || pcorr == NULL || zero_p == NULL ||
        zero_v == NULL) {
        goto done;
    }
#ifdef TPC_TESTING
    if (zp.fault != (size_t)-1) {
        zp.a0 = (tpc_gf_t *)malloc((nand[me] + 1U) * sizeof(tpc_gf_t));
        zp.a1 = (tpc_gf_t *)malloc((nand[me] + 1U) * sizeof(tpc_gf_t));
        if (zp.a0 == NULL || zp.a1 == NULL) {
            goto done;
        }
        zk_eval(&zp, m, sub[me], &bits[me], x, &rw[me], rho, Xme, zero_p);
    } else {
        zk_prover_corr_only(o, &cot, zp.corr, all_idx[me], idx_off[me], x,
                            rho);
    }
#else
    zk_prover_corr_only(o, &cot, zp.corr, all_idx[me], idx_off[me], x,
                        rho);
#endif
    if (off_exchange(o, zp.corr, clen, pcorr, clen) != 0) {
        goto done;
    }
    {
        uint8_t zs[32];
        uint8_t msg[64 + 32];
        uint8_t pmsg[64 + 32];
        tpc_gf_t r;
        tpc_gf_t ms;
        tpc_gf_t as;
        tpc_gf_t ks;
        tpc_gf_t u_sum;
        tpc_gf_t v_sum;
        tpc_gf_t U;
        tpc_gf_t V;
        tpc_gf_t W;
        tpc_gf_t w_sum;
        tpc_gf_t chk;
        if (off_coin(o, zs) != 0) {
            goto done;
        }
        {
            /* challenge of the proofs: SHAKE256(tag, pid, seed, run) */
            uint8_t rr[16];
            link_zk_chal(rr, o->pid, zs, o->run);
            r = load_gf(rr);
        }
        /* masks from the last 128 correlated OTs */
        ms.lo = ms.hi = as.lo = as.hi = ks.lo = ks.hi = 0U;
        for (k = 0U; k < 128U; k++) {
            tpc_gf_t xk;
            xk.lo = (k < 64U) ? (1ULL << k) : 0U;
            xk.hi = (k < 64U) ? 0U : (1ULL << (k - 64U));
            ms = tpc_gf_xor(ms,
                            tpc_f128_mul(gf_load(&cot.mac[nmax + k]), xk));
            as = tpc_gf_xor(as, tpc_gf_sel(cot.bit[nmax + k], xk));
            ks = tpc_gf_xor(ks,
                            tpc_f128_mul(gf_load(&cot.key[nmax + k]), xk));
        }
#ifdef TPC_TESTING
        if (zp.fault != (size_t)-1) {
            u_sum = horner(zp.a0, nand[me], r);
            v_sum = horner(zp.a1, nand[me], r);
        } else {
            if (zk_eval_prover_stream(o, all_idx[me], idx_off[me],
                                      &bits[me], x, &rw[me], rho, &cot, r,
                                      zero_p, &u_sum, &v_sum) != 0) {
                goto done;
            }
        }
#else
        if (zk_eval_prover_stream(o, all_idx[me], idx_off[me], &bits[me],
                                  x, &rw[me], rho, &cot, r, zero_p, &u_sum,
                                  &v_sum) != 0) {
            goto done;
        }
#endif
        U = tpc_gf_xor(u_sum, ms);
        V = tpc_gf_xor(v_sum, as);
        store_gf(msg, U);
        store_gf(msg + 16, V);
        zero_hash(msg + 32, o, ctx, (uint8_t)me, zero_p, T_LINK * n);
        memset(msg + 64, 0, 32U);
        if (off_exchange(o, msg, 64U, pmsg, 64U) != 0) {
            goto done;
        }
        if (zk_eval_verifier_fast(o, m, all_idx[pe], idx_off[pe],
                                  &bits[pe], &rw[pe], &cot, pcorr, Xpe, r,
                                  zero_v, &w_sum) != 0) {
            goto done;
        }
        W = tpc_gf_xor(w_sum, ks);
        chk = tpc_gf_xor(load_gf(pmsg),
                         tpc_f128_mul(load_gf(pmsg + 16), o->delta));
        zero_hash(msg + 64, o, ctx, (uint8_t)pe, zero_v, T_LINK * n);
        if (W.lo != chk.lo || W.hi != chk.hi ||
            memcmp(msg + 64, pmsg + 32, 32U) != 0) {
            goto done;
        }
    }
    off_meter_end(o);
    rc = 0;
done:
    if (rc != 0) {
        off_fail(o);
    }
    tpc_abits_release(&rw[0]);
    tpc_abits_release(&rw[1]);
    tpc_abits_release(&cot);
    free(rmac);
    free(rkey);
    free(sub[0]);
    free(sub[1]);
    free(all_idx[0]);
    free(all_idx[1]);
    free(nbuf);
    free(zp.corr);
    free(pcorr);
    free(zp.a0);
    free(zp.a1);
    free(zero_p);
    free(zero_v);
    off_trim_heap();
    return rc;
}

#ifdef TPC_TESTING
void tpc_test_off_link_zk_hash(uint8_t out[32], const uint8_t pid[32],
                               const uint8_t ctx[41], uint8_t prover,
                               const uint8_t *t_le, size_t cnt)
{
    tpc_off_t tmp;
    tpc_gf_t *tv =
        (tpc_gf_t *)malloc((cnt > 0U ? cnt : 1U) * sizeof(tpc_gf_t));
    size_t i;
    if (tv == NULL) {
        return;
    }
    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.pid, pid, 32U);
    for (i = 0U; i < cnt; i++) {
        tv[i] = load_gf(t_le + 16U * i);
    }
    zero_hash(out, &tmp, ctx, prover, tv, cnt);
    free(tv);
}

void tpc_test_off_link_zk_chal(uint8_t out[16], const uint8_t pid[32],
                               const uint8_t seed[32], uint32_t run)
{
    link_zk_chal(out, pid, seed, run);
}
#endif /* TPC_TESTING */

#ifdef TPC_SIMD_TEST_HARNESS
void tpc_test_link_combine_idx(uint16_t *out, const uint16_t *vals,
                               const uint16_t *msk, const uint32_t *idx,
                               size_t cnt, uint16_t nm)
{
    combine_idx(out, vals, msk, idx, cnt, nm);
}

void tpc_test_link_zk_eval_prover(
    tpc_off_t *o, const tpc_abits_t *cot, uint8_t *corr, tpc_gf_t *a0,
    tpc_gf_t *a1, const uint32_t *all_idx,
    const size_t idx_off[T_LINK + 1U], const tpc_abits_t *xb,
    const uint16_t *xv, const tpc_abits_t *rb, const uint16_t *rv,
    const uint16_t *X, tpc_gf_t *zero)
{
    zk_t z;
    memset(&z, 0, sizeof(z));
    z.o = o;
    z.prover = 1;
    z.cot = cot;
    z.corr = corr;
    z.a0 = a0;
    z.a1 = a1;
    zk_eval_prover_fast(&z, all_idx, idx_off, xb, xv, rb, rv, X, zero);
}

int tpc_test_link_zk_eval_verifier(
    const tpc_off_t *o, size_t m, const uint32_t *all_idx,
    const size_t idx_off[T_LINK + 1U], const tpc_abits_t *xb,
    const tpc_abits_t *rb, const tpc_abits_t *cot, const uint8_t *corr,
    const uint16_t *X, tpc_gf_t r, tpc_gf_t *zero, tpc_gf_t *w_sum_out)
{
    return zk_eval_verifier_fast(o, m, all_idx, idx_off, xb, rb, cot, corr,
                                 X, r, zero, w_sum_out);
}
#endif
