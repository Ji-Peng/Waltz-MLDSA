/*
 * Binary field arithmetic of the preprocessing protocol:
 *   F68  = F_2[x] / (x^68 + x^9 + 1), the check field of the row-triple
 *          generation (an element is 68 bits; bit m is the coefficient of
 *          x^m);
 *   F128 = F_2[x] / (x^128 + x^7 + x^2 + x + 1), the field of the
 *          authenticated-bit MACs, used by the zero-knowledge proofs.
 * Carry-less multiplication uses PCLMULQDQ / PMULL when available and a
 * constant-time portable routine otherwise.
 */

#ifndef TPC_OFFLINE_GF_H
#define TPC_OFFLINE_GF_H

#include <stddef.h>
#include <stdint.h>

#if defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__VPCLMULQDQ__) && defined(__x86_64__)
#    include <immintrin.h>
#    define TPC_GF_HAVE_VPCLMUL 1
#    define TPC_GF_HAVE_CLMUL 1
#elif defined(__PCLMUL__) && defined(__SSE2__) && defined(__x86_64__)
#    include <emmintrin.h>
#    include <wmmintrin.h>
#    define TPC_GF_HAVE_CLMUL 1
#elif defined(__aarch64__) && defined(__ARM_NEON) && \
    (defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_AES))
#    include <arm_neon.h>
#    define TPC_GF_HAVE_PMULL 1
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Element of F68 (hi < 16) or F128; lo holds coefficients 0..63. */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} tpc_gf_t;

#define TPC_F68_HI_MASK 0xFULL

static inline void tpc_clmul64(uint64_t a, uint64_t b, uint64_t *lo,
                               uint64_t *hi)
{
#ifdef TPC_GF_HAVE_CLMUL
    __m128i x = _mm_set_epi64x(0, (long long)a);
    __m128i y = _mm_set_epi64x(0, (long long)b);
    __m128i r = _mm_clmulepi64_si128(x, y, 0x00);
    *lo = (uint64_t)_mm_cvtsi128_si64(r);
    *hi = (uint64_t)_mm_cvtsi128_si64(_mm_unpackhi_epi64(r, r));
#elif defined(TPC_GF_HAVE_PMULL)
    uint64x2_t r =
        vreinterpretq_u64_p128(vmull_p64((poly64_t)a, (poly64_t)b));
    *lo = vgetq_lane_u64(r, 0);
    *hi = vgetq_lane_u64(r, 1);
#else
    uint64_t l = 0U;
    uint64_t h = 0U;
    unsigned int i;
    for (i = 0U; i < 64U; i++) {
        uint64_t m = 0U - ((b >> i) & 1U);
        l ^= (a << i) & m;
        if (i != 0U) {
            h ^= (a >> (64U - i)) & m;
        }
    }
    *lo = l;
    *hi = h;
#endif
}

static inline tpc_gf_t tpc_gf_xor(tpc_gf_t a, tpc_gf_t b)
{
    tpc_gf_t r;
    r.lo = a.lo ^ b.lo;
    r.hi = a.hi ^ b.hi;
    return r;
}

/* bit ? a : 0 */
static inline tpc_gf_t tpc_gf_sel(unsigned int bit, tpc_gf_t a)
{
    uint64_t m = 0U - (uint64_t)(bit & 1U);
    tpc_gf_t r;
    r.lo = a.lo & m;
    r.hi = a.hi & m;
    return r;
}

/*
 * Unreduced F68 product accumulator: up to 135 bits in three words.
 */
typedef struct {
    uint64_t w0;
    uint64_t w1;
    uint64_t w2;
} tpc_f68_acc_t;

static inline void tpc_f68_acc_zero(tpc_f68_acc_t *acc)
{
    acc->w0 = 0U;
    acc->w1 = 0U;
    acc->w2 = 0U;
}

/* acc += a * b (no reduction). */
static inline void tpc_f68_mul_acc(tpc_f68_acc_t *acc, tpc_gf_t a,
                                   tpc_gf_t b)
{
#ifdef TPC_GF_HAVE_PMULL
    const uint64x2_t lo =
        vreinterpretq_u64_p128(vmull_p64((poly64_t)a.lo, (poly64_t)b.lo));
    const uint64x2_t hi =
        vreinterpretq_u64_p128(vmull_p64((poly64_t)a.hi, (poly64_t)b.hi));
    const uint64x2_t mid =
        veorq_u64(vreinterpretq_u64_p128(vmull_p64(
                      (poly64_t)(a.lo ^ a.hi), (poly64_t)(b.lo ^ b.hi))),
                  veorq_u64(lo, hi));
    acc->w0 ^= vgetq_lane_u64(lo, 0);
    acc->w1 ^= vgetq_lane_u64(lo, 1) ^ vgetq_lane_u64(mid, 0);
    acc->w2 ^= vgetq_lane_u64(hi, 0) ^ vgetq_lane_u64(mid, 1);
#else
    uint64_t l;
    uint64_t h;
    tpc_clmul64(a.lo, b.lo, &l, &h);
    acc->w0 ^= l;
    acc->w1 ^= h;
    tpc_clmul64(a.lo, b.hi, &l, &h);
    acc->w1 ^= l;
    acc->w2 ^= h;
    tpc_clmul64(a.hi, b.lo, &l, &h);
    acc->w1 ^= l;
    acc->w2 ^= h;
    tpc_clmul64(a.hi, b.hi, &l, &h);
    acc->w2 ^= l;
#endif
}

/* Reduce modulo x^68 + x^9 + 1, using x^68 = x^9 + 1. */
static inline tpc_gf_t tpc_f68_reduce(const tpc_f68_acc_t *acc)
{
    uint64_t w0 = acc->w0;
    uint64_t w1 = acc->w1;
    uint64_t w2 = acc->w2;
    uint64_t h;
    tpc_gf_t r;
    /* bits 128.. (w2 < 2^7): x^128 = x^69 + x^60 */
    w1 ^= (w2 << 5) ^ (w2 >> 4);
    w0 ^= w2 << 60;
    /* bits 68..127 */
    h = w1 >> 4;
    w1 &= TPC_F68_HI_MASK;
    w0 ^= h ^ (h << 9);
    w1 ^= h >> 55;
    /* at most bit 68 remains */
    h = w1 >> 4;
    w1 &= TPC_F68_HI_MASK;
    w0 ^= h ^ (h << 9);
    r.lo = w0;
    r.hi = w1;
    return r;
}

static inline tpc_gf_t tpc_f68_mul(tpc_gf_t a, tpc_gf_t b)
{
    tpc_f68_acc_t acc;
    tpc_f68_acc_zero(&acc);
    tpc_f68_mul_acc(&acc, a, b);
    return tpc_f68_reduce(&acc);
}

/*
 * Unreduced F128 product accumulator: 255 bits in four words.
 */
typedef struct {
    uint64_t w[4];
} tpc_f128_acc_t;

static inline void tpc_f128_acc_zero(tpc_f128_acc_t *acc)
{
    acc->w[0] = 0U;
    acc->w[1] = 0U;
    acc->w[2] = 0U;
    acc->w[3] = 0U;
}

static inline void tpc_f128_mul_acc(tpc_f128_acc_t *acc, tpc_gf_t a,
                                    tpc_gf_t b)
{
#ifdef TPC_GF_HAVE_PMULL
    const uint64x2_t lo =
        vreinterpretq_u64_p128(vmull_p64((poly64_t)a.lo, (poly64_t)b.lo));
    const uint64x2_t hi =
        vreinterpretq_u64_p128(vmull_p64((poly64_t)a.hi, (poly64_t)b.hi));
    const uint64x2_t mid =
        veorq_u64(vreinterpretq_u64_p128(vmull_p64(
                      (poly64_t)(a.lo ^ a.hi), (poly64_t)(b.lo ^ b.hi))),
                  veorq_u64(lo, hi));
    acc->w[0] ^= vgetq_lane_u64(lo, 0);
    acc->w[1] ^= vgetq_lane_u64(lo, 1) ^ vgetq_lane_u64(mid, 0);
    acc->w[2] ^= vgetq_lane_u64(hi, 0) ^ vgetq_lane_u64(mid, 1);
    acc->w[3] ^= vgetq_lane_u64(hi, 1);
#else
    uint64_t l;
    uint64_t h;
    tpc_clmul64(a.lo, b.lo, &l, &h);
    acc->w[0] ^= l;
    acc->w[1] ^= h;
    tpc_clmul64(a.lo, b.hi, &l, &h);
    acc->w[1] ^= l;
    acc->w[2] ^= h;
    tpc_clmul64(a.hi, b.lo, &l, &h);
    acc->w[1] ^= l;
    acc->w[2] ^= h;
    tpc_clmul64(a.hi, b.hi, &l, &h);
    acc->w[2] ^= l;
    acc->w[3] ^= h;
#endif
}

/* Reduce modulo x^128 + x^7 + x^2 + x + 1. */
static inline tpc_gf_t tpc_f128_reduce(const tpc_f128_acc_t *acc)
{
    uint64_t h0 = acc->w[2];
    uint64_t h1 = acc->w[3];
    uint64_t lo = acc->w[0];
    uint64_t hi = acc->w[1];
    uint64_t c;
    tpc_gf_t r;
    /* H * (x^7 + x^2 + x + 1); the overflow beyond bit 127 is at most 7
     * bits and folds once more. */
    c = (h1 >> 63) ^ (h1 >> 62) ^ (h1 >> 57);
    lo ^= h0 ^ (h0 << 1) ^ (h0 << 2) ^ (h0 << 7);
    hi ^= h1 ^ (h1 << 1) ^ (h1 << 2) ^ (h1 << 7) ^ (h0 >> 63) ^
          (h0 >> 62) ^ (h0 >> 57);
    lo ^= c ^ (c << 1) ^ (c << 2) ^ (c << 7);
    r.lo = lo;
    r.hi = hi;
    return r;
}

#ifdef TPC_GF_HAVE_PMULL
static inline uint64x2_t tpc_gf_to_neon(tpc_gf_t a)
{
    return vcombine_u64(vcreate_u64(a.lo), vcreate_u64(a.hi));
}

static inline tpc_gf_t tpc_gf_from_neon(uint64x2_t v)
{
    tpc_gf_t r;
    r.lo = vgetq_lane_u64(v, 0);
    r.hi = vgetq_lane_u64(v, 1);
    return r;
}

static inline uint64x2_t tpc_gf_load_neon(const tpc_gf_t *p)
{
    uint64_t tmp[2];
    tmp[0] = p->lo;
    tmp[1] = p->hi;
    return vld1q_u64(tmp);
}

static inline uint64x2_t tpc_f128_reduce_neon(uint64x2_t L, uint64x2_t H)
{
    const uint64x2_t z = vdupq_n_u64(0ULL);
    const poly64x2_t poly = vreinterpretq_p64_u64(vdupq_n_u64(0x87ULL));
    const uint64x2_t t1 = vreinterpretq_u64_p128(
        vmull_high_p64(vreinterpretq_p64_u64(H), poly));
    const uint64x2_t L1 = veorq_u64(L, vextq_u64(z, t1, 1));
    const uint64x2_t H1 = veorq_u64(H, vextq_u64(t1, z, 1));
    const uint64x2_t t2 = vreinterpretq_u64_p128(
        vmull_p64(vgetq_lane_p64(vreinterpretq_p64_u64(H1), 0),
                  vgetq_lane_p64(poly, 0)));
    return veorq_u64(L1, t2);
}

static inline uint64x2_t tpc_f128_mul_neon(uint64x2_t va, uint64x2_t vb)
{
    const uint64x2_t z = vdupq_n_u64(0ULL);
    const poly64x2_t pa = vreinterpretq_p64_u64(va);
    const poly64x2_t pb = vreinterpretq_p64_u64(vb);
    const uint64x2_t lo = vreinterpretq_u64_p128(
        vmull_p64(vgetq_lane_p64(pa, 0), vgetq_lane_p64(pb, 0)));
    const uint64x2_t hi = vreinterpretq_u64_p128(vmull_high_p64(pa, pb));
    const poly64x2_t ax =
        vreinterpretq_p64_u64(veorq_u64(va, vextq_u64(va, va, 1)));
    const poly64x2_t bx =
        vreinterpretq_p64_u64(veorq_u64(vb, vextq_u64(vb, vb, 1)));
    const uint64x2_t mid =
        veorq_u64(vreinterpretq_u64_p128(vmull_p64(vgetq_lane_p64(ax, 0),
                                                   vgetq_lane_p64(bx, 0))),
                  veorq_u64(lo, hi));
    return tpc_f128_reduce_neon(veorq_u64(lo, vextq_u64(z, mid, 1)),
                                veorq_u64(hi, vextq_u64(mid, z, 1)));
}

static inline uint64x2_t tpc_f128_mul_add_neon(uint64x2_t va,
                                               uint64x2_t vb,
                                               uint64x2_t vc,
                                               uint64x2_t vd)
{
    const uint64x2_t z = vdupq_n_u64(0ULL);
    const poly64x2_t pa = vreinterpretq_p64_u64(va);
    const poly64x2_t pb = vreinterpretq_p64_u64(vb);
    const poly64x2_t pc = vreinterpretq_p64_u64(vc);
    const poly64x2_t pd = vreinterpretq_p64_u64(vd);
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
    const poly64x2_t dx =
        vreinterpretq_p64_u64(veorq_u64(vd, vextq_u64(vd, vd, 1)));
    const uint64x2_t mid = veorq_u64(
        veorq_u64(vreinterpretq_u64_p128(vmull_p64(vgetq_lane_p64(ax, 0),
                                                   vgetq_lane_p64(bx, 0))),
                  vreinterpretq_u64_p128(vmull_p64(
                      vgetq_lane_p64(cx, 0), vgetq_lane_p64(dx, 0)))),
        veorq_u64(lo, hi));
    return tpc_f128_reduce_neon(veorq_u64(lo, vextq_u64(z, mid, 1)),
                                veorq_u64(hi, vextq_u64(mid, z, 1)));
}
#endif

static inline tpc_gf_t tpc_f128_mul(tpc_gf_t a, tpc_gf_t b)
{
#ifdef TPC_GF_HAVE_CLMUL
    const __m128i va = _mm_set_epi64x((long long)a.hi, (long long)a.lo);
    const __m128i vb = _mm_set_epi64x((long long)b.hi, (long long)b.lo);
    const __m128i poly = _mm_set_epi64x(0, 0x87);
    const __m128i lo = _mm_clmulepi64_si128(va, vb, 0x00);
    const __m128i hi = _mm_clmulepi64_si128(va, vb, 0x11);
    const __m128i ax = _mm_xor_si128(va, _mm_srli_si128(va, 8));
    const __m128i bx = _mm_xor_si128(vb, _mm_srli_si128(vb, 8));
    const __m128i mid = _mm_xor_si128(_mm_clmulepi64_si128(ax, bx, 0x00),
                                      _mm_xor_si128(lo, hi));
    const __m128i L = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    const __m128i H = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    const __m128i t1 = _mm_clmulepi64_si128(H, poly, 0x01);
    const __m128i L1 = _mm_xor_si128(L, _mm_slli_si128(t1, 8));
    const __m128i H1 = _mm_xor_si128(H, _mm_srli_si128(t1, 8));
    const __m128i res =
        _mm_xor_si128(L1, _mm_clmulepi64_si128(H1, poly, 0x00));
    tpc_gf_t r;
    r.lo = (uint64_t)_mm_cvtsi128_si64(res);
    r.hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(res, 8));
    return r;
#elif defined(TPC_GF_HAVE_PMULL)
    return tpc_gf_from_neon(
        tpc_f128_mul_neon(tpc_gf_to_neon(a), tpc_gf_to_neon(b)));
#else
    tpc_f128_acc_t acc;
    tpc_f128_acc_zero(&acc);
    tpc_f128_mul_acc(&acc, a, b);
    return tpc_f128_reduce(&acc);
#endif
}

#ifdef TPC_GF_HAVE_CLMUL
static inline __m128i tpc_f128_reduce_xmm(__m128i L, __m128i H)
{
    const __m128i poly = _mm_set_epi64x(0, 0x87);
    const __m128i t1 = _mm_clmulepi64_si128(H, poly, 0x01);
    const __m128i L1 = _mm_xor_si128(L, _mm_slli_si128(t1, 8));
    const __m128i H1 = _mm_xor_si128(H, _mm_srli_si128(t1, 8));
    return _mm_xor_si128(L1, _mm_clmulepi64_si128(H1, poly, 0x00));
}

static inline __m128i tpc_f128_mul_xmm(__m128i va, __m128i vb)
{
    const __m128i lo = _mm_clmulepi64_si128(va, vb, 0x00);
    const __m128i hi = _mm_clmulepi64_si128(va, vb, 0x11);
    const __m128i ax = _mm_xor_si128(va, _mm_srli_si128(va, 8));
    const __m128i bx = _mm_xor_si128(vb, _mm_srli_si128(vb, 8));
    const __m128i mid = _mm_xor_si128(_mm_clmulepi64_si128(ax, bx, 0x00),
                                      _mm_xor_si128(lo, hi));
    return tpc_f128_reduce_xmm(_mm_xor_si128(lo, _mm_slli_si128(mid, 8)),
                               _mm_xor_si128(hi, _mm_srli_si128(mid, 8)));
}

static inline tpc_gf_t tpc_f128_mul_add(tpc_gf_t a, tpc_gf_t b, tpc_gf_t c,
                                        tpc_gf_t d)
{
    const __m128i va = _mm_set_epi64x((long long)a.hi, (long long)a.lo);
    const __m128i vb = _mm_set_epi64x((long long)b.hi, (long long)b.lo);
    const __m128i vc = _mm_set_epi64x((long long)c.hi, (long long)c.lo);
    const __m128i vd = _mm_set_epi64x((long long)d.hi, (long long)d.lo);
    const __m128i lo = _mm_xor_si128(_mm_clmulepi64_si128(va, vb, 0x00),
                                     _mm_clmulepi64_si128(vc, vd, 0x00));
    const __m128i hi = _mm_xor_si128(_mm_clmulepi64_si128(va, vb, 0x11),
                                     _mm_clmulepi64_si128(vc, vd, 0x11));
    const __m128i ax = _mm_xor_si128(va, _mm_srli_si128(va, 8));
    const __m128i bx = _mm_xor_si128(vb, _mm_srli_si128(vb, 8));
    const __m128i cx = _mm_xor_si128(vc, _mm_srli_si128(vc, 8));
    const __m128i dx = _mm_xor_si128(vd, _mm_srli_si128(vd, 8));
    const __m128i mid =
        _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(ax, bx, 0x00),
                                    _mm_clmulepi64_si128(cx, dx, 0x00)),
                      _mm_xor_si128(lo, hi));
    const __m128i res =
        tpc_f128_reduce_xmm(_mm_xor_si128(lo, _mm_slli_si128(mid, 8)),
                            _mm_xor_si128(hi, _mm_srli_si128(mid, 8)));
    tpc_gf_t r;
    r.lo = (uint64_t)_mm_cvtsi128_si64(res);
    r.hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(res, 8));
    return r;
}
#elif defined(TPC_GF_HAVE_PMULL)
static inline tpc_gf_t tpc_f128_mul_add(tpc_gf_t a, tpc_gf_t b, tpc_gf_t c,
                                        tpc_gf_t d)
{
    return tpc_gf_from_neon(
        tpc_f128_mul_add_neon(tpc_gf_to_neon(a), tpc_gf_to_neon(b),
                              tpc_gf_to_neon(c), tpc_gf_to_neon(d)));
}
#else
static inline tpc_gf_t tpc_f128_mul_add(tpc_gf_t a, tpc_gf_t b, tpc_gf_t c,
                                        tpc_gf_t d)
{
    tpc_f128_acc_t acc;
    tpc_f128_acc_zero(&acc);
    tpc_f128_mul_acc(&acc, a, b);
    tpc_f128_mul_acc(&acc, c, d);
    return tpc_f128_reduce(&acc);
}
#endif

static inline tpc_gf_t tpc_f128_pow(tpc_gf_t base, size_t exp)
{
    tpc_gf_t r;
    r.lo = 1U;
    r.hi = 0U;
    while (exp > 0U) {
        if ((exp & 1U) != 0U) {
            r = tpc_f128_mul(r, base);
        }
        exp >>= 1;
        if (exp > 0U) {
            base = tpc_f128_mul(base, base);
        }
    }
    return r;
}

/*
 * Hand-written assembly declarations (selected at build time via TPC_ASM).
 */
#if defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_VPCLMUL) && \
    defined(__AVX512VL__)
extern void tpc_f68_mul_acc_batch_vpclmul_asm(tpc_f68_acc_t *acc,
                                              const tpc_gf_t *a,
                                              const tpc_gf_t *b, size_t n);
extern void tpc_f128_horner_vpclmul_asm(tpc_gf_t *out, const tpc_gf_t *v,
                                        size_t cnt, const tpc_gf_t *r);
extern void tpc_f128_mul_batch_vpclmul_asm(tpc_gf_t *out,
                                           const tpc_gf_t *a,
                                           const tpc_gf_t *b, size_t n);
extern void tpc_f128_mul_add_batch_vpclmul_asm(
    tpc_gf_t *out, const tpc_gf_t *a, const tpc_gf_t *b, const tpc_gf_t *c,
    const tpc_gf_t *d, size_t n);
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_CLMUL) && \
    defined(__AVX__) && !defined(TPC_GF_HAVE_VPCLMUL)
extern void tpc_f68_mul_acc_batch_pclmul_asm(tpc_f68_acc_t *acc,
                                             const tpc_gf_t *a,
                                             const tpc_gf_t *b, size_t n);
extern void tpc_f128_horner_pclmul_asm(tpc_gf_t *out, const tpc_gf_t *v,
                                       size_t cnt, const tpc_gf_t *r);
extern void tpc_f128_mul_batch_pclmul_asm(tpc_gf_t *out, const tpc_gf_t *a,
                                          const tpc_gf_t *b, size_t n);
extern void tpc_f128_mul_add_batch_pclmul_asm(tpc_gf_t *out,
                                              const tpc_gf_t *a,
                                              const tpc_gf_t *b,
                                              const tpc_gf_t *c,
                                              const tpc_gf_t *d, size_t n);
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_PMULL)
extern void tpc_f68_mul_acc_batch_pmull_asm(tpc_f68_acc_t *acc,
                                            const tpc_gf_t *a,
                                            const tpc_gf_t *b, size_t n);
extern void tpc_f128_horner_pmull_asm(tpc_gf_t *out, const tpc_gf_t *v,
                                      size_t cnt, const tpc_gf_t *r);
extern void tpc_f128_mul_batch_pmull_asm(tpc_gf_t *out, const tpc_gf_t *a,
                                         const tpc_gf_t *b, size_t n);
extern void tpc_f128_mul_add_batch_pmull_asm(tpc_gf_t *out,
                                             const tpc_gf_t *a,
                                             const tpc_gf_t *b,
                                             const tpc_gf_t *c,
                                             const tpc_gf_t *d, size_t n);
#endif

static inline void tpc_f68_mul_acc_batch(tpc_f68_acc_t *acc,
                                         const tpc_gf_t *a,
                                         const tpc_gf_t *b, size_t n)
{
#if defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_VPCLMUL) && \
    defined(__AVX512VL__)
    tpc_f68_mul_acc_batch_vpclmul_asm(acc, a, b, n);
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_CLMUL) && \
    defined(__AVX__) && !defined(TPC_GF_HAVE_VPCLMUL)
    tpc_f68_mul_acc_batch_pclmul_asm(acc, a, b, n);
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_PMULL)
    tpc_f68_mul_acc_batch_pmull_asm(acc, a, b, n);
#else
    size_t i;
    for (i = 0U; i < n; i++) {
        tpc_f68_mul_acc(acc, a[i], b[i]);
    }
#endif
}

static inline void tpc_f128_mul_batch(tpc_gf_t *out, const tpc_gf_t *a,
                                      const tpc_gf_t *b, size_t n)
{
#if defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_VPCLMUL) && \
    defined(__AVX512VL__)
    tpc_f128_mul_batch_vpclmul_asm(out, a, b, n);
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_CLMUL) && \
    defined(__AVX__) && !defined(TPC_GF_HAVE_VPCLMUL)
    tpc_f128_mul_batch_pclmul_asm(out, a, b, n);
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_PMULL)
    tpc_f128_mul_batch_pmull_asm(out, a, b, n);
#else
    size_t i;
    for (i = 0U; i < n; i++) {
        out[i] = tpc_f128_mul(a[i], b[i]);
    }
#endif
}

static inline void tpc_f128_mul_add_batch(tpc_gf_t *out, const tpc_gf_t *a,
                                          const tpc_gf_t *b,
                                          const tpc_gf_t *c,
                                          const tpc_gf_t *d, size_t n)
{
#if defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_VPCLMUL) && \
    defined(__AVX512VL__)
    tpc_f128_mul_add_batch_vpclmul_asm(out, a, b, c, d, n);
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_CLMUL) && \
    defined(__AVX__) && !defined(TPC_GF_HAVE_VPCLMUL)
    tpc_f128_mul_add_batch_pclmul_asm(out, a, b, c, d, n);
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_PMULL)
    tpc_f128_mul_add_batch_pmull_asm(out, a, b, c, d, n);
#else
    size_t i;
    for (i = 0U; i < n; i++) {
        out[i] = tpc_f128_mul_add(a[i], b[i], c[i], d[i]);
    }
#endif
}

/*
 * Evaluate sum_{g = 0}^{cnt - 1} r^(g + 1) * v[g] in GF(2^128).
 */
static inline tpc_gf_t tpc_f128_horner(const tpc_gf_t *v, size_t cnt,
                                       tpc_gf_t r)
{
#if defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_VPCLMUL) && \
    defined(__AVX512VL__)
    tpc_gf_t out;
    tpc_f128_horner_vpclmul_asm(&out, v, cnt, &r);
    return out;
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_CLMUL) && \
    defined(__AVX__) && !defined(TPC_GF_HAVE_VPCLMUL)
    tpc_gf_t out;
    tpc_f128_horner_pclmul_asm(&out, v, cnt, &r);
    return out;
#elif defined(TPC_USE_ASM) && defined(TPC_GF_HAVE_PMULL)
    tpc_gf_t out;
    tpc_f128_horner_pmull_asm(&out, v, cnt, &r);
    return out;
#elif defined(TPC_GF_HAVE_VPCLMUL)
    if (cnt >= 16U) {
        tpc_gf_t pw[16];
        __m512i rv[4];
        __m512i rx[4];
        __m128i acc = _mm_setzero_si128();
        size_t g = cnt;
        unsigned int i;
        pw[0] = r;
        for (i = 1U; i < 16U; i++) {
            pw[i] = tpc_f128_mul(pw[i - 1U], r);
        }
        for (i = 0U; i < 4U; i++) {
            rv[i] = _mm512_loadu_si512((const void *)(pw + 4U * i));
            rx[i] = _mm512_xor_si512(rv[i], _mm512_bsrli_epi128(rv[i], 8));
        }
        while (g >= 16U) {
            __m512i v0;
            __m512i v1;
            __m512i v2;
            __m512i v3;
            __m512i a0;
            __m512i a1;
            __m512i a2;
            __m512i a3;
            __m512i slo;
            __m512i shi;
            __m512i smid;
            __m512i sL;
            __m512i sH;
            __m256i l256;
            __m256i h256;
            __m128i l128;
            __m128i h128;
            __m512i acc_top;
            g -= 16U;
            v0 = _mm512_loadu_si512((const void *)(v + g));
            v1 = _mm512_loadu_si512((const void *)(v + g + 4U));
            v2 = _mm512_loadu_si512((const void *)(v + g + 8U));
            v3 = _mm512_loadu_si512((const void *)(v + g + 12U));
            acc_top = _mm512_inserti32x4(_mm512_setzero_si512(), acc, 3);
            v3 = _mm512_xor_si512(v3, acc_top);
            a0 = _mm512_xor_si512(v0, _mm512_bsrli_epi128(v0, 8));
            a1 = _mm512_xor_si512(v1, _mm512_bsrli_epi128(v1, 8));
            a2 = _mm512_xor_si512(v2, _mm512_bsrli_epi128(v2, 8));
            a3 = _mm512_xor_si512(v3, _mm512_bsrli_epi128(v3, 8));
            slo = _mm512_xor_si512(
                _mm512_xor_si512(
                    _mm512_clmulepi64_epi128(v0, rv[0], 0x00),
                    _mm512_clmulepi64_epi128(v1, rv[1], 0x00)),
                _mm512_xor_si512(
                    _mm512_clmulepi64_epi128(v2, rv[2], 0x00),
                    _mm512_clmulepi64_epi128(v3, rv[3], 0x00)));
            shi = _mm512_xor_si512(
                _mm512_xor_si512(
                    _mm512_clmulepi64_epi128(v0, rv[0], 0x11),
                    _mm512_clmulepi64_epi128(v1, rv[1], 0x11)),
                _mm512_xor_si512(
                    _mm512_clmulepi64_epi128(v2, rv[2], 0x11),
                    _mm512_clmulepi64_epi128(v3, rv[3], 0x11)));
            smid = _mm512_xor_si512(
                _mm512_xor_si512(
                    _mm512_clmulepi64_epi128(a0, rx[0], 0x00),
                    _mm512_clmulepi64_epi128(a1, rx[1], 0x00)),
                _mm512_xor_si512(
                    _mm512_clmulepi64_epi128(a2, rx[2], 0x00),
                    _mm512_clmulepi64_epi128(a3, rx[3], 0x00)));
            smid = _mm512_xor_si512(smid, _mm512_xor_si512(slo, shi));
            sL = _mm512_xor_si512(slo, _mm512_bslli_epi128(smid, 8));
            sH = _mm512_xor_si512(shi, _mm512_bsrli_epi128(smid, 8));
            l256 = _mm256_xor_si256(_mm512_castsi512_si256(sL),
                                    _mm512_extracti64x4_epi64(sL, 1));
            h256 = _mm256_xor_si256(_mm512_castsi512_si256(sH),
                                    _mm512_extracti64x4_epi64(sH, 1));
            l128 = _mm_xor_si128(_mm256_castsi256_si128(l256),
                                 _mm256_extracti128_si256(l256, 1));
            h128 = _mm_xor_si128(_mm256_castsi256_si128(h256),
                                 _mm256_extracti128_si256(h256, 1));
            acc = tpc_f128_reduce_xmm(l128, h128);
        }
        {
            const __m128i vr =
                _mm_set_epi64x((long long)r.hi, (long long)r.lo);
            while (g > 0U) {
                __m128i vg;
                g--;
                vg = _mm_loadu_si128(
                    (const __m128i *)(const void *)(v + g));
                acc = tpc_f128_mul_xmm(_mm_xor_si128(acc, vg), vr);
            }
        }
        {
            tpc_gf_t out;
            out.lo = (uint64_t)_mm_cvtsi128_si64(acc);
            out.hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(acc, 8));
            return out;
        }
    }
#elif defined(TPC_GF_HAVE_CLMUL)
    if (cnt >= 8U) {
        __m128i rv[8];
        __m128i rx[8];
        __m128i acc = _mm_setzero_si128();
        size_t g = cnt;
        unsigned int i;
        rv[0] = _mm_set_epi64x((long long)r.hi, (long long)r.lo);
        for (i = 1U; i < 8U; i++) {
            rv[i] = tpc_f128_mul_xmm(rv[i - 1U], rv[0]);
        }
        for (i = 0U; i < 8U; i++) {
            rx[i] = _mm_xor_si128(rv[i], _mm_srli_si128(rv[i], 8));
        }
        while (g >= 8U) {
            __m128i slo = _mm_setzero_si128();
            __m128i shi = _mm_setzero_si128();
            __m128i smid = _mm_setzero_si128();
            g -= 8U;
            for (i = 0U; i < 8U; i++) {
                __m128i vi = _mm_loadu_si128(
                    (const __m128i *)(const void *)(v + g + i));
                __m128i ai;
                if (i == 7U) {
                    vi = _mm_xor_si128(vi, acc);
                }
                ai = _mm_xor_si128(vi, _mm_srli_si128(vi, 8));
                slo = _mm_xor_si128(slo,
                                    _mm_clmulepi64_si128(vi, rv[i], 0x00));
                shi = _mm_xor_si128(shi,
                                    _mm_clmulepi64_si128(vi, rv[i], 0x11));
                smid = _mm_xor_si128(
                    smid, _mm_clmulepi64_si128(ai, rx[i], 0x00));
            }
            smid = _mm_xor_si128(smid, _mm_xor_si128(slo, shi));
            acc = tpc_f128_reduce_xmm(
                _mm_xor_si128(slo, _mm_slli_si128(smid, 8)),
                _mm_xor_si128(shi, _mm_srli_si128(smid, 8)));
        }
        while (g > 0U) {
            __m128i vg;
            g--;
            vg = _mm_loadu_si128((const __m128i *)(const void *)(v + g));
            acc = tpc_f128_mul_xmm(_mm_xor_si128(acc, vg), rv[0]);
        }
        {
            tpc_gf_t out;
            out.lo = (uint64_t)_mm_cvtsi128_si64(acc);
            out.hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(acc, 8));
            return out;
        }
    }
#elif defined(TPC_GF_HAVE_PMULL)
    if (cnt >= 8U) {
        uint64x2_t rv_u[8];
        poly64x2_t rv[8];
        poly64x2_t rx[8];
        uint64x2_t acc = vdupq_n_u64(0ULL);
        size_t g = cnt;
        unsigned int i;
        rv_u[0] = tpc_gf_to_neon(r);
        for (i = 1U; i < 8U; i++) {
            rv_u[i] = tpc_f128_mul_neon(rv_u[i - 1U], rv_u[0]);
        }
        for (i = 0U; i < 8U; i++) {
            rv[i] = vreinterpretq_p64_u64(rv_u[i]);
            rx[i] = vreinterpretq_p64_u64(
                veorq_u64(rv_u[i], vextq_u64(rv_u[i], rv_u[i], 1)));
        }
        while (g >= 8U) {
            uint64x2_t slo0 = vdupq_n_u64(0ULL);
            uint64x2_t slo1 = vdupq_n_u64(0ULL);
            uint64x2_t shi0 = vdupq_n_u64(0ULL);
            uint64x2_t shi1 = vdupq_n_u64(0ULL);
            uint64x2_t smid0 = vdupq_n_u64(0ULL);
            uint64x2_t smid1 = vdupq_n_u64(0ULL);
            g -= 8U;
            for (i = 0U; i < 8U; i += 2U) {
                uint64x2_t v0 = tpc_gf_load_neon(v + g + i);
                uint64x2_t v1 = tpc_gf_load_neon(v + g + i + 1U);
                poly64x2_t p0;
                poly64x2_t p1;
                poly64x2_t a0;
                poly64x2_t a1;
                if (i == 6U) {
                    v1 = veorq_u64(v1, acc);
                }
                p0 = vreinterpretq_p64_u64(v0);
                p1 = vreinterpretq_p64_u64(v1);
                a0 = vreinterpretq_p64_u64(
                    veorq_u64(v0, vextq_u64(v0, v0, 1)));
                a1 = vreinterpretq_p64_u64(
                    veorq_u64(v1, vextq_u64(v1, v1, 1)));
                slo0 = veorq_u64(slo0, vreinterpretq_u64_p128(vmull_p64(
                                           vgetq_lane_p64(p0, 0),
                                           vgetq_lane_p64(rv[i], 0))));
                slo1 =
                    veorq_u64(slo1, vreinterpretq_u64_p128(vmull_p64(
                                        vgetq_lane_p64(p1, 0),
                                        vgetq_lane_p64(rv[i + 1U], 0))));
                shi0 = veorq_u64(shi0, vreinterpretq_u64_p128(
                                           vmull_high_p64(p0, rv[i])));
                shi1 =
                    veorq_u64(shi1, vreinterpretq_u64_p128(
                                        vmull_high_p64(p1, rv[i + 1U])));
                smid0 = veorq_u64(smid0, vreinterpretq_u64_p128(vmull_p64(
                                             vgetq_lane_p64(a0, 0),
                                             vgetq_lane_p64(rx[i], 0))));
                smid1 =
                    veorq_u64(smid1, vreinterpretq_u64_p128(vmull_p64(
                                         vgetq_lane_p64(a1, 0),
                                         vgetq_lane_p64(rx[i + 1U], 0))));
            }
            {
                const uint64x2_t z = vdupq_n_u64(0ULL);
                const uint64x2_t slo = veorq_u64(slo0, slo1);
                const uint64x2_t shi = veorq_u64(shi0, shi1);
                const uint64x2_t smid = veorq_u64(veorq_u64(smid0, smid1),
                                                  veorq_u64(slo, shi));
                acc = tpc_f128_reduce_neon(
                    veorq_u64(slo, vextq_u64(z, smid, 1)),
                    veorq_u64(shi, vextq_u64(smid, z, 1)));
            }
        }
        while (g > 0U) {
            g--;
            acc = tpc_f128_mul_neon(
                veorq_u64(acc, tpc_gf_load_neon(v + g)), rv_u[0]);
        }
        return tpc_gf_from_neon(acc);
    }
#endif
    {
        tpc_gf_t acc;
        size_t g;
        acc.lo = acc.hi = 0U;
        for (g = cnt; g-- > 0U;) {
            acc = tpc_f128_mul(tpc_gf_xor(acc, v[g]), r);
        }
        return acc;
    }
}

#ifdef __cplusplus
}
#endif

#endif /* TPC_OFFLINE_GF_H */
