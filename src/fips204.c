/*
 * FIPS 204 building blocks for the two-party signing protocol.
 */

#include "fips204.h"

#include <string.h>

#if defined(__AVX512BW__) || defined(__AVX2__)
#    include <immintrin.h>
#elif defined(__aarch64__) && defined(__ARM_NEON)
#    include <arm_neon.h>
#endif

#include "bshare.h"
#include "prg.h"

#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET

#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET

#define SHAKE256_RATE 136U

void tpc_fips_h2(uint8_t *out, size_t outlen, const uint8_t *a,
                 size_t alen, const uint8_t *b, size_t blen)
{
    tpc_shake256_t st;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, a, alen);
    tpc_shake256_absorb(&st, b, blen);
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, outlen);
    tpc_shake256_release(&st);
}

void tpc_fips_sample_in_ball(tpc_chal_t *c, const tpc_params_t *p,
                             const uint8_t *ctilde)
{
    tpc_shake256_t st;
    uint8_t buf[SHAKE256_RATE];
    size_t pos;
    uint64_t signs = 0ULL;
    int8_t coef[TPC_N];
    size_t i;
    size_t w = 0U;

    memset(coef, 0, sizeof(coef));
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, ctilde, p->ctilde_bytes);
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, buf, sizeof(buf));
    for (i = 0U; i < 8U; i++) {
        signs |= (uint64_t)buf[i] << (8U * i);
    }
    pos = 8U;
    for (i = TPC_N - p->tau; i < TPC_N; i++) {
        size_t j;
        do {
            if (pos >= sizeof(buf)) {
                tpc_shake256_squeeze(&st, buf, sizeof(buf));
                pos = 0U;
            }
            j = buf[pos++];
        } while (j > i);
        coef[i] = coef[j];
        coef[j] = (int8_t)(1 - 2 * (int)(signs & 1U));
        signs >>= 1;
    }
    tpc_shake256_release(&st);

    for (i = 0U; i < TPC_N; i++) {
        if (coef[i] != 0) {
            c->pos[w] = (uint16_t)i;
            c->sgn[w] = coef[i];
            w++;
        }
    }
    c->w = w;
}

void tpc_chal_mul_i32(int32_t *out, const tpc_chal_t *c, const int32_t *in)
{
    size_t t;
    size_t m;
    memset(out, 0, TPC_N * sizeof(int32_t));
    for (t = 0U; t < c->w; t++) {
        size_t s = c->pos[t];
        int32_t g = c->sgn[t];
        for (m = 0U; m < TPC_N - s; m++) {
            out[m + s] += g * in[m];
        }
        for (m = TPC_N - s; m < TPC_N; m++) {
            out[m + s - TPC_N] -= g * in[m];
        }
    }
}

#ifdef TPC_USE_ASM
typedef struct {
    uint16_t *acc;
    const uint16_t *in;
    uint16_t *in2;
    size_t tot;
    const uint16_t *const *ptr_add;
    size_t n_add;
    const uint16_t *const *ptr_sub;
    size_t n_sub;
} tpc_chal_u16_args_t;

#    if defined(__x86_64__) && defined(__AVX512F__) && \
        defined(__AVX512BW__)
extern void tpc_chal_mul_acc_u16_avx512_asm(
    const tpc_chal_u16_args_t *args);
#    elif defined(__x86_64__) && defined(__AVX2__)
extern void tpc_chal_mul_acc_u16_avx2_asm(const tpc_chal_u16_args_t *args);
#    elif defined(__aarch64__) && defined(__ARM_NEON)
extern void tpc_chal_mul_acc_u16_neon_asm(const tpc_chal_u16_args_t *args);
#    endif
#endif

void tpc_chal_mul_acc_u16(uint16_t *acc, const tpc_chal_t *c,
                          const uint16_t *in, size_t width, int sgn)
{
    size_t tot = TPC_N * width;
    size_t off_add[TPC_MAX_TAU];
    size_t off_sub[TPC_MAX_TAU];
    size_t n_add = 0U;
    size_t n_sub = 0U;
    size_t t;
    size_t x;

    if (width == 0U || c->w == 0U) {
        return;
    }

    if (width <= TPC_GR_DEG) {
        /*
         * Negacyclic doubled input buffer: in2[0..tot-1] = -in,
         * in2[tot..2*tot-1] = +in. Then (X^pos * in)[x] = in2[off + x]
         * contiguously for all x in [0, tot), eliminating the wrap split.
         */
        _Alignas(64) uint16_t in2[2U * TPC_N * TPC_GR_DEG];
#if defined(TPC_USE_ASM) &&                               \
    ((defined(__x86_64__) &&                              \
      ((defined(__AVX512F__) && defined(__AVX512BW__)) || \
       defined(__AVX2__))) ||                             \
     (defined(__aarch64__) && defined(__ARM_NEON)))
        const uint16_t *ptr_add[TPC_MAX_TAU];
        const uint16_t *ptr_sub[TPC_MAX_TAU];
        tpc_chal_u16_args_t args;
        (void)off_add;
        (void)off_sub;
        (void)x;
        for (t = 0U; t < c->w; t++) {
            size_t off = (TPC_N - (size_t)c->pos[t]) * width;
            if ((c->sgn[t] * sgn) > 0) {
                ptr_add[n_add++] = in2 + off;
            } else {
                ptr_sub[n_sub++] = in2 + off;
            }
        }
        args.acc = acc;
        args.in = in;
        args.in2 = in2;
        args.tot = tot;
        args.ptr_add = ptr_add;
        args.n_add = n_add;
        args.ptr_sub = ptr_sub;
        args.n_sub = n_sub;
#    if defined(__x86_64__) && defined(__AVX512F__) && \
        defined(__AVX512BW__)
        tpc_chal_mul_acc_u16_avx512_asm(&args);
#    elif defined(__x86_64__) && defined(__AVX2__)
        tpc_chal_mul_acc_u16_avx2_asm(&args);
#    elif defined(__aarch64__) && defined(__ARM_NEON)
        tpc_chal_mul_acc_u16_neon_asm(&args);
#    endif
        return;
#else
        for (t = 0U; t < c->w; t++) {
            size_t off = (TPC_N - (size_t)c->pos[t]) * width;
            if ((c->sgn[t] * sgn) > 0) {
                off_add[n_add++] = off;
            } else {
                off_sub[n_sub++] = off;
            }
        }
#    if defined(__AVX512BW__)
        __m512i z = _mm512_setzero_si512();
        for (x = 0U; x < tot; x += 32U) {
            __m512i v = _mm512_loadu_si512((const void *)(in + x));
            _mm512_store_si512((void *)(in2 + x), _mm512_sub_epi16(z, v));
            _mm512_store_si512((void *)(in2 + tot + x), v);
        }
        for (x = 0U; x < tot; x += 128U) {
            __m512i a0 = _mm512_loadu_si512((const void *)(acc + x));
            __m512i a1 = _mm512_loadu_si512((const void *)(acc + x + 32U));
            __m512i a2 = _mm512_loadu_si512((const void *)(acc + x + 64U));
            __m512i a3 = _mm512_loadu_si512((const void *)(acc + x + 96U));
            for (t = 0U; t < n_add; t++) {
                const uint16_t *s = in2 + off_add[t] + x;
                a0 = _mm512_add_epi16(a0,
                                      _mm512_loadu_si512((const void *)s));
                a1 = _mm512_add_epi16(
                    a1, _mm512_loadu_si512((const void *)(s + 32U)));
                a2 = _mm512_add_epi16(
                    a2, _mm512_loadu_si512((const void *)(s + 64U)));
                a3 = _mm512_add_epi16(
                    a3, _mm512_loadu_si512((const void *)(s + 96U)));
            }
            for (t = 0U; t < n_sub; t++) {
                const uint16_t *s = in2 + off_sub[t] + x;
                a0 = _mm512_sub_epi16(a0,
                                      _mm512_loadu_si512((const void *)s));
                a1 = _mm512_sub_epi16(
                    a1, _mm512_loadu_si512((const void *)(s + 32U)));
                a2 = _mm512_sub_epi16(
                    a2, _mm512_loadu_si512((const void *)(s + 64U)));
                a3 = _mm512_sub_epi16(
                    a3, _mm512_loadu_si512((const void *)(s + 96U)));
            }
            _mm512_storeu_si512((void *)(acc + x), a0);
            _mm512_storeu_si512((void *)(acc + x + 32U), a1);
            _mm512_storeu_si512((void *)(acc + x + 64U), a2);
            _mm512_storeu_si512((void *)(acc + x + 96U), a3);
        }
#    elif defined(__AVX2__)
        __m256i z = _mm256_setzero_si256();
        for (x = 0U; x < tot; x += 16U) {
            __m256i v = _mm256_loadu_si256(
                (const __m256i *)(const void *)(in + x));
            _mm256_store_si256((__m256i *)(void *)(in2 + x),
                               _mm256_sub_epi16(z, v));
            _mm256_store_si256((__m256i *)(void *)(in2 + tot + x), v);
        }
        for (x = 0U; x < tot; x += 64U) {
            __m256i a0 = _mm256_loadu_si256(
                (const __m256i *)(const void *)(acc + x));
            __m256i a1 = _mm256_loadu_si256(
                (const __m256i *)(const void *)(acc + x + 16U));
            __m256i a2 = _mm256_loadu_si256(
                (const __m256i *)(const void *)(acc + x + 32U));
            __m256i a3 = _mm256_loadu_si256(
                (const __m256i *)(const void *)(acc + x + 48U));
            for (t = 0U; t < n_add; t++) {
                const uint16_t *s = in2 + off_add[t] + x;
                a0 = _mm256_add_epi16(
                    a0,
                    _mm256_loadu_si256((const __m256i *)(const void *)s));
                a1 = _mm256_add_epi16(
                    a1, _mm256_loadu_si256(
                            (const __m256i *)(const void *)(s + 16U)));
                a2 = _mm256_add_epi16(
                    a2, _mm256_loadu_si256(
                            (const __m256i *)(const void *)(s + 32U)));
                a3 = _mm256_add_epi16(
                    a3, _mm256_loadu_si256(
                            (const __m256i *)(const void *)(s + 48U)));
            }
            for (t = 0U; t < n_sub; t++) {
                const uint16_t *s = in2 + off_sub[t] + x;
                a0 = _mm256_sub_epi16(
                    a0,
                    _mm256_loadu_si256((const __m256i *)(const void *)s));
                a1 = _mm256_sub_epi16(
                    a1, _mm256_loadu_si256(
                            (const __m256i *)(const void *)(s + 16U)));
                a2 = _mm256_sub_epi16(
                    a2, _mm256_loadu_si256(
                            (const __m256i *)(const void *)(s + 32U)));
                a3 = _mm256_sub_epi16(
                    a3, _mm256_loadu_si256(
                            (const __m256i *)(const void *)(s + 48U)));
            }
            _mm256_storeu_si256((__m256i *)(void *)(acc + x), a0);
            _mm256_storeu_si256((__m256i *)(void *)(acc + x + 16U), a1);
            _mm256_storeu_si256((__m256i *)(void *)(acc + x + 32U), a2);
            _mm256_storeu_si256((__m256i *)(void *)(acc + x + 48U), a3);
        }
#    elif defined(__aarch64__) && defined(__ARM_NEON)
        for (x = 0U; x < tot; x += 32U) {
            const uint16x8_t v0 = vld1q_u16(in + x);
            const uint16x8_t v1 = vld1q_u16(in + x + 8U);
            const uint16x8_t v2 = vld1q_u16(in + x + 16U);
            const uint16x8_t v3 = vld1q_u16(in + x + 24U);
            vst1q_u16(in2 + x, vreinterpretq_u16_s16(
                                   vnegq_s16(vreinterpretq_s16_u16(v0))));
            vst1q_u16(in2 + x + 8U, vreinterpretq_u16_s16(vnegq_s16(
                                        vreinterpretq_s16_u16(v1))));
            vst1q_u16(in2 + x + 16U, vreinterpretq_u16_s16(vnegq_s16(
                                         vreinterpretq_s16_u16(v2))));
            vst1q_u16(in2 + x + 24U, vreinterpretq_u16_s16(vnegq_s16(
                                         vreinterpretq_s16_u16(v3))));
            vst1q_u16(in2 + tot + x, v0);
            vst1q_u16(in2 + tot + x + 8U, v1);
            vst1q_u16(in2 + tot + x + 16U, v2);
            vst1q_u16(in2 + tot + x + 24U, v3);
        }
        for (x = 0U; x < tot; x += 64U) {
            uint16x8_t a0 = vld1q_u16(acc + x);
            uint16x8_t a1 = vld1q_u16(acc + x + 8U);
            uint16x8_t a2 = vld1q_u16(acc + x + 16U);
            uint16x8_t a3 = vld1q_u16(acc + x + 24U);
            uint16x8_t a4 = vld1q_u16(acc + x + 32U);
            uint16x8_t a5 = vld1q_u16(acc + x + 40U);
            uint16x8_t a6 = vld1q_u16(acc + x + 48U);
            uint16x8_t a7 = vld1q_u16(acc + x + 56U);
            for (t = 0U; t < n_add; t++) {
                const uint16_t *s = in2 + off_add[t] + x;
                a0 = vaddq_u16(a0, vld1q_u16(s));
                a1 = vaddq_u16(a1, vld1q_u16(s + 8U));
                a2 = vaddq_u16(a2, vld1q_u16(s + 16U));
                a3 = vaddq_u16(a3, vld1q_u16(s + 24U));
                a4 = vaddq_u16(a4, vld1q_u16(s + 32U));
                a5 = vaddq_u16(a5, vld1q_u16(s + 40U));
                a6 = vaddq_u16(a6, vld1q_u16(s + 48U));
                a7 = vaddq_u16(a7, vld1q_u16(s + 56U));
            }
            for (t = 0U; t < n_sub; t++) {
                const uint16_t *s = in2 + off_sub[t] + x;
                a0 = vsubq_u16(a0, vld1q_u16(s));
                a1 = vsubq_u16(a1, vld1q_u16(s + 8U));
                a2 = vsubq_u16(a2, vld1q_u16(s + 16U));
                a3 = vsubq_u16(a3, vld1q_u16(s + 24U));
                a4 = vsubq_u16(a4, vld1q_u16(s + 32U));
                a5 = vsubq_u16(a5, vld1q_u16(s + 40U));
                a6 = vsubq_u16(a6, vld1q_u16(s + 48U));
                a7 = vsubq_u16(a7, vld1q_u16(s + 56U));
            }
            vst1q_u16(acc + x, a0);
            vst1q_u16(acc + x + 8U, a1);
            vst1q_u16(acc + x + 16U, a2);
            vst1q_u16(acc + x + 24U, a3);
            vst1q_u16(acc + x + 32U, a4);
            vst1q_u16(acc + x + 40U, a5);
            vst1q_u16(acc + x + 48U, a6);
            vst1q_u16(acc + x + 56U, a7);
        }
#    else
        for (x = 0U; x < tot; x++) {
            uint16_t v = in[x];
            in2[x] = (uint16_t)(0U - v);
            in2[tot + x] = v;
        }
        for (x = 0U; x < tot; x += 32U) {
            uint16_t tmp[32];
            size_t i;
            for (i = 0U; i < 32U; i++) {
                tmp[i] = acc[x + i];
            }
            for (t = 0U; t < n_add; t++) {
                const uint16_t *s = in2 + off_add[t] + x;
                for (i = 0U; i < 32U; i++) {
                    tmp[i] = (uint16_t)(tmp[i] + s[i]);
                }
            }
            for (t = 0U; t < n_sub; t++) {
                const uint16_t *s = in2 + off_sub[t] + x;
                for (i = 0U; i < 32U; i++) {
                    tmp[i] = (uint16_t)(tmp[i] - s[i]);
                }
            }
            for (i = 0U; i < 32U; i++) {
                acc[x + i] = tmp[i];
            }
        }
#    endif
#endif
        return;
    }

    for (t = 0U; t < c->w; t++) {
        size_t s = c->pos[t] * width;
        int add = (c->sgn[t] * sgn) > 0;
        uint16_t *hi = acc + s;
        const uint16_t *wrap = in + (tot - s);
        if (add) {
            for (x = 0U; x < tot - s; x++) {
                hi[x] = (uint16_t)(hi[x] + in[x]);
            }
            for (x = 0U; x < s; x++) {
                acc[x] = (uint16_t)(acc[x] - wrap[x]);
            }
        } else {
            for (x = 0U; x < tot - s; x++) {
                hi[x] = (uint16_t)(hi[x] - in[x]);
            }
            for (x = 0U; x < s; x++) {
                acc[x] = (uint16_t)(acc[x] + wrap[x]);
            }
        }
    }
}

void tpc_fips_decompose(int32_t r, int32_t gamma2, int32_t *r1,
                        int32_t *r0)
{
    int32_t a = r % (2 * gamma2);
    if (a > gamma2) {
        a -= 2 * gamma2;
    }
    if (r - a == TPC_Q - 1) {
        *r1 = 0;
        *r0 = a - 1;
    } else {
        *r1 = (r - a) / (2 * gamma2);
        *r0 = a;
    }
}

int32_t tpc_fips_highbits(int32_t r, int32_t gamma2)
{
    int32_t r1;
    int32_t r0;
    tpc_fips_decompose(r, gamma2, &r1, &r0);
    return r1;
}

int tpc_fips_make_hint(int32_t z, int32_t r, int32_t gamma2)
{
    return tpc_fips_highbits(r, gamma2) !=
           tpc_fips_highbits(tpc_add_mod(r, z), gamma2);
}

void tpc_fips_w1_encode(uint8_t *out, const int32_t *w1,
                        const tpc_params_t *p)
{
    uint32_t tmp[TPC_MAX_K * TPC_N];
    size_t i;
    size_t cnt = p->k * TPC_N;
    for (i = 0U; i < cnt; i++) {
        tmp[i] = (uint32_t)w1[i];
    }
    tpc_pack_bits(out, tmp, cnt, p->w1_bits);
}

int tpc_fips_sig_encode(uint8_t *sig, const uint8_t *ctilde,
                        const int32_t *z, const uint8_t *h,
                        const tpc_params_t *p)
{
    uint32_t tmp[TPC_MAX_L * TPC_N];
    size_t i;
    size_t j;
    size_t idx = 0U;
    size_t cnt = p->l * TPC_N;
    uint8_t *hp;

    memcpy(sig, ctilde, p->ctilde_bytes);
    for (i = 0U; i < cnt; i++) {
        tmp[i] = (uint32_t)(p->gamma1 - z[i]);
    }
    tpc_pack_bits(sig + p->ctilde_bytes, tmp, cnt, p->z_bits);
    hp = sig + p->ctilde_bytes + p->l * p->polyz_packed_bytes;
    memset(hp, 0, p->omega + p->k);
    for (i = 0U; i < p->k; i++) {
        for (j = 0U; j < TPC_N; j++) {
            if (h[i * TPC_N + j]) {
                if (idx >= p->omega) {
                    return -1;
                }
                hp[idx++] = (uint8_t)j;
            }
        }
        hp[p->omega + i] = (uint8_t)idx;
    }
    return 0;
}

void tpc_fips_sig_decode_z(int32_t *z, const uint8_t *sig,
                           const tpc_params_t *p)
{
    uint32_t tmp[TPC_MAX_L * TPC_N];
    size_t i;
    size_t cnt = p->l * TPC_N;
    tpc_unpack_bits(tmp, sig + p->ctilde_bytes, cnt, p->z_bits);
    for (i = 0U; i < cnt; i++) {
        z[i] = p->gamma1 - (int32_t)tmp[i];
    }
}

void tpc_fips_sk_decode(uint8_t rho[32], uint8_t tr[64], int32_t *s1,
                        int32_t *s2, int32_t *t0, const uint8_t *sk,
                        const tpc_params_t *p)
{
    uint32_t tmp[TPC_MAX_K * TPC_N];
    unsigned int eb = (p->eta == 2) ? 3U : 4U;
    size_t i;
    const uint8_t *q = sk;

    memcpy(rho, q, 32);
    /* rho and the signing seed K */
    q += 64;
    memcpy(tr, q, 64);
    q += 64;
    tpc_unpack_bits(tmp, q, p->l * TPC_N, eb);
    for (i = 0U; i < p->l * TPC_N; i++) {
        s1[i] = p->eta - (int32_t)tmp[i];
    }
    q += p->l * p->polyeta_packed_bytes;
    tpc_unpack_bits(tmp, q, p->k * TPC_N, eb);
    for (i = 0U; i < p->k * TPC_N; i++) {
        s2[i] = p->eta - (int32_t)tmp[i];
    }
    q += p->k * p->polyeta_packed_bytes;
    tpc_unpack_bits(tmp, q, p->k * TPC_N, TPC_MLDSA_D);
    for (i = 0U; i < p->k * TPC_N; i++) {
        t0[i] = (1 << (TPC_MLDSA_D - 1U)) - (int32_t)tmp[i];
    }
}

void tpc_fips_pk_decode(uint8_t rho[32], int32_t *t1, const uint8_t *pk,
                        const tpc_params_t *p)
{
    uint32_t tmp[TPC_MAX_K * TPC_N];
    size_t i;
    memcpy(rho, pk, 32);
    tpc_unpack_bits(tmp, pk + 32, p->k * TPC_N, 10U);
    for (i = 0U; i < p->k * TPC_N; i++) {
        t1[i] = (int32_t)tmp[i];
    }
}

void tpc_fips_expand_a(tpc_poly_t *a_ntt, const uint8_t rho[32],
                       const tpc_params_t *p)
{
    size_t r;
    size_t s;
    for (r = 0U; r < p->k; r++) {
        for (s = 0U; s < p->l; s++) {
            tpc_poly_uniform_ntt(&a_ntt[r * p->l + s], rho, (uint8_t)r,
                                 (uint8_t)s);
        }
    }
}

void tpc_fips_matvec(int32_t *out, const tpc_poly_t *a_ntt,
                     const int32_t *in, const tpc_params_t *p)
{
    tpc_poly_t v[TPC_MAX_L];
    tpc_poly_t acc;
    size_t r;
    size_t s;
    size_t m;
    for (s = 0U; s < p->l; s++) {
        for (m = 0U; m < TPC_N; m++) {
            v[s].coeffs[m] = tpc_mod_q((int64_t)in[s * TPC_N + m]);
        }
        tpc_poly_ntt(&v[s]);
    }
    for (r = 0U; r < p->k; r++) {
        tpc_poly_zero(&acc);
        for (s = 0U; s < p->l; s++) {
            tpc_poly_mac_ntt(&acc, &a_ntt[r * p->l + s], &v[s]);
        }
        tpc_poly_invntt_tomont(&acc);
        for (m = 0U; m < TPC_N; m++) {
            out[r * TPC_N + m] = tpc_mod_q((int64_t)acc.coeffs[m]);
        }
    }
}

int tpc_fips_keypair(const tpc_params_t *p, uint8_t *pk, uint8_t *sk,
                     const uint8_t seed[32])
{
    switch (p->level) {
        case TPC_LEVEL_44:
            return PQCP_MLDSA_NATIVE_MLDSA44_keypair_internal(pk, sk,
                                                              seed);
        case TPC_LEVEL_65:
            return PQCP_MLDSA_NATIVE_MLDSA65_keypair_internal(pk, sk,
                                                              seed);
        case TPC_LEVEL_87:
            return PQCP_MLDSA_NATIVE_MLDSA87_keypair_internal(pk, sk,
                                                              seed);
        default:
            return -1;
    }
}

int tpc_fips_verify(const tpc_params_t *p, const uint8_t *sig,
                    const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                    size_t ctxlen, const uint8_t *pk)
{
    int rc;
    switch (p->level) {
        case TPC_LEVEL_44:
            rc = PQCP_MLDSA_NATIVE_MLDSA44_verify(sig, msg, msglen, ctx,
                                                  ctxlen, pk);
            break;
        case TPC_LEVEL_65:
            rc = PQCP_MLDSA_NATIVE_MLDSA65_verify(sig, msg, msglen, ctx,
                                                  ctxlen, pk);
            break;
        case TPC_LEVEL_87:
            rc = PQCP_MLDSA_NATIVE_MLDSA87_verify(sig, msg, msglen, ctx,
                                                  ctxlen, pk);
            break;
        default:
            return 0;
    }
    return rc == 0;
}
