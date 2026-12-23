/*
 * SHAKE128/SHAKE256 and seeded PRG wrapper backed by mldsa-native's FIPS
 * 202.
 */

#include "prg.h"

#include <stddef.h>
#include <string.h>

#if defined(__AVX512F__) && defined(__x86_64__)
#    include <immintrin.h>
#    define TPC_PRG_HAVE_AVX512 1
#endif

#include "fips202/fips202.h"
#include "fips202/fips202x4.h"
#include "fips202/keccakf1600.h"
#include "params.h"

_Static_assert(sizeof(tpc_shake128_t) == sizeof(mld_shake128ctx),
               "tpc_shake128_t layout must match mld_shake128ctx");
_Static_assert(sizeof(tpc_shake256_t) == sizeof(mld_shake256ctx),
               "tpc_shake256_t layout must match mld_shake256ctx");
_Static_assert(offsetof(tpc_shake128_t, pos) ==
                   offsetof(mld_shake128ctx, pos),
               "tpc_shake128_t pos offset mismatch");
_Static_assert(offsetof(tpc_shake256_t, pos) ==
                   offsetof(mld_shake256ctx, pos),
               "tpc_shake256_t pos offset mismatch");
_Static_assert(sizeof(((tpc_shake256x4_t *)0)->s) ==
                   sizeof(((mld_shake256x4ctx *)0)->ctx),
               "tpc_shake256x4_t state size must match mld_shake256x4ctx");

static void copy_to_mld128(mld_shake128ctx *dst, const tpc_shake128_t *src)
{
    memcpy(dst->s, src->s, sizeof(dst->s));
    dst->pos = src->pos;
}

static void copy_from_mld128(tpc_shake128_t *dst,
                             const mld_shake128ctx *src)
{
    memcpy(dst->s, src->s, sizeof(dst->s));
    dst->pos = src->pos;
}

static void copy_to_mld256(mld_shake256ctx *dst, const tpc_shake256_t *src)
{
    memcpy(dst->s, src->s, sizeof(dst->s));
    dst->pos = src->pos;
}

static void copy_from_mld256(tpc_shake256_t *dst,
                             const mld_shake256ctx *src)
{
    memcpy(dst->s, src->s, sizeof(dst->s));
    dst->pos = src->pos;
}

void tpc_shake128_init(tpc_shake128_t *ctx)
{
    mld_shake128ctx st;
    mld_shake128_init(&st);
    copy_from_mld128(ctx, &st);
}

void tpc_shake128_absorb(tpc_shake128_t *ctx, const uint8_t *in,
                         size_t inlen)
{
    mld_shake128ctx st;
    copy_to_mld128(&st, ctx);
    if (inlen > 0U) {
        mld_shake128_absorb(&st, in, inlen);
    }
    copy_from_mld128(ctx, &st);
}

void tpc_shake128_finalize(tpc_shake128_t *ctx)
{
    mld_shake128ctx st;
    copy_to_mld128(&st, ctx);
    mld_shake128_finalize(&st);
    copy_from_mld128(ctx, &st);
}

void tpc_shake128_squeeze(tpc_shake128_t *ctx, uint8_t *out, size_t outlen)
{
    mld_shake128ctx st;
    copy_to_mld128(&st, ctx);
    if (outlen > 0U) {
        mld_shake128_squeeze(out, outlen, &st);
    }
    copy_from_mld128(ctx, &st);
}

void tpc_shake128_release(tpc_shake128_t *ctx)
{
    mld_shake128ctx st;
    copy_to_mld128(&st, ctx);
    mld_shake128_release(&st);
    memset(ctx, 0, sizeof(*ctx));
}

void tpc_shake256_init(tpc_shake256_t *ctx)
{
    mld_shake256ctx st;
    mld_shake256_init(&st);
    copy_from_mld256(ctx, &st);
}

void tpc_shake256_absorb(tpc_shake256_t *ctx, const uint8_t *in,
                         size_t inlen)
{
    mld_shake256ctx st;
    copy_to_mld256(&st, ctx);
    if (inlen > 0U) {
        mld_shake256_absorb(&st, in, inlen);
    }
    copy_from_mld256(ctx, &st);
}

void tpc_shake256_finalize(tpc_shake256_t *ctx)
{
    mld_shake256ctx st;
    copy_to_mld256(&st, ctx);
    mld_shake256_finalize(&st);
    copy_from_mld256(ctx, &st);
}

void tpc_shake256_squeeze(tpc_shake256_t *ctx, uint8_t *out, size_t outlen)
{
    mld_shake256ctx st;
    copy_to_mld256(&st, ctx);
    if (outlen > 0U) {
        mld_shake256_squeeze(out, outlen, &st);
    }
    copy_from_mld256(ctx, &st);
}

void tpc_shake256_release(tpc_shake256_t *ctx)
{
    mld_shake256ctx st;
    copy_to_mld256(&st, ctx);
    mld_shake256_release(&st);
    memset(ctx, 0, sizeof(*ctx));
}

void tpc_shake128(uint8_t *out, size_t outlen, const uint8_t *in,
                  size_t inlen)
{
    mld_shake128ctx st;
    mld_shake128_init(&st);
    if (inlen > 0U) {
        mld_shake128_absorb(&st, in, inlen);
    }
    mld_shake128_finalize(&st);
    if (outlen > 0U) {
        mld_shake128_squeeze(out, outlen, &st);
    }
    mld_shake128_release(&st);
}

void tpc_shake256(uint8_t *out, size_t outlen, const uint8_t *in,
                  size_t inlen)
{
    mld_shake256ctx st;
    mld_shake256_init(&st);
    if (inlen > 0U) {
        mld_shake256_absorb(&st, in, inlen);
    }
    mld_shake256_finalize(&st);
    if (outlen > 0U) {
        mld_shake256_squeeze(out, outlen, &st);
    }
    mld_shake256_release(&st);
}

void tpc_prg_init(tpc_prg_t *prg, const uint8_t seed[TPC_PRG_SEED_BYTES],
                  uint64_t domain_sep)
{
    uint8_t dom[8];
    size_t i;
    for (i = 0U; i < 8U; i++) {
        dom[i] = (uint8_t)((domain_sep >> (8U * i)) & 0xFFU);
    }
    tpc_shake256_init(&prg->xof);
    tpc_shake256_absorb(&prg->xof, seed, TPC_PRG_SEED_BYTES);
    tpc_shake256_absorb(&prg->xof, dom, sizeof(dom));
    tpc_shake256_finalize(&prg->xof);
}

void tpc_prg_bytes(tpc_prg_t *prg, uint8_t *out, size_t len)
{
    tpc_shake256_squeeze(&prg->xof, out, len);
}

uint32_t tpc_prg_u32(tpc_prg_t *prg)
{
    uint8_t buf[4];
    tpc_prg_bytes(prg, buf, sizeof(buf));
    return (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) |
           ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
}

uint64_t tpc_prg_u64(tpc_prg_t *prg)
{
    uint8_t buf[8];
    tpc_prg_bytes(prg, buf, sizeof(buf));
    return (uint64_t)buf[0] | ((uint64_t)buf[1] << 8) |
           ((uint64_t)buf[2] << 16) | ((uint64_t)buf[3] << 24) |
           ((uint64_t)buf[4] << 32) | ((uint64_t)buf[5] << 40) |
           ((uint64_t)buf[6] << 48) | ((uint64_t)buf[7] << 56);
}

int32_t tpc_prg_mod_q(tpc_prg_t *prg)
{
    uint8_t buf[3];
    for (;;) {
        uint32_t cand;
        tpc_prg_bytes(prg, buf, sizeof(buf));
        cand = ((uint32_t)buf[0] | ((uint32_t)buf[1] << 8) |
                ((uint32_t)buf[2] << 16)) &
               0x7FFFFFU;
        if (cand < TPC_Q_U32) {
            return (int32_t)cand;
        }
    }
}

void tpc_prg_uniform_vec(tpc_prg_t *prg, int32_t *out, size_t len)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        out[i] = tpc_prg_mod_q(prg);
    }
}

#define EXPAND_BLOCKS 16U
#define EXPAND_CHUNK (EXPAND_BLOCKS * 168U)

void tpc_prg_expand(uint8_t *out, size_t len,
                    const uint8_t seed[TPC_PRG_SEED_BYTES])
{
    if (len == 0U) {
        return;
    }
    if (len <= EXPAND_CHUNK) {
        mld_shake128ctx st;
        uint8_t in[TPC_PRG_SEED_BYTES + 1U];
        memcpy(in, seed, TPC_PRG_SEED_BYTES);
        in[TPC_PRG_SEED_BYTES] = 0U;
        mld_shake128_init(&st);
        mld_shake128_absorb(&st, in, sizeof(in));
        mld_shake128_finalize(&st);
        mld_shake128_squeeze(out, len, &st);
        mld_shake128_release(&st);
        return;
    }
    {
        mld_shake128x4ctx st;
        uint8_t in[4][TPC_PRG_SEED_BYTES + 1U];
        uint8_t buf[4][EXPAND_CHUNK];
        size_t lane;
        for (lane = 0U; lane < 4U; lane++) {
            memcpy(in[lane], seed, TPC_PRG_SEED_BYTES);
            in[lane][TPC_PRG_SEED_BYTES] = (uint8_t)lane;
        }
        mld_shake128x4_init(&st);
        mld_shake128x4_absorb_once(&st, in[0], in[1], in[2], in[3],
                                   sizeof(in[0]));
        while (len > 0U) {
            size_t nblk = EXPAND_BLOCKS;
            if (len <= EXPAND_CHUNK) {
                nblk = (len + TPC_SHAKE128_RATE - 1U) / TPC_SHAKE128_RATE;
            }
            mld_shake128x4_squeezeblocks(buf[0], buf[1], buf[2], buf[3],
                                         nblk, &st);
            for (lane = 0U; lane < 4U && len > 0U; lane++) {
                size_t avail = nblk * TPC_SHAKE128_RATE;
                size_t c = (len < avail) ? len : avail;
                memcpy(out, buf[lane], c);
                out += c;
                len -= c;
            }
        }
        mld_shake128x4_release(&st);
        memset(buf, 0, sizeof(buf));
    }
}

void tpc_prg_expand_mod_q(uint32_t *out, size_t count,
                          const uint8_t seed[TPC_PRG_SEED_BYTES])
{
    mld_shake128x4ctx st;
    uint8_t in[4][TPC_PRG_SEED_BYTES + 1U];
    uint8_t buf[4][168U];
    size_t lane;
    size_t pos = 0U;
    for (lane = 0U; lane < 4U; lane++) {
        memcpy(in[lane], seed, TPC_PRG_SEED_BYTES);
        in[lane][TPC_PRG_SEED_BYTES] = (uint8_t)lane;
    }
    mld_shake128x4_init(&st);
    mld_shake128x4_absorb_once(&st, in[0], in[1], in[2], in[3],
                               sizeof(in[0]));
    while (pos < count) {
        mld_shake128x4_squeezeblocks(buf[0], buf[1], buf[2], buf[3], 1U,
                                     &st);
        for (lane = 0U; lane < 4U && pos < count; lane++) {
            size_t off;
            for (off = 0U; off + 3U <= sizeof(buf[0]) && pos < count;
                 off += 3U) {
                uint32_t cand = ((uint32_t)buf[lane][off] |
                                 ((uint32_t)buf[lane][off + 1U] << 8) |
                                 ((uint32_t)buf[lane][off + 2U] << 16)) &
                                0x7FFFFFU;
                if (cand < TPC_Q_U32) {
                    out[pos++] = cand;
                }
            }
        }
    }
    mld_shake128x4_release(&st);
    memset(buf, 0, sizeof(buf));
}

void tpc_shake256x4_init(tpc_shake256x4_t *ctx)
{
    memset(ctx->s, 0, sizeof(ctx->s));
    ctx->pos = 0U;
}

void tpc_shake256x4_absorb(tpc_shake256x4_t *ctx, const uint8_t *in0,
                           const uint8_t *in1, const uint8_t *in2,
                           const uint8_t *in3, size_t inlen)
{
    unsigned int pos = ctx->pos;
    if (inlen == 0U) {
        return;
    }
    if (pos > 0U) {
        unsigned int take = TPC_SHAKE256_RATE - pos;
        if (inlen < (size_t)take) {
            mld_keccakf1600x4_xor_bytes(ctx->s, in0, in1, in2, in3, pos,
                                        (unsigned int)inlen);
            ctx->pos = pos + (unsigned int)inlen;
            return;
        }
        mld_keccakf1600x4_xor_bytes(ctx->s, in0, in1, in2, in3, pos, take);
        mld_keccakf1600x4_permute(ctx->s);
        in0 += take;
        in1 += take;
        in2 += take;
        in3 += take;
        inlen -= take;
        pos = 0U;
    }
    while (inlen >= TPC_SHAKE256_RATE) {
        mld_keccakf1600x4_xor_bytes(ctx->s, in0, in1, in2, in3, 0U,
                                    TPC_SHAKE256_RATE);
        mld_keccakf1600x4_permute(ctx->s);
        in0 += TPC_SHAKE256_RATE;
        in1 += TPC_SHAKE256_RATE;
        in2 += TPC_SHAKE256_RATE;
        in3 += TPC_SHAKE256_RATE;
        inlen -= TPC_SHAKE256_RATE;
    }
    if (inlen > 0U) {
        mld_keccakf1600x4_xor_bytes(ctx->s, in0, in1, in2, in3, 0U,
                                    (unsigned int)inlen);
        pos = (unsigned int)inlen;
    }
    ctx->pos = pos;
}

void tpc_shake256x4_finalize(tpc_shake256x4_t *ctx)
{
    unsigned int pos = ctx->pos;
    uint8_t p = 0x1FU;
    if (pos == TPC_SHAKE256_RATE - 1U) {
        p = (uint8_t)(p | 0x80U);
        mld_keccakf1600x4_xor_bytes(ctx->s, &p, &p, &p, &p, pos, 1U);
    } else {
        mld_keccakf1600x4_xor_bytes(ctx->s, &p, &p, &p, &p, pos, 1U);
        p = 0x80U;
        mld_keccakf1600x4_xor_bytes(ctx->s, &p, &p, &p, &p,
                                    TPC_SHAKE256_RATE - 1U, 1U);
    }
    ctx->pos = TPC_SHAKE256_RATE;
}

void tpc_shake256x4_squeeze(tpc_shake256x4_t *ctx, uint8_t *out0,
                            uint8_t *out1, uint8_t *out2, uint8_t *out3,
                            size_t outlen)
{
    unsigned int pos = ctx->pos;
    while (outlen > 0U) {
        unsigned int avail;
        unsigned int take;
        if (pos >= TPC_SHAKE256_RATE) {
            mld_keccakf1600x4_permute(ctx->s);
            pos = 0U;
        }
        avail = TPC_SHAKE256_RATE - pos;
        take = (outlen < (size_t)avail) ? (unsigned int)outlen : avail;
        mld_keccakf1600x4_extract_bytes(ctx->s, out0, out1, out2, out3,
                                        pos, take);
        out0 += take;
        out1 += take;
        out2 += take;
        out3 += take;
        outlen -= take;
        pos += take;
    }
    ctx->pos = pos;
}

void tpc_shake256x4_release(tpc_shake256x4_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    __asm__ __volatile__("" : : "r"(ctx) : "memory");
}

void tpc_shake256x4(uint8_t *out0, uint8_t *out1, uint8_t *out2,
                    uint8_t *out3, size_t outlen, const uint8_t *in0,
                    const uint8_t *in1, const uint8_t *in2,
                    const uint8_t *in3, size_t inlen)
{
    mld_shake256x4ctx st;
    uint8_t buf[4][TPC_SHAKE256_RATE];
    mld_shake256x4_init(&st);
    mld_shake256x4_absorb_once(&st, in0, in1, in2, in3, inlen);
    mld_shake256x4_squeezeblocks(buf[0], buf[1], buf[2], buf[3], 1U, &st);
    mld_shake256x4_release(&st);
    memcpy(out0, buf[0], outlen);
    memcpy(out1, buf[1], outlen);
    memcpy(out2, buf[2], outlen);
    memcpy(out3, buf[3], outlen);
}

#ifdef TPC_PRG_HAVE_AVX512

static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

static inline __m512i xor3_512(__m512i a, __m512i b, __m512i c)
{
    return _mm512_ternarylogic_epi64(a, b, c, 0x96);
}

static inline __m512i chi_512(__m512i a, __m512i b, __m512i c)
{
    return _mm512_ternarylogic_epi64(a, b, c, 0xD2);
}

static void keccakf1600_x8_avx512(__m512i s[25])
{
    __m512i a0 = s[0], a1 = s[1], a2 = s[2], a3 = s[3], a4 = s[4];
    __m512i a5 = s[5], a6 = s[6], a7 = s[7], a8 = s[8], a9 = s[9];
    __m512i a10 = s[10], a11 = s[11], a12 = s[12], a13 = s[13],
            a14 = s[14];
    __m512i a15 = s[15], a16 = s[16], a17 = s[17], a18 = s[18],
            a19 = s[19];
    __m512i a20 = s[20], a21 = s[21], a22 = s[22], a23 = s[23],
            a24 = s[24];
    unsigned int r;

    for (r = 0U; r < 24U; r++) {
        __m512i c0 = xor3_512(a0, a5, xor3_512(a10, a15, a20));
        __m512i c1 = xor3_512(a1, a6, xor3_512(a11, a16, a21));
        __m512i c2 = xor3_512(a2, a7, xor3_512(a12, a17, a22));
        __m512i c3 = xor3_512(a3, a8, xor3_512(a13, a18, a23));
        __m512i c4 = xor3_512(a4, a9, xor3_512(a14, a19, a24));
        __m512i d;
        __m512i t;
        __m512i u;

        d = _mm512_xor_si512(c4, _mm512_rol_epi64(c1, 1));
        a0 = _mm512_xor_si512(a0, d);
        a5 = _mm512_xor_si512(a5, d);
        a10 = _mm512_xor_si512(a10, d);
        a15 = _mm512_xor_si512(a15, d);
        a20 = _mm512_xor_si512(a20, d);

        d = _mm512_xor_si512(c0, _mm512_rol_epi64(c2, 1));
        a1 = _mm512_xor_si512(a1, d);
        a6 = _mm512_xor_si512(a6, d);
        a11 = _mm512_xor_si512(a11, d);
        a16 = _mm512_xor_si512(a16, d);
        a21 = _mm512_xor_si512(a21, d);

        d = _mm512_xor_si512(c1, _mm512_rol_epi64(c3, 1));
        a2 = _mm512_xor_si512(a2, d);
        a7 = _mm512_xor_si512(a7, d);
        a12 = _mm512_xor_si512(a12, d);
        a17 = _mm512_xor_si512(a17, d);
        a22 = _mm512_xor_si512(a22, d);

        d = _mm512_xor_si512(c2, _mm512_rol_epi64(c4, 1));
        a3 = _mm512_xor_si512(a3, d);
        a8 = _mm512_xor_si512(a8, d);
        a13 = _mm512_xor_si512(a13, d);
        a18 = _mm512_xor_si512(a18, d);
        a23 = _mm512_xor_si512(a23, d);

        d = _mm512_xor_si512(c3, _mm512_rol_epi64(c0, 1));
        a4 = _mm512_xor_si512(a4, d);
        a9 = _mm512_xor_si512(a9, d);
        a14 = _mm512_xor_si512(a14, d);
        a19 = _mm512_xor_si512(a19, d);
        a24 = _mm512_xor_si512(a24, d);

        /* In-place Rho + Pi along the 24-element cycle. */
        t = _mm512_rol_epi64(a1, 1);
        u = _mm512_rol_epi64(a10, 3);
        a10 = t;
        t = _mm512_rol_epi64(a7, 6);
        a7 = u;
        u = _mm512_rol_epi64(a11, 10);
        a11 = t;
        t = _mm512_rol_epi64(a17, 15);
        a17 = u;
        u = _mm512_rol_epi64(a18, 21);
        a18 = t;
        t = _mm512_rol_epi64(a3, 28);
        a3 = u;
        u = _mm512_rol_epi64(a5, 36);
        a5 = t;
        t = _mm512_rol_epi64(a16, 45);
        a16 = u;
        u = _mm512_rol_epi64(a8, 55);
        a8 = t;
        t = _mm512_rol_epi64(a21, 2);
        a21 = u;
        u = _mm512_rol_epi64(a24, 14);
        a24 = t;
        t = _mm512_rol_epi64(a4, 27);
        a4 = u;
        u = _mm512_rol_epi64(a15, 41);
        a15 = t;
        t = _mm512_rol_epi64(a23, 56);
        a23 = u;
        u = _mm512_rol_epi64(a19, 8);
        a19 = t;
        t = _mm512_rol_epi64(a13, 25);
        a13 = u;
        u = _mm512_rol_epi64(a12, 43);
        a12 = t;
        t = _mm512_rol_epi64(a2, 62);
        a2 = u;
        u = _mm512_rol_epi64(a20, 18);
        a20 = t;
        t = _mm512_rol_epi64(a14, 39);
        a14 = u;
        u = _mm512_rol_epi64(a22, 61);
        a22 = t;
        t = _mm512_rol_epi64(a9, 20);
        a9 = u;
        u = _mm512_rol_epi64(a6, 44);
        a6 = t;
        a1 = u;

        /* Chi row by row, reusing c0..c4. */
        c0 = a0;
        c1 = a1;
        c2 = a2;
        c3 = a3;
        c4 = a4;
        a0 = _mm512_xor_si512(chi_512(c0, c1, c2),
                              _mm512_set1_epi64((long long)keccak_rc[r]));
        a1 = chi_512(c1, c2, c3);
        a2 = chi_512(c2, c3, c4);
        a3 = chi_512(c3, c4, c0);
        a4 = chi_512(c4, c0, c1);

        c0 = a5;
        c1 = a6;
        c2 = a7;
        c3 = a8;
        c4 = a9;
        a5 = chi_512(c0, c1, c2);
        a6 = chi_512(c1, c2, c3);
        a7 = chi_512(c2, c3, c4);
        a8 = chi_512(c3, c4, c0);
        a9 = chi_512(c4, c0, c1);

        c0 = a10;
        c1 = a11;
        c2 = a12;
        c3 = a13;
        c4 = a14;
        a10 = chi_512(c0, c1, c2);
        a11 = chi_512(c1, c2, c3);
        a12 = chi_512(c2, c3, c4);
        a13 = chi_512(c3, c4, c0);
        a14 = chi_512(c4, c0, c1);

        c0 = a15;
        c1 = a16;
        c2 = a17;
        c3 = a18;
        c4 = a19;
        a15 = chi_512(c0, c1, c2);
        a16 = chi_512(c1, c2, c3);
        a17 = chi_512(c2, c3, c4);
        a18 = chi_512(c3, c4, c0);
        a19 = chi_512(c4, c0, c1);

        c0 = a20;
        c1 = a21;
        c2 = a22;
        c3 = a23;
        c4 = a24;
        a20 = chi_512(c0, c1, c2);
        a21 = chi_512(c1, c2, c3);
        a22 = chi_512(c2, c3, c4);
        a23 = chi_512(c3, c4, c0);
        a24 = chi_512(c4, c0, c1);
    }

    s[0] = a0;
    s[1] = a1;
    s[2] = a2;
    s[3] = a3;
    s[4] = a4;
    s[5] = a5;
    s[6] = a6;
    s[7] = a7;
    s[8] = a8;
    s[9] = a9;
    s[10] = a10;
    s[11] = a11;
    s[12] = a12;
    s[13] = a13;
    s[14] = a14;
    s[15] = a15;
    s[16] = a16;
    s[17] = a17;
    s[18] = a18;
    s[19] = a19;
    s[20] = a20;
    s[21] = a21;
    s[22] = a22;
    s[23] = a23;
    s[24] = a24;
}

static inline uint64_t load_le64_unaligned(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static void keccak_x8_absorb_once_avx512(__m512i s[25], unsigned int rate,
                                         const uint8_t *const in[8],
                                         size_t inlen)
{
    const unsigned int rwords = rate / 8U;
    size_t off = 0U;
    unsigned int i;

    for (i = 0U; i < 25U; i++) {
        s[i] = _mm512_setzero_si512();
    }
    while (inlen >= rate) {
        for (i = 0U; i < rwords; i++) {
            const size_t bo = off + (size_t)i * 8U;
            __m512i v = _mm512_set_epi64(
                (long long)load_le64_unaligned(in[7] + bo),
                (long long)load_le64_unaligned(in[6] + bo),
                (long long)load_le64_unaligned(in[5] + bo),
                (long long)load_le64_unaligned(in[4] + bo),
                (long long)load_le64_unaligned(in[3] + bo),
                (long long)load_le64_unaligned(in[2] + bo),
                (long long)load_le64_unaligned(in[1] + bo),
                (long long)load_le64_unaligned(in[0] + bo));
            s[i] = _mm512_xor_si512(s[i], v);
        }
        keccakf1600_x8_avx512(s);
        off += rate;
        inlen -= rate;
    }
    {
        const unsigned int nfull = (unsigned int)(inlen / 8U);
        const unsigned int rem = (unsigned int)(inlen & 7U);
        uint64_t tail[8];
        unsigned int lane;
        for (i = 0U; i < nfull; i++) {
            const size_t bo = off + (size_t)i * 8U;
            __m512i v = _mm512_set_epi64(
                (long long)load_le64_unaligned(in[7] + bo),
                (long long)load_le64_unaligned(in[6] + bo),
                (long long)load_le64_unaligned(in[5] + bo),
                (long long)load_le64_unaligned(in[4] + bo),
                (long long)load_le64_unaligned(in[3] + bo),
                (long long)load_le64_unaligned(in[2] + bo),
                (long long)load_le64_unaligned(in[1] + bo),
                (long long)load_le64_unaligned(in[0] + bo));
            s[i] = _mm512_xor_si512(s[i], v);
        }
        for (lane = 0U; lane < 8U; lane++) {
            uint64_t w = (uint64_t)0x1FU << (8U * rem);
            if (rem > 0U) {
                uint64_t tmp = 0U;
                memcpy(&tmp, in[lane] + off + (size_t)nfull * 8U, rem);
                w |= tmp;
            }
            tail[lane] = w;
        }
        s[nfull] = _mm512_xor_si512(s[nfull], _mm512_loadu_si512(tail));
        s[rwords - 1U] = _mm512_xor_si512(
            s[rwords - 1U], _mm512_set1_epi64((long long)(0x80ULL << 56)));
    }
}

static void keccak_x8_extract_avx512(const __m512i s[25],
                                     uint8_t *const out[8], size_t outoff,
                                     size_t outlen)
{
    const size_t nfull = outlen / 8U;
    const size_t rem = outlen & 7U;
    uint64_t row[8];
    size_t i;
    unsigned int lane;

    for (i = 0U; i < nfull; i++) {
        _mm512_storeu_si512(row, s[i]);
        for (lane = 0U; lane < 8U; lane++) {
            memcpy(out[lane] + outoff + i * 8U, &row[lane], 8U);
        }
    }
    if (rem > 0U) {
        _mm512_storeu_si512(row, s[nfull]);
        for (lane = 0U; lane < 8U; lane++) {
            memcpy(out[lane] + outoff + nfull * 8U, &row[lane], rem);
        }
    }
}

#endif /* TPC_PRG_HAVE_AVX512 */

void tpc_shake256x8(uint8_t *const out[8], size_t outlen,
                    const uint8_t *const in[8], size_t inlen)
{
#ifdef TPC_PRG_HAVE_AVX512
    __m512i s[25];
    keccak_x8_absorb_once_avx512(s, TPC_SHAKE256_RATE, in, inlen);
    keccakf1600_x8_avx512(s);
    keccak_x8_extract_avx512(s, out, 0U, outlen);
#else
    tpc_shake256x4(out[0], out[1], out[2], out[3], outlen, in[0], in[1],
                   in[2], in[3], inlen);
    tpc_shake256x4(out[4], out[5], out[6], out[7], outlen, in[4], in[5],
                   in[6], in[7], inlen);
#endif
}

void tpc_shake128x8_absorb_once(tpc_shake128x8_t *ctx,
                                const uint8_t *const in[8], size_t inlen)
{
#ifdef TPC_PRG_HAVE_AVX512
    __m512i s[25];
    unsigned int i;
    keccak_x8_absorb_once_avx512(s, TPC_SHAKE128_RATE, in, inlen);
    for (i = 0U; i < 25U; i++) {
        _mm512_storeu_si512(ctx->s + (size_t)i * 8U, s[i]);
    }
#else
    mld_shake128x4ctx st0;
    mld_shake128x4ctx st1;
    mld_shake128x4_init(&st0);
    mld_shake128x4_init(&st1);
    mld_shake128x4_absorb_once(&st0, in[0], in[1], in[2], in[3], inlen);
    mld_shake128x4_absorb_once(&st1, in[4], in[5], in[6], in[7], inlen);
    memcpy(ctx->s, st0.ctx, sizeof(st0.ctx));
    memcpy(ctx->s + TPC_KECCAK_LANES * 4U, st1.ctx, sizeof(st1.ctx));
#endif
}

void tpc_shake128x8_squeezeblocks(uint8_t *const out[8], size_t nblocks,
                                  tpc_shake128x8_t *ctx)
{
#ifdef TPC_PRG_HAVE_AVX512
    __m512i s[25];
    unsigned int i;
    size_t b;
    for (i = 0U; i < 25U; i++) {
        s[i] = _mm512_loadu_si512(ctx->s + (size_t)i * 8U);
    }
    for (b = 0U; b < nblocks; b++) {
        keccakf1600_x8_avx512(s);
        keccak_x8_extract_avx512(s, out, b * TPC_SHAKE128_RATE,
                                 TPC_SHAKE128_RATE);
    }
    for (i = 0U; i < 25U; i++) {
        _mm512_storeu_si512(ctx->s + (size_t)i * 8U, s[i]);
    }
#else
    mld_shake128x4ctx st0;
    mld_shake128x4ctx st1;
    memcpy(st0.ctx, ctx->s, sizeof(st0.ctx));
    memcpy(st1.ctx, ctx->s + TPC_KECCAK_LANES * 4U, sizeof(st1.ctx));
    mld_shake128x4_squeezeblocks(out[0], out[1], out[2], out[3], nblocks,
                                 &st0);
    mld_shake128x4_squeezeblocks(out[4], out[5], out[6], out[7], nblocks,
                                 &st1);
    memcpy(ctx->s, st0.ctx, sizeof(st0.ctx));
    memcpy(ctx->s + TPC_KECCAK_LANES * 4U, st1.ctx, sizeof(st1.ctx));
#endif
}

void tpc_shake128x8_release(tpc_shake128x8_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
}

void tpc_prg_release(tpc_prg_t *prg)
{
    tpc_shake256_release(&prg->xof);
}
